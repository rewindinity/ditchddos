use super::wire::{FileDigest, sha256_hex};
use crate::bans::parse_ban_list;
use crate::error_pages::MAX_TEMPLATE_BYTES;
use crate::ipset::{CidrListCheck, MAX_FEED_PREFIXES, check_cidr_list};
use crate::layout::{BANS_FILE, DirectoryLayout, UNDER_ATTACK_FILE, write_atomic};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tracing::warn;

const MAX_CIDR_BYTES: usize = 64 * 1024 * 1024;
/// A bad-network feed such as bitwire's runs to tens of megabytes even once aggregated.
const MAX_MALICIOUS_BYTES: usize = 256 * 1024 * 1024;
/// Smaller bodies go as they are.
pub(crate) const GZIP_ABOVE_BYTES: usize = 64 * 1024;
const MAX_BANS_BYTES: usize = 64 * 1024 * 1024;
const MAX_UNDER_ATTACK_BYTES: usize = 4 * 1024 * 1024;
const MAX_CERT_BYTES: usize = 256 * 1024;
const MAX_AGENTS_BYTES: usize = 16 * 1024 * 1024;
const MAX_NAME_COMPONENT_BYTES: usize = 128;
const MAX_TEMPLATE_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    Geoip,
    Malicious,
    Uptime,
    Proxies,
    /// `AS<n>.cidr` and `group-<name>.cidr`.
    Asn,
    Bots,
    Template,
    /// `state/bans.json`, the manual bans.
    Bans,
    /// `state/under_attack.json`, the panel's Under Attack switches.
    UnderAttack,
    /// Custom certificates and keys in `certs/custom/`, for domains with `sync_to_workers`.
    Certificate,
    /// User-Agent sets, `<category>/<name>.txt` under `agents/`.
    Agents,
    /// ACME certificates and keys in `certs/acme/`, pushed only to edges that take the
    /// `certificates` scope.
    AcmeCertificate,
}

impl FileKind {
    pub const ALL: [Self; 12] = [
        Self::Geoip,
        Self::Malicious,
        Self::Uptime,
        Self::Proxies,
        Self::Asn,
        Self::Bots,
        Self::Template,
        Self::Bans,
        Self::UnderAttack,
        Self::Certificate,
        Self::Agents,
        Self::AcmeCertificate,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Geoip => "geoip",
            Self::Malicious => "malicious",
            Self::Uptime => "uptime",
            Self::Proxies => "proxies",
            Self::Asn => "asn",
            Self::Bots => "bots",
            Self::Template => "template",
            Self::Bans => "bans",
            Self::UnderAttack => "under_attack",
            Self::Certificate => "certificate",
            Self::Agents => "agents",
            Self::AcmeCertificate => "acme_certificate",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }

    #[must_use]
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Malicious => MAX_MALICIOUS_BYTES,
            Self::Geoip | Self::Uptime | Self::Proxies | Self::Asn | Self::Bots => MAX_CIDR_BYTES,
            Self::Template => MAX_TEMPLATE_BYTES as usize,
            Self::Bans => MAX_BANS_BYTES,
            Self::UnderAttack => MAX_UNDER_ATTACK_BYTES,
            Self::Certificate | Self::AcmeCertificate => MAX_CERT_BYTES,
            Self::Agents => MAX_AGENTS_BYTES,
        }
    }

    pub(crate) fn dir(self, layout: &DirectoryLayout) -> &Path {
        match self {
            Self::Geoip => layout.ipsets_geoip_dir(),
            Self::Malicious => layout.ipsets_malicious_dir(),
            Self::Uptime => layout.ipsets_uptime_dir(),
            Self::Proxies => layout.ipsets_proxies_dir(),
            Self::Asn => layout.ipsets_asn_dir(),
            Self::Bots => layout.ipsets_bots_dir(),
            Self::Template => layout.templates_errors_dir(),
            Self::Bans | Self::UnderAttack => layout.state_dir(),
            Self::Certificate => layout.certs_custom_dir(),
            Self::AcmeCertificate => layout.certs_acme_dir(),
            Self::Agents => layout.agents_dir(),
        }
    }

    /// Whitelists characters, so that a name can never hold a separator, a percent-encoded dot, or
    /// anything else that would mean something different once joined to a directory.
    #[must_use]
    pub fn accepts_name(self, name: &str) -> bool {
        let component_is_safe = |component: &str| {
            !component.is_empty()
                && component.len() <= MAX_NAME_COMPONENT_BYTES
                && !component.starts_with('.')
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        };
        let has_suffix = |suffix: &str| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case(suffix))
        };

        let (depth, suffix_matches) = match self {
            Self::Geoip
            | Self::Malicious
            | Self::Uptime
            | Self::Proxies
            | Self::Asn
            | Self::Bots => (1, has_suffix("cidr")),
            Self::Template => (MAX_TEMPLATE_DEPTH, has_suffix("html") || has_suffix("htm")),
            Self::Bans => return name == BANS_FILE,
            Self::UnderAttack => return name == UNDER_ATTACK_FILE,
            Self::Certificate => (
                1,
                has_suffix("pem") || has_suffix("key") || has_suffix("crt"),
            ),
            Self::AcmeCertificate => (1, has_suffix("pem") || has_suffix("key")),
            Self::Agents => {
                let mut parts = name.split('/');
                let category = parts.next().unwrap_or_default();
                if name.split('/').count() != 2 || crate::agents::check_category(category).is_err()
                {
                    return false;
                }
                (2, has_suffix(crate::agents::SET_SUFFIX))
            }
        };
        suffix_matches && name.split('/').count() <= depth && name.split('/').all(component_is_safe)
    }

    /// The set a file of this kind loads as, compared without case as the loader does.
    fn set_key(self, name: &str) -> Option<String> {
        let category = match self {
            Self::Geoip => crate::ipset::IpSetCategory::GeoIp,
            Self::Malicious => crate::ipset::IpSetCategory::Malicious,
            Self::Uptime => crate::ipset::IpSetCategory::Uptime,
            Self::Proxies => crate::ipset::IpSetCategory::Proxies,
            Self::Asn => crate::ipset::IpSetCategory::Asn,
            Self::Bots => crate::ipset::IpSetCategory::Bots,
            _ => return None,
        };
        let stem = crate::ipset::strip_cidr_suffix(name);
        Some(crate::ipset::set_name(category, stem).to_ascii_lowercase())
    }

    /// Stops a corrupted list before it replaces a good one, because the reload that follows would
    /// fail for the whole node. An IP set may be as large as a feed: a node pushes what its feeds
    /// fetched, such as bitwire's millions of networks, and the loader takes as many.
    fn check_content(self, name: &str, bytes: &[u8]) -> Result<Option<usize>, SyncedFileError> {
        let fits = match self {
            Self::Template => true,
            Self::Bans => parse_ban_list(bytes).is_ok(),
            Self::UnderAttack => crate::under_attack::parse_entries(bytes).is_ok(),
            Self::Certificate | Self::AcmeCertificate => {
                bytes.windows(11).any(|window| window == b"-----BEGIN ")
            }
            Self::Agents => String::from_utf8_lossy(bytes)
                .lines()
                .any(|line| matches!(crate::agents::Pattern::parse(line), Ok(Some(_)))),
            Self::Geoip
            | Self::Malicious
            | Self::Uptime
            | Self::Proxies
            | Self::Asn
            | Self::Bots => {
                return match check_cidr_list(&String::from_utf8_lossy(bytes), MAX_FEED_PREFIXES) {
                    CidrListCheck::Fits(prefixes) => Ok(Some(prefixes)),
                    CidrListCheck::NoValidEntries => Err(SyncedFileError::InvalidContent {
                        name: name.to_owned(),
                    }),
                    CidrListCheck::TooManyPrefixes => Err(SyncedFileError::TooManyPrefixes {
                        name: name.to_owned(),
                        limit: MAX_FEED_PREFIXES,
                    }),
                };
            }
        };
        if fits {
            Ok(None)
        } else {
            Err(SyncedFileError::InvalidContent {
                name: name.to_owned(),
            })
        }
    }
}

#[derive(Debug, Error)]
pub enum SyncedFileError {
    #[error("`{name}` is not a valid {kind} file name")]
    InvalidName { kind: &'static str, name: String },

    #[error("`{name}` has no valid entries")]
    InvalidContent { name: String },

    #[error("`{name}` expands to more than {limit} networks")]
    TooManyPrefixes { name: String, limit: usize },

    #[error("`{name}` names the same set as `{other}`")]
    SameSet { name: String, other: String },

    #[error("`{name}` would take this node's IP sets past {limit} prefixes in all")]
    NodeBudget { name: String, limit: usize },

    #[error("`{name}` is {bytes} bytes, over the {limit} byte limit")]
    TooLarge {
        name: String,
        bytes: usize,
        limit: usize,
    },

    #[error("`{path}` passes through a symbolic link")]
    SymlinkInPath { path: PathBuf },

    #[error("failed to access `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// What a file looked like when it was hashed. A file changed within [`SETTLE`] of its hashing is
/// never cached, since timestamps are only as fine as the kernel tick.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    changed: (i64, i64),
    ino: u64,
}

const SETTLE: Duration = Duration::from_secs(2);

impl FileStamp {
    fn of(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            changed: (meta.ctime(), meta.ctime_nsec()),
            ino: meta.ino(),
        }
    }

    fn settled(&self, now: SystemTime) -> bool {
        self.modified
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= SETTLE)
    }
}

/// The files a panel distributes. All methods touch the disk, so they belong off the async runtime.
#[derive(Debug, Clone)]
pub struct SyncedFiles {
    layout: DirectoryLayout,
    digests: Arc<Mutex<HashMap<PathBuf, (FileStamp, String)>>>,
}

impl SyncedFiles {
    #[must_use]
    pub fn new(layout: DirectoryLayout) -> Self {
        Self {
            layout,
            digests: Arc::default(),
        }
    }

    fn digest(&self, path: &Path, now: SystemTime) -> io::Result<String> {
        let stamp = FileStamp::of(&fs::metadata(path)?);
        if let Some((known, digest)) = self.digests().get(path)
            && *known == stamp
        {
            return Ok(digest.clone());
        }
        let bytes = fs::read(path)?;
        let digest = sha256_hex(&bytes);
        let after = FileStamp::of(&fs::metadata(path)?);
        if after == stamp && stamp.settled(now) {
            self.digests()
                .insert(path.to_path_buf(), (stamp, digest.clone()));
        }
        Ok(digest)
    }

    fn digests(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, (FileStamp, String)>> {
        self.digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The names of one kind's files, sorted, without reading them.
    pub fn names(&self, kind: FileKind) -> Result<Vec<String>, SyncedFileError> {
        let mut names = Vec::new();
        collect_names(kind.dir(&self.layout), "", kind, 0, &mut names)?;
        names.sort();
        Ok(names)
    }

    /// Skips what cannot be synchronized, which leaves it alone on both sides.
    pub fn manifest(&self) -> Result<Vec<FileDigest>, SyncedFileError> {
        let now = SystemTime::now();
        let mut seen = HashSet::new();
        let mut manifest = Vec::new();
        for kind in FileKind::ALL {
            let dir = kind.dir(&self.layout);
            let mut names = Vec::new();
            collect_names(dir, "", kind, 0, &mut names)?;
            names.sort();

            for name in names {
                let path = dir.join(&name);
                match self.digest(&path, now) {
                    Ok(sha256) => manifest.push(FileDigest { kind, sha256, name }),
                    Err(err) => warn!(path = %path.display(), %err, "Skipping unreadable file"),
                }
                seen.insert(path);
            }
        }
        self.digests().retain(|path, _| seen.contains(path));
        Ok(manifest)
    }

    fn resolve(&self, kind: FileKind, name: &str) -> Result<PathBuf, SyncedFileError> {
        if !kind.accepts_name(name) {
            return Err(SyncedFileError::InvalidName {
                kind: kind.as_str(),
                name: name.to_owned(),
            });
        }

        let dir = kind.dir(&self.layout);
        let path = dir.join(name);
        let mut parent = dir.to_path_buf();
        for component in name
            .split('/')
            .rev()
            .skip(1)
            .collect::<Vec<_>>()
            .iter()
            .rev()
        {
            parent.push(component);
            if parent.is_symlink() {
                return Err(SyncedFileError::SymlinkInPath { path: parent });
            }
        }
        Ok(path)
    }

    pub fn read(&self, kind: FileKind, name: &str) -> Result<Vec<u8>, SyncedFileError> {
        let path = self.resolve(kind, name)?;
        fs::read(&path).map_err(|source| SyncedFileError::Io { path, source })
    }

    pub fn write(&self, kind: FileKind, name: &str, bytes: &[u8]) -> Result<(), SyncedFileError> {
        let path = self.resolve(kind, name)?;
        if bytes.len() > kind.max_bytes() {
            return Err(SyncedFileError::TooLarge {
                name: name.to_owned(),
                bytes: bytes.len(),
                limit: kind.max_bytes(),
            });
        }
        let prefixes = kind.check_content(name, bytes)?;
        // `64500.cidr` beside `AS64500.cidr`, or `pl.cidr` beside `PL.cidr`, names one set twice,
        // which stops every reload and the next start.
        if let Some(key) = kind.set_key(name)
            && let Ok(entries) = fs::read_dir(kind.dir(&self.layout))
            && let Some(other) = entries.flatten().find_map(|entry| {
                let other = entry.file_name().into_string().ok()?;
                (other != name
                    && kind.accepts_name(&other)
                    && kind.set_key(&other).as_deref() == Some(key.as_str()))
                .then_some(other)
            })
        {
            return Err(SyncedFileError::SameSet {
                name: name.to_owned(),
                other,
            });
        }
        if let Some(prefixes) = prefixes
            && !crate::ipset::upload_within_node_budget(&path, prefixes)
        {
            return Err(SyncedFileError::NodeBudget {
                name: name.to_owned(),
                limit: crate::ipset::MAX_NODE_PREFIXES,
            });
        }

        let written = if matches!(
            kind,
            FileKind::Bans
                | FileKind::UnderAttack
                | FileKind::Certificate
                | FileKind::AcmeCertificate
        ) {
            atomic_write_private(&path, bytes)
        } else {
            atomic_write(&path, bytes)
        };
        written.map_err(|source| SyncedFileError::Io { path, source })
    }

    /// Returns whether the file existed.
    pub fn remove(&self, kind: FileKind, name: &str) -> Result<bool, SyncedFileError> {
        let path = self.resolve(kind, name)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(SyncedFileError::Io { path, source }),
        }
    }
}

fn collect_names(
    dir: &Path,
    prefix: &str,
    kind: FileKind,
    depth: usize,
    names: &mut Vec<String>,
) -> Result<(), SyncedFileError> {
    let read_error = |source| SyncedFileError::Io {
        path: dir.to_path_buf(),
        source,
    };

    for entry in fs::read_dir(dir).map_err(read_error)? {
        let entry = entry.map_err(read_error)?;
        let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let name = format!("{prefix}{file_name}");

        if entry.file_type().map_err(read_error)?.is_dir() {
            let max_depth = match kind {
                FileKind::Template => MAX_TEMPLATE_DEPTH,
                FileKind::Agents => 2,
                _ => 1,
            };
            if depth + 1 < max_depth {
                collect_names(
                    &dir.join(&file_name),
                    &format!("{name}/"),
                    kind,
                    depth + 1,
                    names,
                )?;
            }
        } else if kind.accepts_name(&name) {
            names.push(name);
        }
    }
    Ok(())
}

/// Off the async runtime, which a 50 MB list would otherwise hold for a while.
pub(crate) async fn gzip(bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncWriteExt;
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        handle.block_on(async move {
            let mut encoder = async_compression::tokio::write::GzipEncoder::new(Vec::new());
            encoder.write_all(&bytes).await?;
            encoder.shutdown().await?;
            Ok(encoder.into_inner())
        })
    })
    .await
    .map_err(io::Error::other)?
}

/// `None` when the decoded body would exceed `limit`.
pub(crate) async fn gunzip(bytes: bytes::Bytes, limit: usize) -> io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        handle.block_on(async move {
            let mut out = Vec::new();
            async_compression::tokio::bufread::GzipDecoder::new(&bytes[..])
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .await?;
            Ok((out.len() <= limit).then_some(out))
        })
    })
    .await
    .map_err(io::Error::other)?
}

/// Why [`read_regular_file`] read nothing.
#[derive(Debug, Error)]
pub(crate) enum UnfitFile {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("not a regular file")]
    NotRegular,
    #[error("larger than {limit} bytes")]
    TooLarge { bytes: u64, limit: u64 },
}

/// A regular file of at most `limit` bytes. The open does not wait on a FIFO's writer, and the
/// checks look at the file that was opened, so a swap of the path after them changes nothing.
pub(crate) fn read_regular_file(path: &Path, limit: u64) -> Result<Vec<u8>, UnfitFile> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(UnfitFile::NotRegular);
    }
    if meta.len() > limit {
        return Err(UnfitFile::TooLarge {
            bytes: meta.len(),
            limit,
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    // Grown since the check.
    if bytes.len() as u64 > limit {
        return Err(UnfitFile::TooLarge {
            bytes: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

/// Only the owner can read the result, which is what a private key or a password needs.
pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_then_rename(path, bytes, true)
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_then_rename(path, bytes, false)
}

/// A private file replaced in one step, for state that other edges' pushes write.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_then_rename(path, bytes, true)
}

fn write_then_rename(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    write_atomic(path, bytes, private).map_err(|err| err.source)?;
    File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn only_a_regular_file_within_the_limit_is_read() {
        let dir = TempDir::new().expect("tempdir");
        let fine = dir.path().join("fine.pem");
        std::fs::write(&fine, b"12345").expect("write");
        assert_eq!(read_regular_file(&fine, 5).expect("read"), b"12345");
        assert!(matches!(
            read_regular_file(&fine, 4),
            Err(UnfitFile::TooLarge { bytes: 5, limit: 4 })
        ));
        assert!(matches!(
            read_regular_file(dir.path(), 5),
            Err(UnfitFile::NotRegular)
        ));
        assert!(matches!(
            read_regular_file(&dir.path().join("missing"), 5),
            Err(UnfitFile::Io(_))
        ));

        let fifo = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(matches!(
                read_regular_file(&fifo, 5),
                Err(UnfitFile::NotRegular)
            ));
        });
        assert!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("a FIFO without a writer must not block"),
            "a FIFO is refused"
        );
    }

    fn hidden_leftovers(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with('.'))
            .collect()
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn synced_private_keys_are_readable_by_their_owner_only() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        let files = SyncedFiles::new(layout.clone());
        for kind in [FileKind::Certificate, FileKind::AcmeCertificate] {
            files
                .write(kind, "a.example.key", b"-----BEGIN PRIVATE KEY-----")
                .expect("write");
            assert_eq!(mode(&kind.dir(&layout).join("a.example.key")), 0o600);
        }
    }

    #[test]
    fn replaced_files_create_their_directory_and_clean_up_after_a_failure() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("state").join("nested");
        atomic_write(&dir.join("open.json"), b"open").expect("open");
        atomic_write_private(&dir.join("secret.json"), b"secret").expect("secret");
        write_private(&dir.join("bans.json"), b"[]").expect("bans");
        assert_eq!(fs::read(dir.join("open.json")).expect("read"), b"open");
        assert_eq!(fs::read(dir.join("secret.json")).expect("read"), b"secret");
        assert_eq!(mode(&dir.join("secret.json")), 0o600);
        assert_eq!(mode(&dir.join("bans.json")), 0o600);

        let blocked = dir.join("blocked");
        fs::create_dir_all(blocked.join("inside")).expect("dir");
        let err = atomic_write(&blocked, b"x").expect_err("a directory is in the way");
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory, "{err}");
        assert!(hidden_leftovers(&dir).is_empty());
    }

    fn files() -> (TempDir, SyncedFiles) {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        (tmp, SyncedFiles::new(layout))
    }

    fn digest_of(files: &SyncedFiles, name: &str) -> String {
        files
            .manifest()
            .expect("manifest")
            .into_iter()
            .find(|file| file.name == name)
            .expect("listed")
            .sha256
    }

    #[test]
    fn digests_follow_rewrites_whether_or_not_they_were_cached() {
        let (tmp, files) = files();
        let path = tmp.path().join("ipsets/geoip/PL.cidr");
        fs::write(&path, "192.0.2.0/24\n").expect("write");
        let first = digest_of(&files, "PL.cidr");
        fs::write(&path, "192.0.2.9/32\n").expect("same length, same tick");
        let second = digest_of(&files, "PL.cidr");
        assert_ne!(first, second);

        let old = SystemTime::now() - Duration::from_secs(3600);
        File::options()
            .append(true)
            .open(&path)
            .and_then(|file| file.set_modified(old))
            .expect("backdate");
        assert_eq!(digest_of(&files, "PL.cidr"), second);
        assert_eq!(files.digests().len(), 1, "a settled file is cached");

        fs::write(&path, "198.51.100.0/24\n").expect("rewrite");
        assert_ne!(digest_of(&files, "PL.cidr"), second);
        fs::remove_file(&path).expect("remove");
        files.manifest().expect("manifest");
        assert!(files.digests().is_empty(), "removed files leave the cache");
    }

    #[test]
    fn hostile_names_are_refused_for_every_kind() {
        for kind in FileKind::ALL {
            let suffix = if kind == FileKind::Template {
                "html"
            } else {
                "cidr"
            };
            for name in [
                format!("../evil.{suffix}"),
                format!("..%2fevil.{suffix}"),
                format!("%2e%2e/evil.{suffix}"),
                format!("/etc/evil.{suffix}"),
                format!("a\\..\\evil.{suffix}"),
                format!(".hidden.{suffix}"),
                format!("evil\0.{suffix}"),
                format!("a b.{suffix}"),
                format!("a//b.{suffix}"),
                format!("{}.{suffix}", "x".repeat(MAX_NAME_COMPONENT_BYTES)),
                "..".to_string(),
                ".".to_string(),
                String::new(),
                "config.json".to_string(),
            ] {
                assert!(!kind.accepts_name(&name), "{kind:?} accepted {name:?}");
            }
        }
    }

    #[test]
    fn ordinary_names_are_accepted() {
        assert!(FileKind::Geoip.accepts_name("PL.cidr"));
        assert!(FileKind::Malicious.accepts_name("spamhaus_drop-v4.CIDR"));
        assert!(FileKind::Template.accepts_name("403.html"));
        assert!(FileKind::Template.accepts_name("example.com/403.htm"));
    }

    #[test]
    fn only_templates_may_be_nested_and_only_so_deep() {
        assert!(!FileKind::Geoip.accepts_name("nested/PL.cidr"));
        assert!(FileKind::Template.accepts_name("a/b/c/d.html"));
        assert!(!FileKind::Template.accepts_name("a/b/c/d/e.html"));
    }

    #[test]
    fn a_second_spelling_of_one_set_is_refused_and_the_first_is_kept() {
        let (_tmp, files) = files();
        files
            .write(FileKind::Asn, "AS64500.cidr", b"192.0.2.0/24\n")
            .expect("write");
        for spelling in ["64500.cidr", "AS064500.cidr", "as64500.cidr"] {
            let err = files
                .write(FileKind::Asn, spelling, b"198.51.100.0/24\n")
                .expect_err(spelling);
            assert!(matches!(err, SyncedFileError::SameSet { .. }), "{spelling}");
        }
        files
            .write(FileKind::Asn, "AS64500.cidr", b"203.0.113.0/24\n")
            .expect("the same file again");
        files
            .write(FileKind::Geoip, "PL.cidr", b"192.0.2.0/24\n")
            .expect("write");
        assert!(
            files
                .write(FileKind::Geoip, "pl.cidr", b"192.0.2.0/24\n")
                .is_err()
        );
        assert!(files.remove(FileKind::Asn, "AS64500.cidr").expect("remove"));
    }

    #[test]
    fn writes_land_in_the_right_directory_and_leave_no_temporary_file() {
        let (tmp, files) = files();

        files
            .write(FileKind::Malicious, "drop.cidr", b"192.0.2.0/24\n")
            .expect("write");

        let dir = tmp.path().join("ipsets/malicious");
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(entries, ["drop.cidr"]);
        assert_eq!(
            files.read(FileKind::Malicious, "drop.cidr").expect("read"),
            b"192.0.2.0/24\n"
        );
    }

    #[test]
    fn a_feed_sized_list_passes_where_an_upload_would_not() {
        let (_tmp, files) = files();
        let lines = crate::ipset::MAX_SET_PREFIXES + 1;
        let mut list = String::with_capacity(lines * 16);
        for index in 0..lines {
            let index = u32::try_from(index).expect("fits");
            let [_, b, c, d] = index.to_be_bytes();
            list.push_str(&format!("10.{b}.{c}.{d}\n"));
        }
        assert_eq!(crate::ipset::cidr_list_prefixes(&list), None);

        files
            .write(FileKind::Malicious, "bitwire_inbound.cidr", list.as_bytes())
            .expect("a feed's size");

        let cost = crate::ipset::range_cover_len(
            "0.0.0.1".parse().expect("ip"),
            "255.255.255.254".parse().expect("ip"),
        )
        .expect("cost");
        let over = "0.0.0.1-255.255.255.254\n".repeat(MAX_FEED_PREFIXES / cost + 1);
        let err = files
            .write(FileKind::Malicious, "over.cidr", over.as_bytes())
            .expect_err("past a feed's size");
        assert!(
            matches!(err, SyncedFileError::TooManyPrefixes { .. }),
            "{err}"
        );
    }

    #[test]
    fn garbage_never_replaces_a_good_list() {
        let (_tmp, files) = files();
        files
            .write(FileKind::Geoip, "PL.cidr", b"192.0.2.0/24\n")
            .expect("good list");

        let err = files
            .write(FileKind::Geoip, "PL.cidr", b"<html>503</html>\n")
            .expect_err("garbage");

        assert!(matches!(err, SyncedFileError::InvalidContent { .. }));
        assert_eq!(
            files.read(FileKind::Geoip, "PL.cidr").expect("read"),
            b"192.0.2.0/24\n"
        );
    }

    #[test]
    fn lists_the_loader_tolerates_are_accepted() {
        let (_tmp, files) = files();

        files
            .write(FileKind::Geoip, "EMPTY.cidr", b"# nothing yet\n")
            .expect("comments only");
        files
            .write(FileKind::Geoip, "MIXED.cidr", b"192.0.2.0/24\nnot an ip\n")
            .expect("partly valid");
    }

    #[test]
    fn oversized_files_are_refused() {
        let (_tmp, files) = files();
        let template = vec![b'x'; FileKind::Template.max_bytes() + 1];

        let err = files
            .write(FileKind::Template, "big.html", &template)
            .expect_err("too large");

        assert!(matches!(err, SyncedFileError::TooLarge { .. }));
    }

    #[test]
    fn the_manifest_hashes_each_file_and_skips_what_it_cannot_sync() {
        let (tmp, files) = files();
        files
            .write(FileKind::Geoip, "PL.cidr", b"192.0.2.0/24\n")
            .expect("write");
        files
            .write(FileKind::Template, "site/403.html", b"<p>no</p>")
            .expect("nested write");
        let geoip = tmp.path().join("ipsets/geoip");
        fs::write(geoip.join("notes.txt"), "ignored").expect("write");
        fs::write(geoip.join("with space.cidr"), "192.0.2.0/24\n").expect("write");
        fs::write(geoip.join(".PL.cidr.tmp"), "192.0.2.0/24\n").expect("write");

        let manifest = files.manifest().expect("manifest");

        let names: Vec<_> = manifest.iter().map(|file| file.name.as_str()).collect();
        assert!(names.contains(&"PL.cidr"));
        assert!(names.contains(&"site/403.html"));
        assert!(names.contains(&"403.html"), "seeded templates sync too");
        assert!(!names.iter().any(|name| name.contains("notes")));
        assert!(!names.iter().any(|name| name.contains("space")));
        assert!(!names.iter().any(|name| name.contains("tmp")));
        let pl = manifest
            .iter()
            .find(|file| file.name == "PL.cidr")
            .expect("PL");
        assert_eq!(pl.sha256, sha256_hex(b"192.0.2.0/24\n"));
    }

    #[test]
    fn removing_reports_whether_anything_was_there() {
        let (_tmp, files) = files();
        files
            .write(FileKind::Uptime, "monitors.cidr", b"192.0.2.0/24\n")
            .expect("write");

        assert!(
            files
                .remove(FileKind::Uptime, "monitors.cidr")
                .expect("remove")
        );
        assert!(
            !files
                .remove(FileKind::Uptime, "monitors.cidr")
                .expect("again")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_cannot_redirect_a_write() {
        let (tmp, files) = files();
        let outside = TempDir::new().expect("outside");
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("templates/errors/out"))
            .expect("symlink");

        let err = files
            .write(FileKind::Template, "out/403.html", b"<p>no</p>")
            .expect_err("symlink");

        assert!(matches!(err, SyncedFileError::SymlinkInPath { .. }));
        assert_eq!(fs::read_dir(outside.path()).expect("list").count(), 0);
    }
}
