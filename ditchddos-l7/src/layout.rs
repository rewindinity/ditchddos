use crate::error_pages::seed_template;
use http::StatusCode;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{debug, info};

pub const DEFAULT_BPF_PIN_DIR: &str = "/sys/fs/bpf/ditchddos";

pub const EXPECTED_BPF_MAPS: &[&str] = &[
    "xdp_banlist_v4",
    "xdp_banlist_v6",
    "xdp_cidr_v4",
    "xdp_cidr_v6",
    "xdp_presets_config",
    "xdp_stats",
    "xdp_limits",
    "xdp_amp_ports",
];

#[derive(Debug, Error)]
pub enum LayoutError {
    #[error("failed to create directory `{path}`: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write default template `{path}`: {source}")]
    WriteTemplate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "active XDP is required (pass `--no-xdp` to run L7-only), but eBPF pin directory `{}` is missing or inaccessible",
        printable(pin_dir)
    )]
    MissingBpfPinDir { pin_dir: PathBuf },

    #[error(
        "active XDP is required (pass `--no-xdp` to run L7-only), but pinned eBPF map `{}` was not found",
        printable(map_path)
    )]
    MissingBpfMap { map_path: PathBuf },

    #[error(
        "active XDP is required, but this account may not open `{}`; `ditchddos-xdp attach` grants access to the `ditchddos` group, so attach again once that group exists, or pass `--no-xdp` to run L7-only",
        printable(path)
    )]
    BpfPinDenied { path: PathBuf },
}

/// A configured path for a message, where a line break in it would pass for the next line.
fn printable(path: &Path) -> String {
    without_controls(&path.to_string_lossy()).into_owned()
}

/// `text` with every control character escaped, so that a configured value cannot steer the
/// terminal it is printed on.
pub(crate) fn without_controls(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains(char::is_control) {
        return text.into();
    }
    text.chars()
        .flat_map(|ch| {
            let escaped = ch.is_control().then(|| ch.escape_default());
            let plain = escaped.is_none().then_some(ch);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect::<String>()
        .into()
}

pub const BANS_FILE: &str = "bans.json";
pub const THREATS_FILE: &str = "threats.json";
pub const DEFENSE_FILE: &str = "defense.json";
pub const UNDER_ATTACK_FILE: &str = "under_attack.json";
pub const UNDER_ATTACK_LOCAL_FILE: &str = "under_attack-local.json";

#[cfg(unix)]
static BASE_OWNER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// Switches a root-run command to the account that owns the base directory, so that what it
/// writes stays readable by the service running as that account. Returns the name of that account.
/// Changing ownership afterwards instead would follow symlinks that account can plant. Only the
/// effective ids change, so that [`read_as_invoker`] can still read files only root may read.
#[cfg(unix)]
pub fn act_as_base_owner(base_dir: &Path) -> std::io::Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(None);
    }
    let Ok(meta) = fs::metadata(base_dir) else {
        return Ok(None);
    };
    if meta.uid() == 0 {
        return Ok(None);
    }
    let name = account_name(meta.uid()).unwrap_or_else(|| format!("uid {}", meta.uid()));
    // SAFETY: plain system calls on integers; groups go first, while still root.
    let switched = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setegid(meta.gid()) == 0
            && libc::seteuid(meta.uid()) == 0
    };
    if !switched {
        return Err(std::io::Error::last_os_error());
    }
    let _ = BASE_OWNER.set(meta.uid());
    Ok(Some(name))
}

/// The account of this system that owns `base_dir`, if this process runs as root for someone else.
/// The node then writes, as root, into a directory where that account can plant links. Whoever used
/// `sudo` on a directory of their own is left alone, and so is an owner without an account here, as
/// a volume mounted into a container has.
#[cfg(unix)]
#[must_use]
pub fn service_owner(base_dir: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let owner = fs::metadata(base_dir).ok()?.uid();
    let invoker = std::env::var("SUDO_UID")
        .ok()
        .and_then(|uid| uid.parse().ok());
    if owner == 0 || invoker == Some(owner) {
        return None;
    }
    account_name(owner)
}

/// Only for the start of the process, while it has one thread.
#[cfg(unix)]
fn account_name(uid: u32) -> Option<String> {
    // SAFETY: the process is still single-threaded, so the static entry is not overwritten while
    // the name is copied out of it.
    unsafe {
        let entry = libc::getpwuid(uid);
        (!entry.is_null()).then(|| {
            std::ffi::CStr::from_ptr((*entry).pw_name)
                .to_string_lossy()
                .into_owned()
        })
    }
}

#[cfg(not(unix))]
pub fn act_as_base_owner(_base_dir: &Path) -> std::io::Result<Option<String>> {
    Ok(None)
}

/// Reads a file named on the command line with the rights of whoever ran the command, such as a
/// password file only root may read, even after [`act_as_base_owner`].
pub fn read_as_invoker(path: &Path) -> std::io::Result<String> {
    #[cfg(unix)]
    if let Some(&owner) = BASE_OWNER.get() {
        // SAFETY: the saved set-user-ID is still root, so both calls only move the effective ID.
        if unsafe { libc::seteuid(0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let read = fs::read_to_string(path);
        // SAFETY: as above.
        if unsafe { libc::seteuid(owner) } != 0 {
            // Carrying on as root would write files the service cannot read.
            std::process::abort();
        }
        return read;
    }
    fs::read_to_string(path)
}

/// A new hidden file beside `path` that no other writer shares, so that concurrent atomic saves of
/// one path never write into one inode. Hidden, so that a reload never mistakes it for a list.
pub(crate) fn create_temp_beside(
    path: &Path,
    private: bool,
) -> std::io::Result<(PathBuf, fs::File)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    loop {
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp_path = parent.join(tmp_name);
        match options.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            // Left behind by an earlier process that had the same PID.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicWriteStage {
    CreateDir,
    CreateTemp,
    Write,
    Fsync,
    Rename,
}

/// `path` is the directory for `CreateDir`, the target for `CreateTemp` and the temporary file after.
#[derive(Debug)]
pub(crate) struct AtomicWriteError {
    pub(crate) stage: AtomicWriteStage,
    pub(crate) path: PathBuf,
    pub(crate) source: std::io::Error,
}

/// Replaces `path` in one step through a temporary file that is fsynced before the rename and
/// removed on failure. Syncing the directory afterwards is left to the caller. Blocking.
pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    private: bool,
) -> Result<(), AtomicWriteError> {
    use std::io::Write;
    let fail = |stage, path: &Path, source| AtomicWriteError {
        stage,
        path: path.to_path_buf(),
        source,
    };
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|source| fail(AtomicWriteStage::CreateDir, parent, source))?;
    }
    let (tmp_path, mut file) = create_temp_beside(path, private)
        .map_err(|source| fail(AtomicWriteStage::CreateTemp, path, source))?;
    let written = file
        .write_all(bytes)
        .map_err(|source| fail(AtomicWriteStage::Write, &tmp_path, source))
        .and_then(|()| {
            file.sync_all()
                .map_err(|source| fail(AtomicWriteStage::Fsync, &tmp_path, source))
        });
    drop(file);
    let renamed = written.and_then(|()| {
        fs::rename(&tmp_path, path)
            .map_err(|source| fail(AtomicWriteStage::Rename, &tmp_path, source))
    });
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    renamed
}

/// Manages the `/etc/ditchddos` disk directory hierarchy for config, ipsets, certs, and templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLayout {
    base_dir: PathBuf,
    config_file: PathBuf,
    ipsets_dir: PathBuf,
    ipsets_geoip_dir: PathBuf,
    ipsets_malicious_dir: PathBuf,
    ipsets_uptime_dir: PathBuf,
    ipsets_proxies_dir: PathBuf,
    ipsets_asn_dir: PathBuf,
    ipsets_bots_dir: PathBuf,
    agents_dir: PathBuf,
    certs_dir: PathBuf,
    certs_acme_dir: PathBuf,
    certs_custom_dir: PathBuf,
    templates_dir: PathBuf,
    templates_errors_dir: PathBuf,
    state_dir: PathBuf,
}

impl DirectoryLayout {
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        let config_file = base_dir.join("config.json");
        Self::with_config_path(base_dir, config_file)
    }

    #[must_use]
    pub fn with_config_path(base_dir: impl Into<PathBuf>, config_file: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        let config_file = config_file.into();

        let ipsets_dir = base_dir.join("ipsets");
        let ipsets_geoip_dir = ipsets_dir.join("geoip");
        let ipsets_malicious_dir = ipsets_dir.join("malicious");
        let ipsets_uptime_dir = ipsets_dir.join("uptime");
        let ipsets_proxies_dir = ipsets_dir.join("proxies");
        let ipsets_asn_dir = ipsets_dir.join("asn");
        let ipsets_bots_dir = ipsets_dir.join("bots");
        let agents_dir = base_dir.join("agents");

        let certs_dir = base_dir.join("certs");
        let certs_acme_dir = certs_dir.join("acme");
        let certs_custom_dir = certs_dir.join("custom");

        let templates_dir = base_dir.join("templates");
        let templates_errors_dir = templates_dir.join("errors");

        let state_dir = base_dir.join("state");

        Self {
            base_dir,
            config_file,
            ipsets_dir,
            ipsets_geoip_dir,
            ipsets_malicious_dir,
            ipsets_uptime_dir,
            ipsets_proxies_dir,
            ipsets_asn_dir,
            ipsets_bots_dir,
            agents_dir,
            certs_dir,
            certs_acme_dir,
            certs_custom_dir,
            templates_dir,
            templates_errors_dir,
            state_dir,
        }
    }

    /// Creates all required working directories and default error page templates if missing.
    pub fn ensure_directories(&self) -> Result<(), LayoutError> {
        let dirs = [
            &self.base_dir,
            &self.ipsets_dir,
            &self.ipsets_geoip_dir,
            &self.ipsets_malicious_dir,
            &self.ipsets_uptime_dir,
            &self.ipsets_proxies_dir,
            &self.ipsets_asn_dir,
            &self.ipsets_bots_dir,
            &self.agents_dir,
            &self.certs_dir,
            &self.certs_acme_dir,
            &self.certs_custom_dir,
            &self.templates_dir,
            &self.templates_errors_dir,
            &self.state_dir,
        ];

        for dir in dirs {
            if !dir.exists() {
                debug!(path = %dir.display(), "Creating DitchDDoS working directory");
                fs::create_dir_all(dir).map_err(|source| LayoutError::CreateDir {
                    path: dir.clone(),
                    source,
                })?;
            }
        }

        // Ban notes and snapshots name addresses and say why, which is nobody else's business.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.state_dir, fs::Permissions::from_mode(0o700)).map_err(
                |source| LayoutError::CreateDir {
                    path: self.state_dir.clone(),
                    source,
                },
            )?;
        }

        if let Some(parent) = self.config_file.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent).map_err(|source| LayoutError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        self.ensure_default_error_templates()?;
        info!(base_dir = %self.base_dir.display(), "Verified DitchDDoS directory layout");
        Ok(())
    }

    /// Starting points for `custom_html`; `default_template` needs no files.
    fn ensure_default_error_templates(&self) -> Result<(), LayoutError> {
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            let path = self
                .templates_errors_dir
                .join(format!("{}.html", status.as_str()));
            if !path.exists() {
                // `create_new` does not follow a dangling link, which `exists` reports as absent.
                let written = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .and_then(|mut file| file.write_all(seed_template(status).as_bytes()));
                match written {
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    written => {
                        written.map_err(|source| LayoutError::WriteTemplate { path, source })?
                    }
                }
            }
        }

        Ok(())
    }

    /// Verifies that all expected eBPF maps are pinned under `pin_dir`.
    pub fn verify_xdp_environment(&self, pin_dir: &Path) -> Result<(), LayoutError> {
        let denied = |path: &Path| LayoutError::BpfPinDenied {
            path: path.to_path_buf(),
        };
        match fs::metadata(pin_dir) {
            Ok(meta) if meta.is_dir() => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(denied(pin_dir));
            }
            _ => {
                return Err(LayoutError::MissingBpfPinDir {
                    pin_dir: pin_dir.to_path_buf(),
                });
            }
        }

        for map_name in EXPECTED_BPF_MAPS {
            let map_path = pin_dir.join(map_name);
            match map_path.try_exists() {
                Ok(true) => {}
                Ok(false) => return Err(LayoutError::MissingBpfMap { map_path }),
                Err(_) => return Err(denied(&map_path)),
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    #[must_use]
    pub fn config_file(&self) -> &Path {
        &self.config_file
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Written by `ditchddos-emergency off` as root; see [`crate::emergency`].
    #[must_use]
    pub fn emergency_marker(&self) -> PathBuf {
        self.base_dir.join(crate::emergency::MARKER)
    }

    /// Present while L7 runs without the XDP maps it expects. The XDP unit restarts L7 after it
    /// attaches only while this exists, as a running L7 that holds the maps needs no restart.
    #[must_use]
    pub fn xdp_unavailable_file(&self) -> PathBuf {
        self.state_dir.join("xdp-unavailable")
    }

    #[must_use]
    pub fn bans_file(&self) -> PathBuf {
        self.state_dir.join(BANS_FILE)
    }

    /// The peers that last passed this worker's cluster key check, kept across a restart.
    #[must_use]
    pub fn cluster_peers_file(&self) -> PathBuf {
        self.state_dir.join("cluster-peers.json")
    }

    #[must_use]
    pub fn threats_file(&self) -> PathBuf {
        self.state_dir.join(THREATS_FILE)
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.state_dir.join("reports")
    }

    /// Packet captures as pcapng, kept as long as the reports.
    #[must_use]
    pub fn captures_dir(&self) -> PathBuf {
        self.state_dir.join("captures")
    }

    pub fn ipinfo_cache_file(&self) -> PathBuf {
        self.state_dir.join("ipinfo-cache.json")
    }

    /// How far the answer to an attack has gone, and what the provider was asked for.
    #[must_use]
    pub fn defense_file(&self) -> PathBuf {
        self.state_dir.join(DEFENSE_FILE)
    }

    #[must_use]
    pub fn under_attack_file(&self) -> PathBuf {
        self.state_dir.join(UNDER_ATTACK_FILE)
    }

    #[must_use]
    pub fn under_attack_local_file(&self) -> PathBuf {
        self.state_dir.join(UNDER_ATTACK_LOCAL_FILE)
    }

    /// The attack detector's learnt normal rates, node-local and never synced.
    #[must_use]
    pub fn detector_baselines_file(&self) -> PathBuf {
        self.state_dir.join("detector-baselines.json")
    }

    /// What this edge took from another edge's pushes, and a push that waits for its operator.
    #[must_use]
    pub fn cluster_sync_file(&self) -> PathBuf {
        self.state_dir.join("cluster-sync.json")
    }

    /// Everything this node keeps in the base directory itself and in `state/`, whose existence or
    /// content steers it. A new state file belongs here, so that no exported event file can be
    /// put in its place.
    pub(crate) fn own_files(&self) -> Vec<PathBuf> {
        let mut files = vec![
            self.emergency_marker(),
            self.base_dir.join(crate::setup::web::TOKEN_FILE),
            self.base_dir.join(crate::panel::INITIAL_PASSWORD_FILE),
            self.xdp_unavailable_file(),
            self.bans_file(),
            self.cluster_peers_file(),
            self.threats_file(),
            self.reports_dir(),
            self.captures_dir(),
            self.ipinfo_cache_file(),
            self.defense_file(),
            self.under_attack_file(),
            self.under_attack_local_file(),
            self.detector_baselines_file(),
            self.cluster_sync_file(),
            self.cluster_joins_file(),
            self.under_attack_announced_file(),
            self.control_socket(),
            self.feeds_state_file(),
            self.feeds_held_dir(),
            self.ban_snapshot_file(),
        ];
        files.extend(
            [
                crate::panel::ACTIVITY_FILE,
                crate::panel::RESTORE_POINTS_DIR,
                crate::panel::tls::SELF_SIGNED_DIR,
            ]
            .map(|name| self.state_dir.join(name)),
        );
        files
    }

    /// Join commands this node issued whose key was not replaced yet.
    #[must_use]
    pub fn cluster_joins_file(&self) -> PathBuf {
        self.state_dir.join("cluster-joins.json")
    }

    /// The Under Attack switches the notifier has announced, so a restart does not repeat them.
    #[must_use]
    pub fn under_attack_announced_file(&self) -> PathBuf {
        self.state_dir.join("under-attack-announced.json")
    }

    /// The `0700` state directory is what keeps it to the account running DitchDDoS.
    #[must_use]
    pub fn control_socket(&self) -> PathBuf {
        self.state_dir.join("control.sock")
    }

    #[must_use]
    pub fn feeds_state_file(&self) -> PathBuf {
        self.state_dir.join("feeds.json")
    }

    /// Results the shrink guard held back, one `<name>.held.cidr` each.
    #[must_use]
    pub fn feeds_held_dir(&self) -> PathBuf {
        self.state_dir.join("feeds")
    }

    #[must_use]
    pub fn ban_snapshot_file(&self) -> PathBuf {
        self.state_dir.join("ban-snapshot.json")
    }

    #[must_use]
    pub fn ipsets_dir(&self) -> &Path {
        &self.ipsets_dir
    }

    #[must_use]
    pub fn ipsets_geoip_dir(&self) -> &Path {
        &self.ipsets_geoip_dir
    }

    #[must_use]
    pub fn ipsets_malicious_dir(&self) -> &Path {
        &self.ipsets_malicious_dir
    }

    #[must_use]
    pub fn ipsets_uptime_dir(&self) -> &Path {
        &self.ipsets_uptime_dir
    }

    #[must_use]
    pub fn ipsets_bots_dir(&self) -> &Path {
        &self.ipsets_bots_dir
    }

    /// User-Agent sets, `<category>/<name>.txt`.
    #[must_use]
    pub fn agents_dir(&self) -> &Path {
        &self.agents_dir
    }

    /// Ranges of the proxies and load balancers `listeners.trusted_proxies` may name.
    #[must_use]
    pub fn ipsets_proxies_dir(&self) -> &Path {
        &self.ipsets_proxies_dir
    }

    #[must_use]
    pub fn ipsets_asn_dir(&self) -> &Path {
        &self.ipsets_asn_dir
    }

    #[must_use]
    pub fn certs_dir(&self) -> &Path {
        &self.certs_dir
    }

    #[must_use]
    pub fn certs_acme_dir(&self) -> &Path {
        &self.certs_acme_dir
    }

    #[must_use]
    pub fn certs_custom_dir(&self) -> &Path {
        &self.certs_custom_dir
    }

    #[must_use]
    pub fn templates_dir(&self) -> &Path {
        &self.templates_dir
    }

    #[must_use]
    pub fn templates_errors_dir(&self) -> &Path {
        &self.templates_errors_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn creates_full_directory_structure_and_error_templates() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout
            .ensure_directories()
            .expect("ensure_directories succeeds");

        assert!(layout.ipsets_geoip_dir().is_dir());
        assert!(layout.ipsets_malicious_dir().is_dir());
        assert!(layout.ipsets_uptime_dir().is_dir());
        assert!(layout.certs_acme_dir().is_dir());
        assert!(layout.certs_custom_dir().is_dir());
        assert!(layout.templates_errors_dir().is_dir());

        assert!(layout.templates_errors_dir().join("403.html").is_file());
        assert!(layout.templates_errors_dir().join("429.html").is_file());
        assert!(layout.templates_errors_dir().join("502.html").is_file());

        let forbidden = fs::read_to_string(layout.templates_errors_dir().join("403.html"))
            .expect("read template");
        assert!(forbidden.contains("403 Forbidden"));
        assert!(forbidden.contains("{{ray_id}}"));
        assert!(forbidden.contains("{{client_ip}}"));
    }

    #[test]
    fn existing_error_templates_are_left_alone() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("first run");
        let edited = layout.templates_errors_dir().join("403.html");
        fs::write(&edited, "operator page").expect("edit template");

        layout.ensure_directories().expect("second run");

        assert_eq!(
            fs::read_to_string(&edited).expect("read template"),
            "operator page"
        );
    }

    #[test]
    fn xdp_verification_checks_pinned_maps() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        let bpf_dir = tmp.path().join("bpf_pin");

        let err = layout.verify_xdp_environment(&bpf_dir).unwrap_err();
        assert!(matches!(err, LayoutError::MissingBpfPinDir { .. }));

        fs::create_dir_all(&bpf_dir).expect("create bpf_dir");
        let err = layout.verify_xdp_environment(&bpf_dir).unwrap_err();
        assert!(matches!(err, LayoutError::MissingBpfMap { .. }));

        for map_name in EXPECTED_BPF_MAPS {
            fs::write(bpf_dir.join(map_name), b"").expect("create dummy map file");
        }
        layout
            .verify_xdp_environment(&bpf_dir)
            .expect("all maps present");
    }
}
