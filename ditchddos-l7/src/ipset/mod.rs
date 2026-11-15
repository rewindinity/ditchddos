pub mod algebra;
mod parser;
mod snapshot;

use crate::layout::DirectoryLayout;
use arc_swap::{ArcSwap, Guard};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

use ip_network::IpNetwork;

pub use algebra::{RangeSet, range_to_networks};
pub(crate) use parser::{CidrLine, classify_cidr_line};
pub use parser::{
    InvalidCidrLine, ParsedCidrList, parse_cidr_entry, parse_cidr_list, parse_range_entry,
};
pub use snapshot::{IpSetCategory, IpSetInfo, IpSetLookup, IpSetSnapshot};

use snapshot::LoadedSet;
pub(crate) use snapshot::strip_cidr_suffix;

#[derive(Debug, Error)]
pub enum IpSetError {
    #[error("failed to list IP set directory `{path}`: {source}")]
    ReadDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read IP set file `{path}`: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Usually a failed download that left an HTML error page in place of the list.
    #[error(
        "IP set file `{path}` has no valid entries among {invalid_lines} data lines (line {}: {:?})",
        first_invalid.line,
        first_invalid.text
    )]
    NoValidEntries {
        path: PathBuf,
        invalid_lines: usize,
        first_invalid: InvalidCidrLine,
    },

    #[error("IP set files `{first}` and `{second}` both define set `{name}`")]
    DuplicateSet {
        name: String,
        first: PathBuf,
        second: PathBuf,
    },

    #[error("IP set loader task failed: {0}")]
    LoaderTask(#[from] tokio::task::JoinError),

    #[error("User-Agent sets: {0}")]
    Agents(#[from] crate::agents::AgentSetError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSetReloadReport {
    pub generation: u64,
    pub sets: usize,
    pub ipv4_prefixes: usize,
    pub ipv6_prefixes: usize,
    pub invalid_lines: usize,
    pub agent_patterns: usize,
    pub elapsed: Duration,
}

type IpSetSources = [(IpSetCategory, PathBuf); 6];
/// Category and lower-cased name.
pub type SetKey = (IpSetCategory, String);

#[derive(Debug)]
struct Inner {
    sources: IpSetSources,
    agents_dir: Option<PathBuf>,
    xdp_only: ArcSwap<BTreeSet<SetKey>>,
    current: ArcSwap<IpSetSnapshot>,
    /// Stops a slower, older reload from overwriting the result of a newer one.
    reload_lock: Mutex<()>,
    changes: watch::Sender<()>,
}

#[derive(Debug, Clone)]
pub struct IpSetManager {
    inner: Arc<Inner>,
}

impl IpSetManager {
    pub async fn load_from_layout(layout: &DirectoryLayout) -> Result<Self, IpSetError> {
        let sources = [
            (
                IpSetCategory::GeoIp,
                layout.ipsets_geoip_dir().to_path_buf(),
            ),
            (
                IpSetCategory::Malicious,
                layout.ipsets_malicious_dir().to_path_buf(),
            ),
            (
                IpSetCategory::Uptime,
                layout.ipsets_uptime_dir().to_path_buf(),
            ),
            (
                IpSetCategory::Proxies,
                layout.ipsets_proxies_dir().to_path_buf(),
            ),
            (IpSetCategory::Asn, layout.ipsets_asn_dir().to_path_buf()),
            (IpSetCategory::Bots, layout.ipsets_bots_dir().to_path_buf()),
        ];

        let agents_dir = Some(layout.agents_dir().to_path_buf());
        let (snapshot, _) =
            build_off_runtime(sources.clone(), agents_dir.clone(), BTreeSet::new(), 1).await?;
        Ok(Self {
            inner: Arc::new(Inner {
                sources,
                agents_dir,
                xdp_only: ArcSwap::default(),
                current: ArcSwap::from_pointee(snapshot),
                reload_lock: Mutex::new(()),
                changes: watch::Sender::new(()),
            }),
        })
    }

    /// For background workers that keep state derived from the sets. Request handling reads the
    /// pointer instead.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.inner.changes.subscribe()
    }

    #[inline]
    #[must_use]
    pub fn load(&self) -> Guard<Arc<IpSetSnapshot>> {
        self.inner.current.load()
    }

    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> Arc<IpSetSnapshot> {
        self.inner.current.load_full()
    }

    /// Swaps in the new snapshot only if every set loads, because a partial list replacing a good
    /// one would silently remove protection.
    pub async fn reload(&self) -> Result<IpSetReloadReport, IpSetError> {
        let _serialized = self.inner.reload_lock.lock().await;

        let generation = self.load().generation() + 1;
        let sources = self.inner.sources.clone();
        let agents_dir = self.inner.agents_dir.clone();
        let xdp_only = BTreeSet::clone(&self.inner.xdp_only.load());
        let (snapshot, report) =
            build_off_runtime(sources, agents_dir, xdp_only, generation).await?;

        self.inner.current.store(Arc::new(snapshot));
        self.inner.changes.send_replace(());
        Ok(report)
    }

    /// Leaves these sets out of the L7 table from now on, and reloads if that changes anything.
    /// A failed reload keeps the previous choice, so the next call tries again.
    pub async fn set_xdp_only(&self, sets: BTreeSet<SetKey>) -> Result<bool, IpSetError> {
        if **self.inner.xdp_only.load() == sets {
            return Ok(false);
        }
        let previous = self.inner.xdp_only.swap(Arc::new(sets));
        match self.reload().await {
            Ok(_) => Ok(true),
            Err(err) => {
                self.inner.xdp_only.store(previous);
                Err(err)
            }
        }
    }

    #[must_use]
    pub fn xdp_only(&self) -> Arc<BTreeSet<SetKey>> {
        self.inner.xdp_only.load_full()
    }
}

async fn build_off_runtime(
    sources: IpSetSources,
    agents_dir: Option<PathBuf>,
    xdp_only: BTreeSet<SetKey>,
    generation: u64,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    tokio::task::spawn_blocking(move || {
        build_snapshot(&sources, agents_dir.as_deref(), &xdp_only, generation)
    })
    .await?
}

fn build_snapshot(
    sources: &IpSetSources,
    agents_dir: Option<&Path>,
    xdp_only: &BTreeSet<SetKey>,
    generation: u64,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    let started = Instant::now();

    let mut loaded = Vec::new();
    for (category, dir) in sources {
        load_category(*category, dir, xdp_only, &mut loaded)?;
    }

    let agents = match agents_dir {
        Some(dir) => Arc::new(crate::agents::AgentSnapshot::build(
            crate::agents::load_dir(dir)?,
        )?),
        None => crate::agents::AgentSnapshot::builtin(),
    };
    let agent_patterns = agents.sets().iter().map(|set| set.patterns).sum();
    let snapshot = IpSetSnapshot::build(generation, loaded).with_agents(agents);
    let (ipv4_prefixes, ipv6_prefixes) = snapshot.prefix_counts();
    let report = IpSetReloadReport {
        generation,
        sets: snapshot.sets().len(),
        ipv4_prefixes,
        ipv6_prefixes,
        invalid_lines: snapshot.sets().iter().map(|set| set.invalid_lines).sum(),
        agent_patterns,
        elapsed: started.elapsed(),
    };

    info!(
        generation,
        sets = report.sets,
        ipv4_prefixes,
        ipv6_prefixes,
        invalid_lines = report.invalid_lines,
        elapsed_ms = report.elapsed.as_millis(),
        "Loaded IP sets into the LPM table"
    );

    Ok((snapshot, report))
}

fn load_category(
    category: IpSetCategory,
    dir: &Path,
    xdp_only: &BTreeSet<SetKey>,
    loaded: &mut Vec<LoadedSet>,
) -> Result<(), IpSetError> {
    let mut seen: HashMap<String, PathBuf> = HashMap::new();

    for path in list_cidr_files(dir)? {
        let stem = path.file_stem().unwrap_or_default().to_string_lossy();
        let set = if xdp_only.contains(&(category, stem.to_ascii_lowercase())) {
            LoadedSet {
                info: IpSetInfo {
                    category,
                    name: set_name(category, &stem),
                    path,
                    ipv4_prefixes: 0,
                    ipv6_prefixes: 0,
                    invalid_lines: 0,
                    in_l7: false,
                },
                networks: Vec::new(),
            }
        } else {
            load_set(category, path)?
        };

        // Names are matched case-insensitively, so `pl.cidr` and `PL.cidr` would be ambiguous.
        let key = set.info.name.to_ascii_lowercase();
        if let Some(first) = seen.insert(key, set.info.path.clone()) {
            return Err(IpSetError::DuplicateSet {
                name: set.info.name,
                first,
                second: set.info.path,
            });
        }

        loaded.push(set);
    }

    Ok(())
}

/// Skips dotfiles, which are editor artifacts (`.#PL.cidr`). Dangling symlinks are kept so that they
/// fail as unreadable files instead of silently dropping a list.
fn list_cidr_files(dir: &Path) -> Result<Vec<PathBuf>, IpSetError> {
    let read_dir_error = |source| IpSetError::ReadDir {
        path: dir.to_path_buf(),
        source,
    };

    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(read_dir_error)? {
        let path = entry.map_err(read_dir_error)?.path();

        let hidden = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        let is_cidr = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("cidr"));

        if !hidden && is_cidr && !path.is_dir() {
            files.push(path);
        }
    }

    files.sort();
    Ok(files)
}

fn parse_file(path: &Path) -> Result<ParsedCidrList, IpSetError> {
    let bytes = fs::read(path).map_err(|source| IpSetError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    // Lossy, because list headers are often Latin-1. Damaged entries still fail to parse.
    let parsed = parse_cidr_list(&String::from_utf8_lossy(&bytes));

    match parsed.first_invalid {
        Some(first_invalid) if parsed.networks.is_empty() => Err(IpSetError::NoValidEntries {
            path: path.to_path_buf(),
            invalid_lines: parsed.invalid_lines,
            first_invalid,
        }),
        _ => Ok(parsed),
    }
}

pub(crate) fn read_networks(path: &Path) -> Result<Vec<IpNetwork>, IpSetError> {
    Ok(parse_file(path)?.networks)
}

/// Line by line, for lists too large to hold twice. Returns how many prefixes it passed on; a
/// file with no valid entry fails as a reload would, after `each` saw nothing.
pub(crate) fn read_networks_with(
    path: &Path,
    mut each: impl FnMut(IpNetwork),
) -> Result<usize, IpSetError> {
    use std::io::BufRead;
    let read_error = |source| IpSetError::ReadFile {
        path: path.to_path_buf(),
        source,
    };
    let mut reader =
        std::io::BufReader::with_capacity(256 * 1024, fs::File::open(path).map_err(read_error)?);
    let (mut count, mut invalid_lines, mut first_invalid) = (0, 0, None);
    let mut line = Vec::new();
    for number in 1.. {
        line.clear();
        if reader.read_until(b'\n', &mut line).map_err(read_error)? == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        let text = if number == 1 {
            text.trim_start_matches('\u{feff}')
        } else {
            &text
        };
        match classify_cidr_line(text) {
            CidrLine::Blank => {}
            CidrLine::Network(network) => {
                count += 1;
                each(network);
            }
            CidrLine::Range(start, end) => {
                for network in range_to_networks(start, end).unwrap_or_default() {
                    count += 1;
                    each(network);
                }
            }
            CidrLine::Invalid(entry) => {
                invalid_lines += 1;
                first_invalid.get_or_insert_with(|| InvalidCidrLine {
                    line: number,
                    text: entry.chars().take(64).collect(),
                });
            }
        }
    }
    match first_invalid {
        Some(first_invalid) if count == 0 => Err(IpSetError::NoValidEntries {
            path: path.to_path_buf(),
            invalid_lines,
            first_invalid,
        }),
        _ => Ok(count),
    }
}

fn load_set(category: IpSetCategory, path: PathBuf) -> Result<LoadedSet, IpSetError> {
    let parsed = parse_file(&path)?;

    if let Some(first_invalid) = parsed.first_invalid {
        warn!(
            path = %path.display(),
            invalid_lines = parsed.invalid_lines,
            first_line = first_invalid.line,
            first_text = ?first_invalid.text,
            "Skipped unparseable lines in IP set file"
        );
    }

    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    Ok(LoadedSet {
        info: IpSetInfo {
            category,
            name: set_name(category, &stem),
            path,
            ipv4_prefixes: 0,
            ipv6_prefixes: 0,
            invalid_lines: parsed.invalid_lines,
            in_l7: true,
        },
        networks: parsed.networks,
    })
}

pub(crate) fn set_name(category: IpSetCategory, stem: &str) -> String {
    match category {
        IpSetCategory::GeoIp => stem.to_ascii_uppercase(),
        IpSetCategory::Asn => asn_set_name(stem).unwrap_or_else(|| stem.to_owned()),
        IpSetCategory::Malicious
        | IpSetCategory::Uptime
        | IpSetCategory::Proxies
        | IpSetCategory::Bots => stem.to_owned(),
    }
}

const MAX_GROUP_NAME_BYTES: usize = 64;

/// `16509`, `as16509` or `AS16509.cidr`. Zero and 4294967295 are reserved, so never announced.
#[must_use]
pub fn asn_number(raw: &str) -> Option<u32> {
    let raw = strip_cidr_suffix(raw.trim());
    let digits = match raw.get(..2) {
        Some(prefix) if prefix.eq_ignore_ascii_case("as") => &raw[2..],
        _ => raw,
    };
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| *n != 0 && *n != u32::MAX)
}

/// A group name as configured: letters, digits, dashes and underscores, kept in lower case.
#[must_use]
pub fn asn_group_name(raw: &str) -> Option<String> {
    let valid = !raw.is_empty()
        && raw.len() <= MAX_GROUP_NAME_BYTES
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    valid.then(|| raw.to_ascii_lowercase())
}

/// The set name an ASN rule, list entry or file names: `AS<n>` for an AS, `group-<name>` for a
/// group written `group:<name>` or `group-<name>`.
#[must_use]
pub fn asn_set_name(raw: &str) -> Option<String> {
    let raw = strip_cidr_suffix(raw.trim());
    if let Some(prefix) = raw.get(..6)
        && (prefix.eq_ignore_ascii_case("group:") || prefix.eq_ignore_ascii_case("group-"))
    {
        return asn_group_name(&raw[6..]).map(|group| format!("group-{group}"));
    }
    asn_number(raw).map(|number| format!("AS{number}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_names_read_numbers_and_groups_in_any_spelling() {
        for (raw, want) in [
            ("16509", Some("AS16509")),
            ("as16509", Some("AS16509")),
            (" AS16509.cidr ", Some("AS16509")),
            ("AS4294967294", Some("AS4294967294")),
            ("group:Hosting", Some("group-hosting")),
            ("GROUP-cdn_1", Some("group-cdn_1")),
            ("AS0", None),
            ("AS4294967295", None),
            ("AS+1", None),
            ("AS", None),
            ("ASIA", None),
            ("group:", None),
            ("group:a.b", None),
            ("group:a/b", None),
        ] {
            assert_eq!(asn_set_name(raw).as_deref(), want, "{raw:?}");
        }
        assert_eq!(set_name(IpSetCategory::Asn, "as13335"), "AS13335");
        assert_eq!(set_name(IpSetCategory::Asn, "office"), "office");
    }

    #[test]
    fn streaming_a_list_reads_what_a_reload_reads() {
        let dir = tempfile::TempDir::new().expect("dir");
        let path = dir.path().join("x.cidr");
        fs::write(
            &path,
            "\u{feff}45.1.1.1\r\n# c\n45.2.0.0/16 ; note\n46.1.1.1-46.1.1.2\nnope\n2a01::/32",
        )
        .expect("write");
        let mut streamed = Vec::new();
        let count = read_networks_with(&path, |network| streamed.push(network)).expect("read");
        assert_eq!(streamed, read_networks(&path).expect("whole"));
        assert_eq!(count, 5);

        fs::write(&path, "<html>\n</html>\n").expect("garbage");
        let mut seen = 0;
        let err = read_networks_with(&path, |_| seen += 1).expect_err("garbage");
        assert!(matches!(
            err,
            IpSetError::NoValidEntries {
                invalid_lines: 2,
                ..
            }
        ));
        assert_eq!(seen, 0);
        fs::write(&path, "").expect("empty");
        assert_eq!(read_networks_with(&path, |_| {}).expect("empty"), 0);
    }
}
