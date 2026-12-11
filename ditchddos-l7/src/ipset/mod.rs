pub mod algebra;
mod parser;
mod snapshot;

use crate::layout::DirectoryLayout;
use arc_swap::{ArcSwap, Guard};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

use ip_network::IpNetwork;

pub use algebra::{RangeSet, range_cover_len, range_to_networks};
pub(crate) use parser::{CidrLine, classify_cidr_line};
pub use parser::{
    CidrListCheck, InvalidCidrLine, MAX_FEED_PREFIXES, MAX_NODE_PREFIXES, MAX_SET_PREFIXES,
    ParsedCidrList, check_cidr_list, cidr_list_acceptable, cidr_list_prefixes, parse_cidr_entry,
    parse_cidr_list, parse_range_entry,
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

    #[error("IP set file `{path}` expands to more than {limit} prefixes")]
    TooManyPrefixes { path: PathBuf, limit: usize },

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
    built: std::sync::Mutex<Option<Built>>,
    parsed: ParseCache,
}

/// Each list file's networks as last parsed, so that a reload parses only the files that changed.
/// It holds a second copy of every list, which is what a rebuild after one feed refresh saves.
type ParseCache = Arc<std::sync::Mutex<HashMap<PathBuf, ParsedFile>>>;

#[derive(Debug)]
struct ParsedFile {
    stamp: FileStamp,
    networks: Arc<[IpNetwork]>,
    invalid_lines: usize,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        path: path.to_path_buf(),
        len: meta.len(),
        modified: meta.modified().ok(),
        changed: (meta.ctime(), meta.ctime_nsec()),
        ino: meta.ino(),
    })
}

/// What the current snapshot was built from, so that a reload with nothing changed keeps it.
#[derive(Debug)]
struct Built {
    stamps: Vec<FileStamp>,
    xdp_only: BTreeSet<SetKey>,
    started: SystemTime,
    report: IpSetReloadReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    changed: (i64, i64),
    ino: u64,
}

/// Timestamps are as coarse as the kernel tick, so a file written in the same tick as the last
/// build might have changed without its stamp showing it.
const RACY_WINDOW: Duration = Duration::from_secs(2);

fn stamp_files(sources: &IpSetSources, agents_dir: Option<&Path>) -> Option<Vec<FileStamp>> {
    use std::os::unix::fs::MetadataExt;
    let mut paths = Vec::new();
    for (_, dir) in sources {
        paths.extend(list_cidr_files(dir).ok()?);
    }
    if let Some(dir) = agents_dir {
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let path = entry.ok()?.path();
                    if path.is_dir() {
                        for file in fs::read_dir(&path).ok()? {
                            paths.push(file.ok()?.path());
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let meta = fs::metadata(&path).ok()?;
            Some(FileStamp {
                len: meta.len(),
                modified: meta.modified().ok(),
                changed: (meta.ctime(), meta.ctime_nsec()),
                ino: meta.ino(),
                path,
            })
        })
        .collect()
}

impl Built {
    fn unchanged(&self, stamps: &[FileStamp], xdp_only: &BTreeSet<SetKey>) -> bool {
        let settled = self.started.checked_sub(RACY_WINDOW);
        self.xdp_only == *xdp_only
            && self.stamps == stamps
            && stamps.iter().all(|stamp| {
                matches!((stamp.modified, settled), (Some(modified), Some(settled)) if modified < settled)
            })
    }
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
        let started = SystemTime::now();
        let stamps = {
            let (sources, agents_dir) = (sources.clone(), agents_dir.clone());
            tokio::task::spawn_blocking(move || stamp_files(&sources, agents_dir.as_deref()))
                .await?
        };
        let parsed = ParseCache::default();
        let (snapshot, report) = build_off_runtime(
            sources.clone(),
            agents_dir.clone(),
            BTreeSet::new(),
            1,
            Arc::clone(&parsed),
        )
        .await?;
        let built = stamps.map(|stamps| Built {
            stamps,
            xdp_only: BTreeSet::new(),
            started,
            report,
        });
        Ok(Self {
            inner: Arc::new(Inner {
                sources,
                agents_dir,
                xdp_only: ArcSwap::default(),
                current: ArcSwap::from_pointee(snapshot),
                reload_lock: Mutex::new(()),
                changes: watch::Sender::new(()),
                built: std::sync::Mutex::new(built),
                parsed,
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
        let started = SystemTime::now();
        let stamps = {
            let (sources, agents_dir) = (sources.clone(), agents_dir.clone());
            tokio::task::spawn_blocking(move || stamp_files(&sources, agents_dir.as_deref()))
                .await?
        };
        if let Some(stamps) = &stamps
            && let Some(built) = self.built().as_ref()
            && built.unchanged(stamps, &xdp_only)
        {
            return Ok(IpSetReloadReport {
                elapsed: Duration::ZERO,
                ..built.report.clone()
            });
        }
        let (snapshot, report) = build_off_runtime(
            sources,
            agents_dir,
            xdp_only.clone(),
            generation,
            Arc::clone(&self.inner.parsed),
        )
        .await?;

        self.inner.current.store(Arc::new(snapshot));
        self.inner.changes.send_replace(());
        *self.built() = stamps.map(|stamps| Built {
            stamps,
            xdp_only,
            started,
            report: report.clone(),
        });
        Ok(report)
    }

    fn built(&self) -> std::sync::MutexGuard<'_, Option<Built>> {
        self.inner
            .built
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
    parsed: ParseCache,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    tokio::task::spawn_blocking(move || {
        build_snapshot(
            &sources,
            agents_dir.as_deref(),
            &xdp_only,
            generation,
            &parsed,
        )
    })
    .await?
}

fn build_snapshot(
    sources: &IpSetSources,
    agents_dir: Option<&Path>,
    xdp_only: &BTreeSet<SetKey>,
    generation: u64,
    parsed: &ParseCache,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    let started = Instant::now();

    let mut loaded = Vec::new();
    for (category, dir) in sources {
        load_category(*category, dir, xdp_only, parsed, &mut loaded)?;
    }
    keep_within_node_budget(&mut loaded);
    let listed: std::collections::HashSet<&Path> =
        loaded.iter().map(|set| set.info.path.as_path()).collect();
    parsed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|path, _| listed.contains(path.as_path()));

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

/// Prefixes per set file as of the last build, for [`upload_within_node_budget`].
static NODE_SET_PREFIXES: std::sync::Mutex<Option<HashMap<PathBuf, usize>>> =
    std::sync::Mutex::new(None);

/// Leaves out of the L7 table, in load order, every set that would take the node past
/// [`MAX_NODE_PREFIXES`], so the rest still load; a failed build would keep any change out.
fn keep_within_node_budget(loaded: &mut [LoadedSet]) {
    let counts = keep_within(loaded, MAX_NODE_PREFIXES);
    *NODE_SET_PREFIXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(counts);
}

fn keep_within(loaded: &mut [LoadedSet], limit: usize) -> HashMap<PathBuf, usize> {
    let mut total = 0usize;
    let mut counts = HashMap::new();
    for set in loaded.iter_mut() {
        let len = set.networks.len();
        if total + len > limit {
            tracing::error!(
                set = set.info.name,
                prefixes = len,
                limit,
                "Left an IP set out of the L7 table: this node's sets together would pass the limit"
            );
            set.networks = Arc::from([]);
            counts.insert(set.info.path.clone(), 0);
            continue;
        }
        total += len;
        counts.insert(set.info.path.clone(), len);
    }
    counts
}

/// Whether a set file of `prefixes` at `path` keeps the node within [`MAX_NODE_PREFIXES`], counting
/// the other files as the last build loaded them. Without a build yet, only the file counts.
#[must_use]
pub fn upload_within_node_budget(path: &Path, prefixes: usize) -> bool {
    let counts = NODE_SET_PREFIXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    fits(counts.as_ref(), path, prefixes, MAX_NODE_PREFIXES)
}

fn fits(
    counts: Option<&HashMap<PathBuf, usize>>,
    path: &Path,
    prefixes: usize,
    limit: usize,
) -> bool {
    let others: usize = counts.map_or(0, |counts| {
        counts
            .iter()
            .filter(|(known, _)| known.as_path() != path)
            .map(|(_, count)| count)
            .sum()
    });
    others + prefixes <= limit
}

fn load_category(
    category: IpSetCategory,
    dir: &Path,
    xdp_only: &BTreeSet<SetKey>,
    parsed: &ParseCache,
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
                networks: Arc::from([]),
            }
        } else {
            load_set(category, path, parsed)?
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
    if parsed.too_many_prefixes {
        return Err(IpSetError::TooManyPrefixes {
            path: path.to_path_buf(),
            limit: MAX_FEED_PREFIXES,
        });
    }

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
        let classified = classify_cidr_line(text);
        if count + classified.cost() > MAX_FEED_PREFIXES {
            return Err(IpSetError::TooManyPrefixes {
                path: path.to_path_buf(),
                limit: MAX_FEED_PREFIXES,
            });
        }
        match classified {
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

fn load_set(
    category: IpSetCategory,
    path: PathBuf,
    cache: &ParseCache,
) -> Result<LoadedSet, IpSetError> {
    let lock = || {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let stamp = file_stamp(&path);
    let cached = stamp.as_ref().and_then(|stamp| {
        lock()
            .get(&path)
            .filter(|known| known.stamp == *stamp)
            .map(|known| (Arc::clone(&known.networks), known.invalid_lines))
    });
    let (networks, invalid_lines) = match cached {
        Some(hit) => hit,
        None => {
            let parsed = parse_file(&path)?;
            if let Some(first_invalid) = &parsed.first_invalid {
                warn!(
                    path = %path.display(),
                    invalid_lines = parsed.invalid_lines,
                    first_line = first_invalid.line,
                    first_text = ?first_invalid.text,
                    "Skipped unparseable lines in IP set file"
                );
            }
            let networks: Arc<[IpNetwork]> = parsed.networks.into();
            // A file changed in the same timestamp tick could look unchanged later.
            let settled = stamp.as_ref().is_some_and(|stamp| {
                stamp
                    .modified
                    .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                    .is_some_and(|age| age >= RACY_WINDOW)
            });
            if let Some(stamp) = stamp.filter(|_| settled)
                && file_stamp(&path).as_ref() == Some(&stamp)
            {
                lock().insert(
                    path.clone(),
                    ParsedFile {
                        stamp,
                        networks: Arc::clone(&networks),
                        invalid_lines: parsed.invalid_lines,
                    },
                );
            }
            (networks, parsed.invalid_lines)
        }
    };

    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    Ok(LoadedSet {
        info: IpSetInfo {
            category,
            name: set_name(category, &stem),
            path,
            ipv4_prefixes: 0,
            ipv6_prefixes: 0,
            invalid_lines,
            in_l7: true,
        },
        networks,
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
    fn sets_past_the_node_budget_are_left_out_and_uploads_counted_against_it() {
        let set = |name: &str, len: u32| LoadedSet {
            info: IpSetInfo {
                category: IpSetCategory::Malicious,
                name: name.to_string(),
                path: PathBuf::from(format!("/sets/{name}.cidr")),
                ipv4_prefixes: 0,
                ipv6_prefixes: 0,
                invalid_lines: 0,
                in_l7: true,
            },
            networks: (0..len)
                .map(|n| IpNetwork::from(std::net::Ipv4Addr::from(0x0a00_0000 + n)))
                .collect(),
        };
        let mut loaded = vec![set("a", 6), set("b", 5), set("c", 4)];
        let counts = keep_within(&mut loaded, 10);
        let lens: Vec<usize> = loaded.iter().map(|set| set.networks.len()).collect();
        assert_eq!(
            lens,
            [6, 0, 4],
            "the set that would pass the limit is left out"
        );

        let path = |name: &str| PathBuf::from(format!("/sets/{name}.cidr"));
        assert!(
            fits(Some(&counts), &path("a"), 6, 10),
            "a replacement frees its own count"
        );
        assert!(!fits(Some(&counts), &path("b"), 1, 10));
        assert!(fits(Some(&counts), &path("c"), 4, 10));
        assert!(!fits(Some(&counts), &path("new"), 1, 10));
        assert!(fits(None, &path("new"), 10, 10));
    }

    #[test]
    fn a_rebuild_parses_only_the_files_that_changed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        let geoip = layout.ipsets_geoip_dir().to_path_buf();
        let old = SystemTime::now() - Duration::from_secs(3600);
        let write = |name: &str, body: &str| {
            let path = geoip.join(name);
            fs::write(&path, body).expect("write");
            fs::File::options()
                .append(true)
                .open(&path)
                .and_then(|file| file.set_modified(old))
                .expect("backdate");
            path
        };
        let pl = write("PL.cidr", "192.0.2.0/24\n");
        let de = write("DE.cidr", "198.51.100.0/24\n");
        let sources = IpSetSources::from(std::array::from_fn(|n| {
            let category = [
                IpSetCategory::GeoIp,
                IpSetCategory::Malicious,
                IpSetCategory::Uptime,
                IpSetCategory::Proxies,
                IpSetCategory::Asn,
                IpSetCategory::Bots,
            ][n];
            let dir = if n == 0 {
                geoip.clone()
            } else {
                tmp.path().join(format!("empty-{n}"))
            };
            fs::create_dir_all(&dir).expect("dir");
            (category, dir)
        }));
        let cache = ParseCache::default();
        let held = |path: &Path| {
            Arc::clone(
                &cache
                    .lock()
                    .expect("cache")
                    .get(path)
                    .expect("cached")
                    .networks,
            )
        };

        build_snapshot(&sources, None, &BTreeSet::new(), 1, &cache).expect("first");
        let (pl_first, de_first) = (held(&pl), held(&de));
        write("DE.cidr", "203.0.113.0/24\n");
        let (snapshot, _) =
            build_snapshot(&sources, None, &BTreeSet::new(), 2, &cache).expect("second");

        assert!(
            Arc::ptr_eq(&pl_first, &held(&pl)),
            "unchanged, so not parsed again"
        );
        assert!(!Arc::ptr_eq(&de_first, &held(&de)));
        assert_eq!(
            snapshot
                .lookup("203.0.113.9".parse().expect("ip"))
                .country(),
            Some("DE")
        );
        fs::remove_file(&pl).expect("remove");
        build_snapshot(&sources, None, &BTreeSet::new(), 3, &cache).expect("third");
        assert!(!cache.lock().expect("cache").contains_key(&pl));
    }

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
