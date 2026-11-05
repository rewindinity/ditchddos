pub mod algebra;
mod parser;
mod snapshot;

use crate::layout::DirectoryLayout;
use arc_swap::{ArcSwap, Guard};
use std::collections::HashMap;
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSetReloadReport {
    pub generation: u64,
    pub sets: usize,
    pub ipv4_prefixes: usize,
    pub ipv6_prefixes: usize,
    pub invalid_lines: usize,
    pub elapsed: Duration,
}

type IpSetSources = [(IpSetCategory, PathBuf); 4];

#[derive(Debug)]
struct Inner {
    sources: IpSetSources,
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
        ];

        let (snapshot, _) = build_off_runtime(sources.clone(), 1).await?;
        Ok(Self {
            inner: Arc::new(Inner {
                sources,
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
        let (snapshot, report) = build_off_runtime(sources, generation).await?;

        self.inner.current.store(Arc::new(snapshot));
        self.inner.changes.send_replace(());
        Ok(report)
    }
}

async fn build_off_runtime(
    sources: IpSetSources,
    generation: u64,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    tokio::task::spawn_blocking(move || build_snapshot(&sources, generation)).await?
}

fn build_snapshot(
    sources: &IpSetSources,
    generation: u64,
) -> Result<(IpSetSnapshot, IpSetReloadReport), IpSetError> {
    let started = Instant::now();

    let mut loaded = Vec::new();
    for (category, dir) in sources {
        load_category(*category, dir, &mut loaded)?;
    }

    let snapshot = IpSetSnapshot::build(generation, loaded);
    let (ipv4_prefixes, ipv6_prefixes) = snapshot.prefix_counts();
    let report = IpSetReloadReport {
        generation,
        sets: snapshot.sets().len(),
        ipv4_prefixes,
        ipv6_prefixes,
        invalid_lines: snapshot.sets().iter().map(|set| set.invalid_lines).sum(),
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
    loaded: &mut Vec<LoadedSet>,
) -> Result<(), IpSetError> {
    let mut seen: HashMap<String, PathBuf> = HashMap::new();

    for path in list_cidr_files(dir)? {
        let set = load_set(category, path)?;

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
    let name = match category {
        IpSetCategory::GeoIp => stem.to_ascii_uppercase(),
        IpSetCategory::Malicious | IpSetCategory::Uptime | IpSetCategory::Proxies => {
            stem.into_owned()
        }
    };

    Ok(LoadedSet {
        info: IpSetInfo {
            category,
            name,
            path,
            ipv4_prefixes: 0,
            ipv6_prefixes: 0,
            invalid_lines: parsed.invalid_lines,
        },
        networks: parsed.networks,
    })
}
