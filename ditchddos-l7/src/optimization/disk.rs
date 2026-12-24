use super::cache::{
    ByteRangeSpec, CacheKey, CacheVariant, CachedResponse, client_conditional_matches,
    parse_byte_range,
};
use super::gzip::has_non_identity_encoding;
use crate::config::DiskCacheConfig;
use bytes::Bytes;
use dashmap::DashMap;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, HeaderMap, HeaderName,
    HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE,
};
use http::{Method, StatusCode};
use ring::digest::{Context, SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tracing::{info, warn};

const MAGIC: &[u8; 8] = b"DDCACHE1";
const MAX_HEADER_BYTES: u32 = 1024 * 1024;
const OBJECT_SUFFIX: &str = ".obj";
const TEMP_SUFFIX: &str = ".tmp";
/// Hits move the file's mtime at most this often; the next start orders the LRU by it.
const TOUCH_EVERY: Duration = Duration::from_secs(60);
const PREFIX_BYTES: usize = 8 + 4 + 32;
/// Writes beyond this many at once are dropped, so a miss flood cannot queue bodies on the
/// blocking pool.
const MAX_CONCURRENT_WRITES: usize = 4;
/// Slots remembering keys missed once; an object is written on its second miss.
const DOORKEEPER_SLOTS: usize = 1 << 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredKey {
    domain: String,
    host: String,
    uri: String,
    gzip: bool,
    /// Codings added after `gzip`; older entries lack the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    coding: Option<String>,
    extra: Vec<(String, String)>,
}

impl From<&CacheKey> for StoredKey {
    fn from(key: &CacheKey) -> Self {
        Self {
            domain: key.domain.to_string(),
            host: key.host.clone(),
            uri: key.uri.clone(),
            gzip: key.variant == CacheVariant::Gzip,
            coding: matches!(key.variant, CacheVariant::Brotli | CacheVariant::Zstd)
                .then(|| key.variant.label().to_owned()),
            extra: key.extra.clone(),
        }
    }
}

impl StoredKey {
    /// The same as comparing with `StoredKey::from(key)`, without copying the key.
    fn matches(&self, key: &CacheKey) -> bool {
        self.domain == *key.domain
            && self.host == key.host
            && self.uri == key.uri
            && self.gzip == (key.variant == CacheVariant::Gzip)
            && self.coding.as_deref()
                == matches!(key.variant, CacheVariant::Brotli | CacheVariant::Zstd)
                    .then(|| key.variant.label())
            && self.extra == key.extra
    }
}

impl From<StoredKey> for CacheKey {
    fn from(key: StoredKey) -> Self {
        let variant = match key.coding.as_deref() {
            Some("br") => CacheVariant::Brotli,
            Some("zstd") => CacheVariant::Zstd,
            _ if key.gzip => CacheVariant::Gzip,
            _ => CacheVariant::Identity,
        };
        Self::new(key.domain.into(), key.host, key.uri, key.extra, variant)
    }
}

#[derive(Serialize, Deserialize)]
struct Header {
    key: StoredKey,
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    created_unix_ms: u64,
    ttl_ms: u64,
    store_ttl_ms: u64,
    tags: Vec<String>,
    rule_id: String,
    body_len: u64,
    raw_body_len: Option<u64>,
}

impl Header {
    fn expires_unix_ms(&self) -> u64 {
        self.created_unix_ms.saturating_add(self.store_ttl_ms)
    }

    fn file_len(&self, header_bytes: usize) -> u64 {
        (PREFIX_BYTES + header_bytes) as u64 + self.body_len + self.raw_body_len.unwrap_or_default()
    }
}

struct Meta {
    file: PathBuf,
    size: u64,
    expires_unix_ms: u64,
    tags: Vec<String>,
    /// Unix milliseconds of the last hit, written only when it moves, so that a hot object's hits
    /// share the index under a read lock.
    last_used_ms: AtomicU64,
    touched_ms: AtomicU64,
}

impl Meta {
    fn used(&self, now_ms: u64) {
        if self.last_used_ms.load(Ordering::Relaxed) < now_ms {
            self.last_used_ms.store(now_ms, Ordering::Relaxed);
        }
    }

    /// Claims the file touch for this period, so that only one hit does it.
    fn claim_touch(&self, now_ms: u64) -> bool {
        let last = self.touched_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last) >= millis(TOUCH_EVERY)
            && self
                .touched_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

#[derive(Default)]
struct Index {
    entries: HashMap<CacheKey, Meta>,
    total: u64,
}

impl Index {
    fn remove(&mut self, key: &CacheKey) -> Option<Meta> {
        let meta = self.entries.remove(key)?;
        self.total = self.total.saturating_sub(meta.size);
        Some(meta)
    }

    /// The least recently used objects, down to nine tenths of the tier's size at once, so that
    /// the scan for them is paid once per batch rather than per insert. Empty while `more` fits.
    fn victims(&self, more: u64, max_bytes: u64) -> Vec<Victim> {
        if self.total.saturating_add(more) <= max_bytes {
            return Vec::new();
        }
        let target = (max_bytes - max_bytes / 10).saturating_sub(more);
        let mut by_age: Vec<(u64, &CacheKey, u64)> = self
            .entries
            .iter()
            .map(|(key, meta)| (meta.last_used_ms.load(Ordering::Relaxed), key, meta.size))
            .collect();
        by_age.sort_unstable_by_key(|(used, _, _)| *used);
        let mut left = self.total;
        by_age
            .into_iter()
            .take_while(|(_, _, size)| {
                let going = left > target;
                left = left.saturating_sub(*size);
                going
            })
            .map(|(used, key, _)| (key.clone(), used))
            .collect()
    }

    /// Returns the files that no longer belong to any entry, with the keys they held. `victims`
    /// were chosen before the index was locked, so one used or replaced since then stays.
    fn insert(
        &mut self,
        key: CacheKey,
        meta: Meta,
        max_bytes: u64,
        victims: Vec<Victim>,
    ) -> Vec<(CacheKey, PathBuf)> {
        let mut unused: Vec<(CacheKey, PathBuf)> = self
            .remove(&key)
            .map(|old| (key.clone(), old.file))
            .into_iter()
            .collect();
        self.evict(victims, &mut unused);
        // Only when other inserts or hits came between.
        let rest = self.victims(meta.size, max_bytes);
        self.evict(rest, &mut unused);
        self.total = self.total.saturating_add(meta.size);
        self.entries.insert(key, meta);
        unused
    }

    fn evict(&mut self, victims: Vec<Victim>, unused: &mut Vec<(CacheKey, PathBuf)>) {
        for (key, used) in victims {
            let idle = self
                .entries
                .get(&key)
                .is_some_and(|meta| meta.last_used_ms.load(Ordering::Relaxed) == used);
            if idle && let Some(evicted) = self.remove(&key) {
                unused.push((key, evicted.file));
            }
        }
    }
}

/// An object to evict, and when it was last used.
type Victim = (CacheKey, u64);

/// Large cached objects in files, one per object, so that they cost no memory until requested.
/// Each file starts with a header guarded by its own SHA-256 and holding the full key, and is
/// written under a fresh name and renamed, so a reader never sees a partial or reused file.
pub(crate) struct DiskTier {
    dir: PathBuf,
    max_bytes: u64,
    ram_max_object_bytes: u64,
    index: RwLock<Index>,
    /// Requests for one object share its body while any of them holds it.
    loaded: DashMap<CacheKey, (PathBuf, Weak<CachedResponse>)>,
    /// One reader per object; the others wait and share what it read.
    loading: DashMap<CacheKey, Arc<tokio::sync::Mutex<()>>>,
    /// Objects being written, served from memory until the index has them.
    pending: DashMap<CacheKey, Arc<CachedResponse>>,
    writes: Arc<Semaphore>,
    doorkeeper: Box<[AtomicU64]>,
    hasher: RandomState,
    /// In the name of every file this process writes, so the start-up scan can tell them apart.
    own_mark: String,
    random: SystemRandom,
}

/// What a request needs that a header, or a slice of the body, can answer without reading the
/// whole object.
#[derive(Clone)]
pub(crate) struct DiskProbe {
    head: bool,
    headers: HeaderMap,
}

impl DiskProbe {
    pub(crate) fn of(method: &Method, req_headers: &HeaderMap) -> Option<Self> {
        let head = *method == Method::HEAD;
        if !head && *method != Method::GET {
            return None;
        }
        let mut headers = HeaderMap::new();
        for name in [IF_NONE_MATCH, IF_MODIFIED_SINCE, RANGE, IF_RANGE] {
            for value in req_headers.get_all(&name) {
                headers.append(name.clone(), value.clone());
            }
        }
        (head || !headers.is_empty()).then_some(Self { head, headers })
    }
}

/// Builds the `DiskProbe` only when a lookup reaches the disk, at most once per request.
pub(crate) struct LazyProbe<'a> {
    method: &'a Method,
    req_headers: &'a HeaderMap,
    built: OnceLock<Option<DiskProbe>>,
}

impl<'a> LazyProbe<'a> {
    pub(crate) fn new(method: &'a Method, req_headers: &'a HeaderMap) -> Self {
        Self {
            method,
            req_headers,
            built: OnceLock::new(),
        }
    }

    pub(crate) fn get(&self) -> Option<&DiskProbe> {
        self.built
            .get_or_init(|| DiskProbe::of(self.method, self.req_headers))
            .as_ref()
    }
}

struct LoadGate<'a> {
    loading: &'a DashMap<CacheKey, Arc<tokio::sync::Mutex<()>>>,
    key: &'a CacheKey,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for LoadGate<'_> {
    fn drop(&mut self) {
        self.loading.remove_if(self.key, |_, gate| {
            Arc::ptr_eq(gate, &self.gate) && Arc::strong_count(gate) <= 2
        });
    }
}

impl std::fmt::Debug for DiskTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskTier")
            .field("dir", &self.dir)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl DiskTier {
    /// Creates the directory and indexes what an earlier run left there, in a thread of its own,
    /// so that a large cache does not hold up the start.
    pub(crate) fn open(config: &DiskCacheConfig) -> io::Result<Arc<Self>> {
        fs::create_dir_all(&config.path)?;
        let probe = config.path.join(format!(".probe{TEMP_SUFFIX}"));
        File::create(&probe)?;
        fs::remove_file(&probe)?;

        let tier = Arc::new(Self {
            dir: config.path.clone(),
            max_bytes: config.max_bytes,
            ram_max_object_bytes: config.ram_max_object_bytes,
            index: RwLock::new(Index::default()),
            loaded: DashMap::new(),
            loading: DashMap::new(),
            pending: DashMap::new(),
            writes: Arc::new(Semaphore::new(MAX_CONCURRENT_WRITES)),
            doorkeeper: (0..DOORKEEPER_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            hasher: RandomState::new(),
            random: SystemRandom::new(),
            own_mark: own_mark(),
        });
        let scanning = Arc::clone(&tier);
        std::thread::Builder::new()
            .name("cache-disk-scan".to_string())
            .spawn(move || scanning.scan())?;
        Ok(tier)
    }

    pub(crate) const fn ram_max_object_bytes(&self) -> u64 {
        self.ram_max_object_bytes
    }

    pub(crate) const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    #[cfg(test)]
    fn stored_bytes(&self) -> u64 {
        self.read().total
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.read().entries.len()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Index> {
        self.index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock(&self) -> std::sync::RwLockWriteGuard<'_, Index> {
        self.index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) async fn get(
        self: &Arc<Self>,
        key: &CacheKey,
        probe: Option<&DiskProbe>,
    ) -> Option<Arc<CachedResponse>> {
        let now_ms = unix_ms();
        let (file, touch) = {
            let index = self.read();
            let Some(meta) = index.entries.get(key) else {
                drop(index);
                return self.pending.get(key).map(|entry| Arc::clone(entry.value()));
            };
            if meta.expires_unix_ms <= now_ms {
                drop(index);
                let mut index = self.lock();
                let expired = index
                    .entries
                    .get(key)
                    .is_some_and(|meta| meta.expires_unix_ms <= now_ms)
                    .then(|| index.remove(key).map(|meta| meta.file))
                    .flatten();
                drop(index);
                self.loaded.remove(key);
                self.delete_later(expired.into_iter().collect());
                return None;
            }
            meta.used(now_ms);
            (meta.file.clone(), meta.claim_touch(now_ms))
        };
        if touch {
            touch_later(file.clone());
        }

        if let Some(shared) = self.shared(key, &file) {
            return Some(shared);
        }

        if let Some(probe) = probe {
            let (path, wanted, probe) = (file.clone(), key.clone(), probe.clone());
            match tokio::task::spawn_blocking(move || read_partial(&path, &wanted, &probe)).await {
                Ok(Ok(Some(partial))) => return Some(Arc::new(partial)),
                Ok(Ok(None)) => {}
                Ok(Err(_)) => {
                    self.drop_unreadable(key, file);
                    return None;
                }
                Err(_) => return None,
            }
        }

        let gate = LoadGate {
            loading: &self.loading,
            key,
            gate: Arc::clone(self.loading.entry(key.clone()).or_default().value()),
        };
        let _reading = gate.gate.lock().await;
        if let Some(shared) = self.shared(key, &file) {
            return Some(shared);
        }
        let wanted = key.clone();
        let path = file.clone();
        let read = tokio::task::spawn_blocking(move || read_object(&path, Some(&wanted)))
            .await
            .ok()
            .and_then(Result::ok);
        let Some(response) = read else {
            self.drop_unreadable(key, file);
            return None;
        };
        let response = Arc::new(response);
        // Every remover takes the key out of the index before `loaded`, so under the read lock a
        // key the index still maps to this file cannot have been dropped from `loaded` yet.
        let index = self.read();
        if index.entries.get(key).is_some_and(|meta| meta.file == file) {
            self.loaded
                .insert(key.clone(), (file, Arc::downgrade(&response)));
        }
        drop(index);
        Some(response)
    }

    fn shared(&self, key: &CacheKey, file: &Path) -> Option<Arc<CachedResponse>> {
        self.loaded
            .get(key)
            .and_then(|loaded| (loaded.0 == file).then(|| loaded.1.upgrade()).flatten())
    }

    fn drop_unreadable(&self, key: &CacheKey, file: PathBuf) {
        let mut index = self.lock();
        if index.entries.get(key).is_some_and(|meta| meta.file == file) {
            index.remove(key);
        }
        drop(index);
        self.loaded.remove(key);
        self.delete_later(vec![file]);
    }

    /// True on the second miss of a key within the doorkeeper's memory, or for a key the tier
    /// already holds, so one-off keys never cost a write or evict a popular object.
    pub(crate) fn admit(&self, key: &CacheKey) -> bool {
        let hash = self.hasher.hash_one(key) | 1;
        let slot = &self.doorkeeper[(hash as usize) % self.doorkeeper.len()];
        slot.swap(hash, Ordering::Relaxed) == hash
            || self.pending.contains_key(key)
            || self.read().entries.contains_key(key)
    }

    /// Writes in the background: the caller already holds the response it serves. Dropped when
    /// too many writes are already running.
    pub(crate) fn insert(self: &Arc<Self>, key: CacheKey, value: Arc<CachedResponse>) {
        let size = (value.body.len() + value.raw_body.as_ref().map_or(0, Bytes::len)) as u64;
        if size > self.max_bytes {
            return;
        }
        let Ok(permit) = Arc::clone(&self.writes).try_acquire_owned() else {
            return;
        };
        let mut suffix = [0u8; 4];
        if self.random.fill(&mut suffix).is_err() {
            return;
        }
        let name = format!(
            "{}{}{}{OBJECT_SUFFIX}",
            object_hash(&key),
            self.own_mark,
            hex(&suffix)
        );
        let file = self.dir.join(&name[..2]).join(&name);
        self.pending.insert(key.clone(), Arc::clone(&value));
        let tier = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let still_wanted = |tier: &Self| {
                tier.pending
                    .remove_if(&key, |_, held| Arc::ptr_eq(held, &value))
                    .is_some()
            };
            let header = match write_object(&file, &key, &value) {
                Ok(header) => header,
                Err(err) => {
                    warn!(%err, file = %file.display(), "Cannot write a cached object to disk");
                    let _ = fs::remove_file(temp_path(&file));
                    still_wanted(&tier);
                    return;
                }
            };
            let meta = Meta {
                file: file.clone(),
                size: header.body_len + header.raw_body_len.unwrap_or_default(),
                expires_unix_ms: header.expires_unix_ms(),
                tags: header.tags,
                last_used_ms: AtomicU64::new(unix_ms()),
                touched_ms: AtomicU64::new(unix_ms()),
            };
            let victims = tier.read().victims(meta.size, tier.max_bytes);
            // Purges take the pending entry before the index, so a write they raced with
            // either sees its entry gone here or lands in the index before they clear it.
            let unused = {
                let mut index = tier.lock();
                if !still_wanted(&tier) {
                    drop(index);
                    remove_files(&[file]);
                    return;
                }
                let unused = index.insert(key.clone(), meta, tier.max_bytes, victims);
                // Under the lock, so that nobody sees the index without what `loaded` follows.
                tier.loaded
                    .insert(key.clone(), (file, Arc::downgrade(&value)));
                tier.forget_loaded(&key, &unused);
                unused
            };
            remove_files(&unused.into_iter().map(|(_, file)| file).collect::<Vec<_>>());
        });
    }

    fn forget_loaded(&self, kept: &CacheKey, unused: &[(CacheKey, PathBuf)]) {
        for (key, _) in unused {
            if key != kept {
                self.loaded.remove(key);
            }
        }
    }

    pub(crate) fn remove(self: &Arc<Self>, key: &CacheKey) {
        self.pending.remove(key);
        // A writer past its own check of `pending` holds the index until the entry is in it.
        if !self.read().entries.contains_key(key) {
            return;
        }
        let removed = self.lock().remove(key).map(|meta| meta.file);
        self.loaded.remove(key);
        if let Some(file) = removed {
            self.delete_later(vec![file]);
        }
    }

    pub(crate) fn entries(
        &self,
        wanted: &impl Fn(&CacheKey) -> bool,
    ) -> Vec<super::cache::CacheEntryInfo> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        self.read()
            .entries
            .iter()
            .filter(|(key, _)| wanted(key))
            .map(|(key, meta)| super::cache::CacheEntryInfo {
                host: key.host.clone(),
                uri: key.uri.clone(),
                variant: key.variant.label().to_owned(),
                tier: "disk".to_owned(),
                status: None,
                bytes: meta.size,
                age_secs: None,
                ttl_left_secs: meta.expires_unix_ms.saturating_sub(now_ms) / 1000,
                tags: meta.tags.clone(),
                rule_id: None,
            })
            .collect()
    }

    pub(crate) fn remove_matching(
        self: &Arc<Self>,
        matches: impl Fn(&CacheKey, &[String]) -> bool,
    ) {
        self.pending.retain(|key, value| !matches(key, &value.tags));
        // Matched under the read lock, so hits go on while a purge scans the whole index.
        let keys: Vec<CacheKey> = self
            .read()
            .entries
            .iter()
            .filter(|(key, meta)| matches(key, &meta.tags))
            .map(|(key, _)| key.clone())
            .collect();
        let files = {
            let mut index = self.lock();
            keys.iter()
                .filter_map(|key| {
                    self.loaded.remove(key);
                    index.remove(key).map(|meta| meta.file)
                })
                .collect::<Vec<_>>()
        };
        self.delete_later(files);
    }

    fn delete_later(&self, files: Vec<PathBuf>) {
        if files.is_empty() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn_blocking(move || remove_files(&files));
            }
            Err(_) => remove_files(&files),
        }
    }

    fn scan(&self) {
        let started = Instant::now();
        let now_ms = unix_ms();
        let mut found: Vec<(SystemTime, CacheKey, Meta)> = Vec::new();
        let mut dropped = 0usize;
        for file in object_files(&self.dir) {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            // This process's own files are in the index already, being written, or removed on
            // purpose; taking or deleting one here would undo that.
            if name.contains(&self.own_mark) {
                continue;
            }
            if !name.ends_with(OBJECT_SUFFIX) {
                let _ = fs::remove_file(&file);
                continue;
            }
            let header = read_header(&file).ok().filter(|(header, header_bytes)| {
                header.expires_unix_ms() > now_ms
                    && fs::metadata(&file)
                        .is_ok_and(|meta| meta.len() == header.file_len(*header_bytes))
            });
            let Some((header, _)) = header else {
                dropped += 1;
                let _ = fs::remove_file(&file);
                continue;
            };
            let modified = fs::metadata(&file)
                .and_then(|meta| meta.modified())
                .unwrap_or(UNIX_EPOCH);
            let modified_ms = modified.duration_since(UNIX_EPOCH).map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
            let expires_unix_ms = header.expires_unix_ms();
            found.push((
                modified,
                header.key.into(),
                Meta {
                    file,
                    size: header.body_len + header.raw_body_len.unwrap_or_default(),
                    expires_unix_ms,
                    tags: header.tags,
                    last_used_ms: AtomicU64::new(modified_ms),
                    touched_ms: AtomicU64::new(modified_ms),
                },
            ));
        }
        found.sort_by_key(|(modified, _, _)| *modified);

        let count = found.len();
        let mut unused = Vec::new();
        {
            let mut index = self.lock();
            for (_, key, meta) in found {
                // Something written since the start is newer than what the scan found.
                if let Some(current) = index.entries.get(&key) {
                    if current.file != meta.file {
                        unused.push(meta.file);
                    }
                    continue;
                }
                for (evicted, file) in index.insert(key, meta, self.max_bytes, Vec::new()) {
                    self.loaded.remove(&evicted);
                    unused.push(file);
                }
            }
        }
        remove_files(&unused);
        info!(
            dir = %self.dir.display(),
            objects = count,
            dropped,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "Disk cache indexed"
        );
    }
}

/// Object files are named after it, so a change orphans every cached object on disk.
fn object_hash(key: &CacheKey) -> String {
    let mut context = Context::new(&SHA256);
    for part in [&*key.domain, ":", &key.host, &key.uri] {
        context.update(part.as_bytes());
    }
    for (k, v) in &key.extra {
        for part in ["|", k, "=", v] {
            context.update(part.as_bytes());
        }
    }
    context.update(b"|");
    context.update(key.variant.label().as_bytes());
    hex(&context.finish().as_ref()[..16])
}

/// The objects under `dir`, finished or half-written, by the names every release gave them. The
/// directory is the operator's choice and may hold other files, which are never touched.
fn object_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(shards) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for shard in shards.flatten() {
        let shard_name = shard.file_name();
        let Some(shard_name) = shard_name.to_str().filter(|name| name.len() == 2) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(shard.path()) else {
            continue;
        };
        files.extend(
            entries
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with(shard_name) && is_object_name(name))
                })
                .map(|entry| entry.path()),
        );
    }
    files
}

/// 32 hex digits, `-`, 16 hex digits and the suffix, or that with the suffix of a file being
/// written.
fn is_object_name(name: &str) -> bool {
    let finished = name.strip_suffix(TEMP_SUFFIX).unwrap_or(name);
    let is_hex = |part: &str, len: usize| {
        part.len() == len
            && part
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    finished
        .strip_suffix(OBJECT_SUFFIX)
        .and_then(|stem| stem.split_once('-'))
        .is_some_and(|(hash, random)| is_hex(hash, 32) && is_hex(random, 16))
}

/// The name's `-` and the first eight hex digits after it, the first half of its random part.
fn own_mark() -> String {
    let mut mark = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut mark);
    format!("-{}", hex(&mark))
}

fn temp_path(file: &Path) -> PathBuf {
    let mut temp = file.as_os_str().to_owned();
    temp.push(TEMP_SUFFIX);
    PathBuf::from(temp)
}

fn write_object(file: &Path, key: &CacheKey, value: &CachedResponse) -> io::Result<Header> {
    let age = Instant::now().saturating_duration_since(value.created_at);
    let header = Header {
        key: StoredKey::from(key),
        status: value.status.as_u16(),
        headers: value
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
            .collect(),
        created_unix_ms: unix_ms().saturating_sub(millis(age)),
        ttl_ms: millis(value.ttl),
        store_ttl_ms: millis(value.store_ttl),
        tags: value.tags.clone(),
        rule_id: value.rule_id.clone(),
        body_len: value.body.len() as u64,
        raw_body_len: value.raw_body.as_ref().map(|raw| raw.len() as u64),
    };
    let encoded = serde_json::to_vec(&header).map_err(io::Error::other)?;
    let encoded_len = u32::try_from(encoded.len())
        .ok()
        .filter(|len| *len <= MAX_HEADER_BYTES)
        .ok_or_else(|| io::Error::other("the header is too large"))?;

    if let Some(shard) = file.parent() {
        fs::create_dir_all(shard)?;
    }
    let temp = temp_path(file);
    let mut out = io::BufWriter::new(File::create(&temp)?);
    out.write_all(MAGIC)?;
    out.write_all(&encoded_len.to_le_bytes())?;
    out.write_all(digest(&SHA256, &encoded).as_ref())?;
    out.write_all(&encoded)?;
    out.write_all(&value.body)?;
    if let Some(raw) = &value.raw_body {
        out.write_all(raw)?;
    }
    out.into_inner().map_err(io::IntoInnerError::into_error)?;
    fs::rename(&temp, file)?;
    Ok(header)
}

fn read_header(file: &Path) -> io::Result<(Header, usize)> {
    let mut input = File::open(file)?;
    read_header_from(&mut input)
}

fn read_header_from(input: &mut File) -> io::Result<(Header, usize)> {
    let mut prefix = [0u8; PREFIX_BYTES];
    input.read_exact(&mut prefix)?;
    if &prefix[..8] != MAGIC {
        return Err(invalid("not a cached object"));
    }
    let len = u32::from_le_bytes(prefix[8..12].try_into().expect("four bytes"));
    if len > MAX_HEADER_BYTES {
        return Err(invalid("the header is too large"));
    }
    let mut encoded = vec![0u8; len as usize];
    input.read_exact(&mut encoded)?;
    if digest(&SHA256, &encoded).as_ref() != &prefix[12..] {
        return Err(invalid("the header does not match its checksum"));
    }
    let header = serde_json::from_slice(&encoded).map_err(|err| invalid(&err.to_string()))?;
    Ok((header, encoded.len()))
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

fn open_object(file: &Path, wanted: Option<&CacheKey>) -> io::Result<(File, Header, usize)> {
    let mut input = File::open(file)?;
    let (header, header_bytes) = read_header_from(&mut input)?;
    if wanted.is_some_and(|wanted| !header.key.matches(wanted)) {
        return Err(invalid("the file holds another key"));
    }
    if input.metadata()?.len() != header.file_len(header_bytes) {
        return Err(invalid("the file is truncated"));
    }
    Ok((input, header, header_bytes))
}

fn read_object(file: &Path, wanted: Option<&CacheKey>) -> io::Result<CachedResponse> {
    let (mut input, header, _) = open_object(file, wanted)?;
    let mut body = vec![0u8; usize::try_from(header.body_len).map_err(io::Error::other)?];
    input.read_exact(&mut body)?;
    let raw_body = match header.raw_body_len {
        Some(len) => {
            let mut raw = vec![0u8; usize::try_from(len).map_err(io::Error::other)?];
            input.read_exact(&mut raw)?;
            Some(Bytes::from(raw))
        }
        None => None,
    };
    response_from(header, Bytes::from(body), raw_body)
}

/// Answers a fresh object's HEAD or matching conditional request from its header, and a single
/// range of an identity object with one read of that range. `None` when the whole object is
/// needed.
fn read_partial(
    file: &Path,
    wanted: &CacheKey,
    probe: &DiskProbe,
) -> io::Result<Option<CachedResponse>> {
    let (input, header, header_bytes) = open_object(file, Some(wanted))?;
    let (body_len, encoded) = (header.body_len, header.raw_body_len.is_some());
    let response = response_from(header, Bytes::new(), None)?;
    if !response.is_fresh(Instant::now()) {
        return Ok(None);
    }
    if probe.head
        || (response.status == StatusCode::OK
            && client_conditional_matches(&probe.headers, &response.headers))
    {
        return Ok(Some(response));
    }
    if response.status != StatusCode::OK || encoded || has_non_identity_encoding(&response.headers)
    {
        return Ok(None);
    }
    let total = usize::try_from(body_len).map_err(io::Error::other)?;
    let ByteRangeSpec::Satisfiable { start, end } =
        parse_byte_range(&probe.headers, &response.headers, total)
    else {
        return Ok(None);
    };
    let mut slice = vec![0u8; end - start + 1];
    input.read_exact_at(&mut slice, (PREFIX_BYTES + header_bytes + start) as u64)?;

    let mut headers = response.headers.clone();
    headers.remove(CONTENT_ENCODING);
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(range) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
        headers.insert(CONTENT_RANGE, range);
    }
    headers.insert(CONTENT_LENGTH, HeaderValue::from(slice.len()));
    Ok(Some(CachedResponse {
        status: StatusCode::PARTIAL_CONTENT,
        headers,
        body: Bytes::from(slice),
        ..response
    }))
}

fn response_from(
    header: Header,
    body: Bytes,
    raw_body: Option<Bytes>,
) -> io::Result<CachedResponse> {
    let mut headers = HeaderMap::with_capacity(header.headers.len());
    for (name, value) in &header.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) else {
            return Err(invalid("a stored header is malformed"));
        };
        headers.append(name, value);
    }
    let age = Duration::from_millis(unix_ms().saturating_sub(header.created_unix_ms));
    let ttl = Duration::from_millis(header.ttl_ms);
    let store_ttl = Duration::from_millis(header.store_ttl_ms);
    // The monotonic clock cannot go back past this boot; an older object keeps what it has left.
    let (created_at, ttl, store_ttl) = match Instant::now().checked_sub(age) {
        Some(created_at) => (created_at, ttl, store_ttl),
        None => (
            Instant::now(),
            ttl.saturating_sub(age),
            store_ttl.saturating_sub(age),
        ),
    };
    Ok(CachedResponse {
        status: StatusCode::from_u16(header.status).map_err(|_| invalid("a bad status"))?,
        headers,
        body,
        raw_body,
        ttl,
        store_ttl,
        created_at,
        tags: header.tags,
        rule_id: header.rule_id,
    })
}

fn touch_later(file: PathBuf) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn_blocking(move || {
            if let Ok(handle) = File::options().write(true).open(&file) {
                let _ = handle.set_modified(SystemTime::now());
            }
        });
    }
}

fn remove_files(files: &[PathBuf]) {
    for file in files {
        if let Err(err) = fs::remove_file(file)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(%err, file = %file.display(), "Cannot remove a cached object");
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, millis)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(uri: &str) -> CacheKey {
        CacheKey::new(
            "example.com".into(),
            "example.com".to_string(),
            uri.to_string(),
            vec![("h:accept-language".to_string(), "pl".to_string())],
            CacheVariant::Identity,
        )
    }

    #[test]
    fn a_stored_key_matches_exactly_the_keys_it_was_made_from() {
        let variants = [
            CacheVariant::Identity,
            CacheVariant::Gzip,
            CacheVariant::Brotli,
            CacheVariant::Zstd,
        ];
        let mut keys = Vec::new();
        for variant in variants {
            for (uri, extra) in [
                ("/a", vec![]),
                ("/a", vec![("h:x".to_owned(), "1".to_owned())]),
                ("/a", vec![("h:x".to_owned(), "2".to_owned())]),
                ("/b", vec![]),
            ] {
                keys.push(CacheKey::new(
                    "example.com".into(),
                    "example.com".to_owned(),
                    uri.to_owned(),
                    extra,
                    variant,
                ));
            }
        }
        keys.push(CacheKey::new(
            "other.example".into(),
            "example.com".to_owned(),
            "/a".to_owned(),
            Vec::new(),
            CacheVariant::Identity,
        ));
        for stored in &keys {
            let stored_key = StoredKey::from(stored);
            for key in &keys {
                assert_eq!(
                    stored_key.matches(key),
                    stored_key == StoredKey::from(key),
                    "{stored:?} against {key:?}"
                );
            }
        }
    }

    #[test]
    fn object_names_keep_their_golden_hash() {
        let origin = CacheKey::new(
            "site.example".into(),
            "site.example".to_owned(),
            "/p?a=1".to_owned(),
            vec![
                ("scheme".to_owned(), "http".to_owned()),
                ("authority".to_owned(), "site.example:8080".to_owned()),
                ("c:lang".to_owned(), String::new()),
            ],
            CacheVariant::Brotli,
        );
        let bare = CacheKey::new(
            "site.example".into(),
            "site.example".to_owned(),
            "/".to_owned(),
            Vec::new(),
            CacheVariant::Gzip,
        );
        assert_eq!(
            object_hash(&key("/a.mp4")),
            "0cf1f7fa7d459d5119b989eb5b57e99f"
        );
        assert_eq!(object_hash(&origin), "29cae1b6870ebe95d884680ff4a116db");
        assert_eq!(object_hash(&bare), "da9dffc28318c1473b4a6cf5677ecff1");
    }

    fn object(len: usize, tag: &str) -> Arc<CachedResponse> {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("video/mp4"));
        headers.insert("etag", HeaderValue::from_static("\"v1\""));
        Arc::new(CachedResponse {
            status: StatusCode::OK,
            headers,
            body: Bytes::from(vec![7u8; len]),
            raw_body: None,
            ttl: Duration::from_secs(600),
            store_ttl: Duration::from_secs(3600),
            created_at: Instant::now(),
            tags: vec![tag.to_string()],
            rule_id: "video".to_string(),
        })
    }

    fn config(dir: &Path, max_bytes: u64) -> DiskCacheConfig {
        DiskCacheConfig {
            path: dir.to_path_buf(),
            max_bytes,
            ram_max_object_bytes: 1024,
        }
    }

    /// Writes land on the blocking pool, which a parallel test run keeps busy for seconds.
    async fn settle(tier: &Arc<DiskTier>, entries: usize) {
        for _ in 0..1000 {
            if tier.entry_count() == entries {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "the disk tier holds {} entries, not {entries}",
            tier.entry_count()
        );
    }

    #[tokio::test]
    async fn an_object_survives_a_restart_with_its_headers_age_and_tags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        tier.insert(key("/a.mp4"), object(5000, "videos"));
        settle(&tier, 1).await;
        drop(tier);

        let reopened = DiskTier::open(&config(dir.path(), 1 << 30)).expect("reopen");
        settle(&reopened, 1).await;
        let hit = reopened.get(&key("/a.mp4"), None).await.expect("hit");
        assert_eq!(hit.body.len(), 5000);
        assert_eq!(hit.headers["etag"], "\"v1\"");
        assert_eq!(hit.tags, ["videos"]);
        assert!(hit.is_fresh(Instant::now()));
        assert!(reopened.get(&key("/b.mp4"), None).await.is_none());

        let again = reopened.get(&key("/a.mp4"), None).await.expect("hit");
        assert!(
            Arc::ptr_eq(&hit, &again),
            "concurrent readers share one body"
        );
    }

    #[tokio::test]
    async fn the_least_recently_used_objects_go_first_and_their_files_with_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 25_000)).expect("open");
        for name in ["/1", "/2"] {
            tier.insert(key(name), object(10_000, "t"));
            settle(&tier, if name == "/1" { 1 } else { 2 }).await;
            // Use times are in milliseconds, and a tie would leave the eviction order to chance.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(tier.get(&key("/1"), None).await.is_some());
        tier.insert(key("/3"), object(10_000, "t"));
        for _ in 0..1000 {
            if tier.lock().entries.contains_key(&key("/3")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(tier.get(&key("/2"), None).await.is_none());
        assert!(tier.get(&key("/1"), None).await.is_some());
        assert!(tier.get(&key("/3"), None).await.is_some());
        assert_eq!(tier.stored_bytes(), 20_000);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(object_files(dir.path()).len(), 2);
    }

    #[tokio::test]
    async fn damaged_objects_are_dropped_and_foreign_files_left_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        tier.insert(key("/a"), object(4000, "t"));
        tier.insert(key("/b"), object(4000, "t"));
        settle(&tier, 2).await;
        drop(tier);

        let mut files = object_files(dir.path());
        files.sort();
        let truncated = fs::read(&files[0]).expect("read");
        fs::write(&files[0], &truncated[..truncated.len() - 1]).expect("truncate");
        let mut flipped = fs::read(&files[1]).expect("read");
        flipped[20] ^= 1;
        fs::write(&files[1], flipped).expect("flip");
        let shard = files[0].parent().expect("shard");
        let half_written = temp_path(&shard.join(files[0].file_name().expect("name")));
        fs::write(&half_written, b"partial").expect("half-written");
        let foreign = [
            dir.path().join("config.json"),
            dir.path().join("stray.tmp"),
            dir.path().join("old.obj"),
            shard.join("notes.txt"),
            shard.join("main.obj"),
        ];
        for file in &foreign {
            fs::write(file, b"not ours").expect("foreign");
        }

        let reopened = DiskTier::open(&config(dir.path(), 1 << 30)).expect("reopen");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(reopened.entry_count(), 0);
        for file in files.iter().chain([&half_written]) {
            assert!(!file.exists(), "{}", file.display());
        }
        for file in &foreign {
            assert!(file.exists(), "{} is not the cache's", file.display());
        }
    }

    #[tokio::test]
    async fn purging_by_tag_removes_the_index_entry_and_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        tier.insert(key("/a"), object(4000, "keep"));
        tier.insert(key("/b"), object(4000, "drop"));
        settle(&tier, 2).await;

        tier.remove_matching(|_, tags| tags.iter().any(|tag| tag == "drop"));
        assert!(tier.get(&key("/b"), None).await.is_none());
        assert!(tier.get(&key("/a"), None).await.is_some());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(object_files(dir.path()).len(), 1);
    }

    #[tokio::test]
    async fn evicted_objects_leave_no_shared_body_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 15_000)).expect("open");
        tier.insert(key("/1"), object(10_000, "t"));
        settle(&tier, 1).await;
        let held = tier.get(&key("/1"), None).await.expect("hit");
        tier.insert(key("/2"), object(10_000, "t"));
        for _ in 0..200 {
            if tier.lock().entries.contains_key(&key("/2")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!tier.loaded.contains_key(&key("/1")));
        assert_eq!(held.body.len(), 10_000);
    }

    #[tokio::test]
    async fn head_conditional_and_range_requests_read_only_what_they_need() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        let body: Bytes = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let mut value = (*object(0, "t")).clone();
        value.body = body.clone();
        value
            .headers
            .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
        tier.insert(key("/a"), Arc::new(value));
        settle(&tier, 1).await;
        let probe = |method: Method, name: HeaderName, value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static(value));
            DiskProbe::of(&method, &headers).expect("probe")
        };

        let head = probe(Method::HEAD, IF_RANGE, "x");
        let hit = tier.get(&key("/a"), Some(&head)).await.expect("head");
        assert!(hit.body.is_empty());
        assert_eq!(hit.headers[CONTENT_LENGTH], "5000");

        let cond = probe(Method::GET, IF_NONE_MATCH, "\"v1\"");
        let hit = tier
            .get(&key("/a"), Some(&cond))
            .await
            .expect("conditional");
        assert!(hit.body.is_empty());

        let range = probe(Method::GET, RANGE, "bytes=100-199");
        let hit = tier.get(&key("/a"), Some(&range)).await.expect("range");
        assert_eq!(hit.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(hit.body, body.slice(100..200));
        assert_eq!(hit.headers[CONTENT_RANGE], "bytes 100-199/5000");
        assert!(
            tier.loaded
                .get(&key("/a"))
                .is_none_or(|loaded| loaded.1.upgrade().is_none()),
            "no partial read is shared as the object"
        );

        let stale = probe(Method::GET, IF_NONE_MATCH, "\"v0\"");
        let full = tier.get(&key("/a"), Some(&stale)).await.expect("full");
        assert_eq!(full.body, body);
    }

    #[tokio::test]
    async fn an_object_is_served_while_it_is_written_and_a_purge_wins_the_race() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        tier.insert(key("/a"), object(4000, "t"));
        tier.remove(&key("/a"));
        tier.insert(key("/b"), object(4000, "t"));
        assert!(tier.get(&key("/b"), None).await.is_some());
        settle(&tier, 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(tier.get(&key("/a"), None).await.is_none());
        assert_eq!(object_files(dir.path()).len(), 1);
    }

    #[test]
    fn a_key_is_admitted_on_its_second_miss() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        assert!(!tier.admit(&key("/a")));
        assert!(tier.admit(&key("/a")));
    }
}
