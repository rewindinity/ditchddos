use super::cache::{CacheKey, CacheVariant, CachedResponse};
use crate::config::DiskCacheConfig;
use bytes::Bytes;
use dashmap::DashMap;
use http::StatusCode;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

const MAGIC: &[u8; 8] = b"DDCACHE1";
const MAX_HEADER_BYTES: u32 = 1024 * 1024;
const OBJECT_SUFFIX: &str = ".obj";
const TEMP_SUFFIX: &str = ".tmp";
/// Hits move the file's mtime at most this often; the next start orders the LRU by it.
const TOUCH_EVERY: Duration = Duration::from_secs(60);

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
            domain: key.domain.clone(),
            host: key.host.clone(),
            uri: key.uri.clone(),
            gzip: key.variant == CacheVariant::Gzip,
            coding: matches!(key.variant, CacheVariant::Brotli | CacheVariant::Zstd)
                .then(|| key.variant.label().to_owned()),
            extra: key.extra.clone(),
        }
    }
}

impl From<StoredKey> for CacheKey {
    fn from(key: StoredKey) -> Self {
        Self {
            domain: key.domain,
            host: key.host,
            uri: key.uri,
            variant: match key.coding.as_deref() {
                Some("br") => CacheVariant::Brotli,
                Some("zstd") => CacheVariant::Zstd,
                _ if key.gzip => CacheVariant::Gzip,
                _ => CacheVariant::Identity,
            },
            extra: key.extra,
        }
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
        (MAGIC.len() + 4 + 32 + header_bytes) as u64
            + self.body_len
            + self.raw_body_len.unwrap_or_default()
    }
}

struct Meta {
    file: PathBuf,
    size: u64,
    expires_unix_ms: u64,
    tags: Vec<String>,
    tick: u64,
    touched: Instant,
}

#[derive(Default)]
struct Index {
    entries: HashMap<CacheKey, Meta>,
    lru: BTreeMap<u64, CacheKey>,
    next_tick: u64,
    total: u64,
}

impl Index {
    fn tick(&mut self) -> u64 {
        self.next_tick += 1;
        self.next_tick
    }

    fn remove(&mut self, key: &CacheKey) -> Option<Meta> {
        let meta = self.entries.remove(key)?;
        self.lru.remove(&meta.tick);
        self.total = self.total.saturating_sub(meta.size);
        Some(meta)
    }

    /// Returns the files that no longer belong to any entry.
    fn insert(&mut self, key: CacheKey, mut meta: Meta, max_bytes: u64) -> Vec<PathBuf> {
        let mut unused: Vec<PathBuf> = self.remove(&key).map(|old| old.file).into_iter().collect();
        while self.total.saturating_add(meta.size) > max_bytes {
            let Some((_, oldest)) = self.lru.pop_first() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest) {
                self.total = self.total.saturating_sub(evicted.size);
                unused.push(evicted.file);
            }
        }
        meta.tick = self.tick();
        self.lru.insert(meta.tick, key.clone());
        self.total = self.total.saturating_add(meta.size);
        self.entries.insert(key, meta);
        unused
    }
}

/// Large cached objects in files, one per object, so that they cost no memory until requested.
/// Each file starts with a header guarded by its own SHA-256 and holding the full key, and is
/// written under a fresh name and renamed, so a reader never sees a partial or reused file.
pub(crate) struct DiskTier {
    dir: PathBuf,
    max_bytes: u64,
    ram_max_object_bytes: u64,
    index: Mutex<Index>,
    /// Requests for one object share its body while any of them holds it.
    loaded: DashMap<CacheKey, (PathBuf, Weak<CachedResponse>)>,
    random: SystemRandom,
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
            index: Mutex::new(Index::default()),
            loaded: DashMap::new(),
            random: SystemRandom::new(),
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
        self.lock().total
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.lock().entries.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Index> {
        self.index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) async fn get(self: &Arc<Self>, key: &CacheKey) -> Option<Arc<CachedResponse>> {
        let now_ms = unix_ms();
        let (file, touch) = {
            let mut index = self.lock();
            let meta = index.entries.get(key)?;
            if meta.expires_unix_ms <= now_ms {
                let expired = index.remove(key).map(|meta| meta.file);
                drop(index);
                self.delete_later(expired.into_iter().collect());
                return None;
            }
            let tick = index.tick();
            let meta = index.entries.get_mut(key)?;
            let old_tick = std::mem::replace(&mut meta.tick, tick);
            let touch = meta.touched.elapsed() >= TOUCH_EVERY;
            if touch {
                meta.touched = Instant::now();
            }
            let file = meta.file.clone();
            index.lru.remove(&old_tick);
            index.lru.insert(tick, key.clone());
            (file, touch)
        };

        if let Some(shared) = self
            .loaded
            .get(key)
            .and_then(|loaded| (loaded.0 == file).then(|| loaded.1.upgrade()).flatten())
        {
            if touch {
                touch_later(file);
            }
            return Some(shared);
        }

        let wanted = StoredKey::from(key);
        let path = file.clone();
        let read = tokio::task::spawn_blocking(move || read_object(&path, Some(&wanted), touch))
            .await
            .ok()
            .and_then(Result::ok);
        let Some(response) = read else {
            let mut index = self.lock();
            if index.entries.get(key).is_some_and(|meta| meta.file == file) {
                index.remove(key);
            }
            drop(index);
            self.delete_later(vec![file]);
            return None;
        };
        let response = Arc::new(response);
        self.loaded
            .insert(key.clone(), (file, Arc::downgrade(&response)));
        Some(response)
    }

    /// Writes in the background: the caller already holds the response it serves.
    pub(crate) fn insert(self: &Arc<Self>, key: CacheKey, value: Arc<CachedResponse>) {
        let size = (value.body.len() + value.raw_body.as_ref().map_or(0, Bytes::len)) as u64;
        if size > self.max_bytes {
            return;
        }
        let mut suffix = [0u8; 8];
        if self.random.fill(&mut suffix).is_err() {
            return;
        }
        let name = format!(
            "{}-{}{OBJECT_SUFFIX}",
            hex(&digest(&SHA256, display(&key).as_bytes()).as_ref()[..16]),
            hex(&suffix)
        );
        let file = self.dir.join(&name[..2]).join(&name);
        let tier = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let header = match write_object(&file, &key, &value) {
                Ok(header) => header,
                Err(err) => {
                    warn!(%err, file = %file.display(), "Cannot write a cached object to disk");
                    let _ = fs::remove_file(temp_path(&file));
                    return;
                }
            };
            let meta = Meta {
                file: file.clone(),
                size: header.body_len + header.raw_body_len.unwrap_or_default(),
                expires_unix_ms: header.expires_unix_ms(),
                tags: header.tags,
                tick: 0,
                touched: Instant::now(),
            };
            let unused = tier.lock().insert(key.clone(), meta, tier.max_bytes);
            tier.loaded.insert(key, (file, Arc::downgrade(&value)));
            remove_files(&unused);
        });
    }

    pub(crate) fn remove(self: &Arc<Self>, key: &CacheKey) {
        let removed = self.lock().remove(key).map(|meta| meta.file);
        if let Some(file) = removed {
            self.loaded.remove(key);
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
        self.lock()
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
        let files = {
            let mut index = self.lock();
            let keys: Vec<CacheKey> = index
                .entries
                .iter()
                .filter(|(key, meta)| matches(key, &meta.tags))
                .map(|(key, _)| key.clone())
                .collect();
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
            let expires_unix_ms = header.expires_unix_ms();
            found.push((
                modified,
                header.key.into(),
                Meta {
                    file,
                    size: header.body_len + header.raw_body_len.unwrap_or_default(),
                    expires_unix_ms,
                    tags: header.tags,
                    tick: 0,
                    touched: Instant::now(),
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
                if index.entries.contains_key(&key) {
                    unused.push(meta.file);
                    continue;
                }
                unused.extend(index.insert(key, meta, self.max_bytes));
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

fn display(key: &CacheKey) -> String {
    format!("{}|{}", key.display_key(), key.variant.label())
}

fn object_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(shards) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for shard in shards.flatten() {
        let path = shard.path();
        if path.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                files.extend(entries.flatten().map(|entry| entry.path()));
            }
        } else {
            files.push(path);
        }
    }
    files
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
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    let mut prefix = [0u8; 8 + 4 + 32];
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

fn read_object(file: &Path, wanted: Option<&StoredKey>, touch: bool) -> io::Result<CachedResponse> {
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    let mut input = File::open(file)?;
    let (header, header_bytes) = read_header_from(&mut input)?;
    if wanted.is_some_and(|wanted| *wanted != header.key) {
        return Err(invalid("the file holds another key"));
    }
    if input.metadata()?.len() != header.file_len(header_bytes) {
        return Err(invalid("the file is truncated"));
    }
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
    if touch {
        let _ = input.set_modified(SystemTime::now());
    }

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
        body: Bytes::from(body),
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
        CacheKey {
            domain: "example.com".to_string(),
            host: "example.com".to_string(),
            uri: uri.to_string(),
            variant: CacheVariant::Identity,
            extra: vec![("h:accept-language".to_string(), "pl".to_string())],
        }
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

    async fn settle(tier: &Arc<DiskTier>, entries: usize) {
        for _ in 0..200 {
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
        let hit = reopened.get(&key("/a.mp4")).await.expect("hit");
        assert_eq!(hit.body.len(), 5000);
        assert_eq!(hit.headers["etag"], "\"v1\"");
        assert_eq!(hit.tags, ["videos"]);
        assert!(hit.is_fresh(Instant::now()));
        assert!(reopened.get(&key("/b.mp4")).await.is_none());

        let again = reopened.get(&key("/a.mp4")).await.expect("hit");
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
        }
        assert!(tier.get(&key("/1")).await.is_some());
        tier.insert(key("/3"), object(10_000, "t"));
        for _ in 0..200 {
            if tier.lock().entries.contains_key(&key("/3")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(tier.get(&key("/2")).await.is_none());
        assert!(tier.get(&key("/1")).await.is_some());
        assert!(tier.get(&key("/3")).await.is_some());
        assert_eq!(tier.stored_bytes(), 20_000);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(object_files(dir.path()).len(), 2);
    }

    #[tokio::test]
    async fn damaged_or_foreign_files_are_dropped() {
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
        fs::write(dir.path().join("stray.tmp"), b"partial").expect("stray");

        let reopened = DiskTier::open(&config(dir.path(), 1 << 30)).expect("reopen");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(reopened.entry_count(), 0);
        assert!(object_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn purging_by_tag_removes_the_index_entry_and_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = DiskTier::open(&config(dir.path(), 1 << 30)).expect("open");
        tier.insert(key("/a"), object(4000, "keep"));
        tier.insert(key("/b"), object(4000, "drop"));
        settle(&tier, 2).await;

        tier.remove_matching(|_, tags| tags.iter().any(|tag| tag == "drop"));
        assert!(tier.get(&key("/b")).await.is_none());
        assert!(tier.get(&key("/a")).await.is_some());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(object_files(dir.path()).len(), 1);
    }
}
