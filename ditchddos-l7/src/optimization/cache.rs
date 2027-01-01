use crate::config::{
    BrowserTtl, CacheAction, CacheCondition, CacheKeyConfig, CacheRule, DomainConfig, DomainMode,
    EdgeTtl, PathMatchType, Presence, QueryKey, ServeStale, UNDER_ATTACK_HTML_RULE_ID,
    normalize_domain, parse_status_key,
};
use crate::metrics::{CacheSeries, metrics};
use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use dashmap::{DashMap, DashSet};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, ETAG, EXPIRES, HeaderMap, HeaderName,
    HeaderValue, LAST_MODIFIED, PRAGMA, SET_COOKIE, VARY,
};
use http::{Method, StatusCode};
use moka::Expiry;
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

pub const X_CACHE: HeaderName = HeaderName::from_static("x-cache");
pub const CACHE_TAG: HeaderName = HeaderName::from_static("cache-tag");

pub const DEFAULT_GLOBAL_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SINGLE_CACHE_ENTRY_CAP: u64 = 64 * 1024 * 1024;
const VALIDATOR_RETENTION_SECS: u64 = 3600;
const EXPIRED_RETENTION_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheVariant {
    Identity,
    Gzip,
    Brotli,
    Zstd,
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeyBase {
    pub domain: Arc<str>,
    pub host: String,
    pub uri: String,
    pub extra: Vec<(String, String)>,
}

/// The variants of one URL share their base, and its hash is computed once, so a lookup across
/// codings neither copies nor rehashes the URL.
#[derive(Debug, Clone)]
pub struct CacheKey {
    base: Arc<KeyBase>,
    hash: u64,
    pub variant: CacheVariant,
}

impl std::ops::Deref for CacheKey {
    type Target = KeyBase;

    fn deref(&self) -> &KeyBase {
        &self.base
    }
}

impl PartialEq for CacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant
            && self.hash == other.hash
            && (Arc::ptr_eq(&self.base, &other.base) || self.base == other.base)
    }
}

impl Eq for CacheKey {}

impl std::hash::Hash for CacheKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
        self.variant.hash(state);
    }
}

impl CacheKey {
    #[must_use]
    pub fn new(
        domain: Arc<str>,
        host: String,
        uri: String,
        extra: Vec<(String, String)>,
        variant: CacheVariant,
    ) -> Self {
        use std::hash::BuildHasher;
        // Seeded per process, so that crafted URLs cannot be chosen to collide.
        static SEED: OnceLock<std::collections::hash_map::RandomState> = OnceLock::new();
        let base = KeyBase {
            domain,
            host,
            uri,
            extra,
        };
        let hash = SEED
            .get_or_init(std::collections::hash_map::RandomState::new)
            .hash_one((&*base.domain, &base.host, &base.uri, &base.extra));
        Self {
            base: Arc::new(base),
            hash,
            variant,
        }
    }

    #[must_use]
    pub fn build(
        domain: Arc<str>,
        host: &str,
        path: &str,
        raw_query: Option<&str>,
        headers: &HeaderMap,
        key_cfg: &CacheKeyConfig,
        variant: CacheVariant,
    ) -> Self {
        Self::build_with_origin(
            domain, host, path, raw_query, headers, key_cfg, true, host, variant,
        )
    }

    /// `build` followed by `with_origin`, with one allocation and one hash of the base.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_origin(
        domain: Arc<str>,
        host: &str,
        path: &str,
        raw_query: Option<&str>,
        headers: &HeaderMap,
        key_cfg: &CacheKeyConfig,
        encrypted: bool,
        authority: &str,
        variant: CacheVariant,
    ) -> Self {
        let mut uri = String::with_capacity(path.len() + raw_query.map_or(0, |q| q.len() + 1));
        uri.push_str(path);
        push_normalized_query(&mut uri, Some('?'), raw_query, &key_cfg.query);
        let mut extra = Vec::new();
        if !encrypted {
            extra.push(("scheme".to_owned(), "http".to_owned()));
        }
        if authority != host {
            extra.push(("authority".to_owned(), authority.to_owned()));
        }
        for header_name in &key_cfg.headers {
            let mut label = String::with_capacity(2 + header_name.len());
            label.push_str("h:");
            label.extend(header_name.chars().map(|c| c.to_ascii_lowercase()));
            let mut val = String::new();
            let mut given = false;
            for value in headers.get_all(header_name.as_str()) {
                if given {
                    val.push(',');
                }
                push_key_text(&mut val, value.as_bytes().trim_ascii());
                given = true;
            }
            // No header value holds a line break, so an empty one is told from a missing header.
            if given && val.is_empty() {
                val.push('\n');
            }
            extra.push((label, val));
        }
        for cookie_name in &key_cfg.cookies {
            // Backends differ in which of two cookies with one name they read, so all of them
            // count. No value holds `;`, and a leading one marks a first value that is empty.
            let mut val = String::new();
            let mut values = request_cookies(headers)
                .filter(|(name, _)| *name == cookie_name.as_bytes())
                .map(|(_, value)| value);
            if let Some(first) = values.next() {
                if first.is_empty() {
                    val.push(';');
                }
                push_key_text(&mut val, first);
                for value in values {
                    val.push(';');
                    push_key_text(&mut val, value);
                }
            }
            extra.push((format!("c:{cookie_name}"), val));
        }
        Self::new(domain, host.to_owned(), uri, extra, variant)
    }

    #[must_use]
    pub fn path(&self) -> &str {
        self.uri.split('?').next().unwrap_or(&self.uri)
    }

    #[must_use]
    pub fn with_variant(&self, variant: CacheVariant) -> Self {
        Self {
            base: Arc::clone(&self.base),
            hash: self.hash,
            variant,
        }
    }

    /// The backend is told the scheme and the client's spelling of the host, port included, and
    /// either can shape the body, so requests that differ in them must not share an entry. The
    /// usual HTTPS request for the routed host keeps the plain key.
    #[must_use]
    pub fn with_origin(self, encrypted: bool, authority: &str) -> Self {
        let mut extra = Vec::new();
        if !encrypted {
            extra.push(("scheme".to_owned(), "http".to_owned()));
        }
        if authority != self.host {
            extra.push(("authority".to_owned(), authority.to_owned()));
        }
        if extra.is_empty() {
            return self;
        }
        extra.extend(self.extra.iter().cloned());
        Self::new(
            Arc::clone(&self.domain),
            self.host.clone(),
            self.uri.clone(),
            extra,
            self.variant,
        )
    }

    #[must_use]
    pub fn display_key(&self) -> String {
        let mut out = format!("{}:{}{}", self.domain, self.host, self.uri);
        for (k, v) in &self.extra {
            out.push_str(&format!("|{k}={v}"));
        }
        out
    }
}

/// Each byte outside ASCII becomes the character of the same number, so that no two values share
/// a text.
fn push_key_text(out: &mut String, value: &[u8]) {
    match std::str::from_utf8(value) {
        Ok(text) if text.is_ascii() => out.push_str(text),
        _ => out.extend(value.iter().map(|byte| char::from(*byte))),
    }
}

/// Bodies up to this size are copied for the cache. Larger ones fill most of what they hold.
const OWNED_BODY_MAX_BYTES: usize = 64 * 1024;

/// An answer's header values and small body are slices of the connection's read buffer, 8 KiB or
/// more, which an entry would keep alive uncounted for as long as it is stored.
pub(crate) fn own_header_values(headers: &mut HeaderMap) {
    let total = headers.values().map(HeaderValue::len).sum();
    let mut joined = BytesMut::with_capacity(total);
    for value in headers.values() {
        joined.extend_from_slice(value.as_bytes());
    }
    let mut joined = joined.freeze();
    for value in headers.values_mut() {
        if let Ok(mut owned) = HeaderValue::from_maybe_shared(joined.split_to(value.len())) {
            owned.set_sensitive(value.is_sensitive());
            *value = owned;
        }
    }
}

/// See [`own_header_values`].
pub(crate) fn own_body(body: Bytes) -> Bytes {
    if body.len() <= OWNED_BODY_MAX_BYTES {
        Bytes::copy_from_slice(&body)
    } else {
        body
    }
}

#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub raw_body: Option<Bytes>,
    pub ttl: Duration,
    pub store_ttl: Duration,
    pub created_at: Instant,
    pub tags: Vec<String>,
    pub rule_id: String,
}

impl CachedResponse {
    #[must_use]
    pub fn is_fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created_at) < self.ttl
    }

    #[must_use]
    pub fn age_secs(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.created_at).as_secs()
    }

    #[must_use]
    pub fn within_stale_window(&self, now: Instant, stale_secs: u64) -> bool {
        if stale_secs == 0 {
            return false;
        }
        let elapsed = now.saturating_duration_since(self.created_at);
        elapsed >= self.ttl && elapsed < self.ttl.saturating_add(Duration::from_secs(stale_secs))
    }

    #[must_use]
    pub fn has_validator(&self) -> bool {
        self.headers.contains_key(ETAG) || self.headers.contains_key(LAST_MODIFIED)
    }
}

#[must_use]
pub fn compute_store_ttl(
    ttl: Duration,
    headers: &HeaderMap,
    serve_stale: ServeStale,
    has_explicit_rules: bool,
) -> Duration {
    let stale_secs = serve_stale
        .while_revalidate_secs
        .max(serve_stale.if_error_secs);
    let has_validator = headers.contains_key(ETAG) || headers.contains_key(LAST_MODIFIED);
    let extra = if stale_secs > 0 || has_validator {
        stale_secs.max(if has_validator {
            VALIDATOR_RETENTION_SECS
        } else {
            0
        })
    } else if has_explicit_rules {
        EXPIRED_RETENTION_SECS
    } else {
        0
    };
    ttl.saturating_add(Duration::from_secs(extra))
}

struct ResponseExpiry;

impl Expiry<CacheKey, Arc<CachedResponse>> for ResponseExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &Arc<CachedResponse>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.store_ttl)
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &Arc<CachedResponse>,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.store_ttl)
    }
}

/// What an entry costs beyond its text: the key, the response, the header table and the cache's own
/// records. An entry with a 4-byte body and six headers measures 2.5 KiB of resident memory.
const ENTRY_OVERHEAD_BYTES: usize = 1536;
const HEADER_OVERHEAD_BYTES: usize = 104;

fn entry_byte_weight(key: &CacheKey, value: &Arc<CachedResponse>) -> u32 {
    let extra_bytes: usize = key
        .extra
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    let key_bytes = key
        .domain
        .len()
        .saturating_add(key.host.len())
        .saturating_add(key.uri.len())
        .saturating_add(extra_bytes);
    let header_bytes: usize = value
        .headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + HEADER_OVERHEAD_BYTES)
        .sum();
    let total = value
        .body
        .len()
        .saturating_add(value.raw_body.as_ref().map_or(0, Bytes::len))
        .saturating_add(key_bytes)
        .saturating_add(header_bytes)
        .saturating_add(ENTRY_OVERHEAD_BYTES);
    total.clamp(1, u32::MAX as usize) as u32
}

/// A quarter of the RAM or of the service's cgroup limit, whichever is lower, so that the 1 GiB
/// default cannot push a small VPS into the OOM killer.
fn memory_ceiling() -> u64 {
    static CEILING: OnceLock<u64> = OnceLock::new();
    *CEILING.get_or_init(|| {
        let total = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|info| {
                info.lines()
                    .find_map(|line| line.strip_prefix("MemTotal:"))
                    .and_then(|rest| {
                        rest.trim()
                            .trim_end_matches("kB")
                            .trim()
                            .parse::<u64>()
                            .ok()
                    })
            })
            .map(|kib| kib.saturating_mul(1024));
        let cgroup = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|own| {
                own.lines()
                    .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
            })
            .and_then(|path| {
                std::fs::read_to_string(format!(
                    "/sys/fs/cgroup{}/memory.max",
                    path.trim_end_matches('/')
                ))
                .ok()
            })
            .and_then(|raw| raw.trim().parse::<u64>().ok());
        match (total, cgroup) {
            (Some(total), Some(limit)) => total.min(limit) / 4,
            (Some(only), None) | (None, Some(only)) => only / 4,
            (None, None) => u64::MAX,
        }
    })
}

/// A key hashes as its own seeded 64-bit hash, so what is left to mix needs no strong hasher.
type EntryCache = Cache<CacheKey, Arc<CachedResponse>, foldhash::fast::RandomState>;

fn build_moka_cache(max_bytes: u64) -> EntryCache {
    let ceiling = memory_ceiling();
    if max_bytes > ceiling {
        tracing::warn!(
            configured = max_bytes,
            used = ceiling,
            "global_cache_max_bytes is over a quarter of this machine's memory, so the memory cache keeps to that"
        );
    }
    Cache::builder()
        .max_capacity(max_bytes.min(ceiling))
        .weigher(entry_byte_weight)
        .expire_after(ResponseExpiry)
        .build_with_hasher(foldhash::fast::RandomState::default())
}

struct InnerMokaCache {
    max_bytes: u64,
    cache: EntryCache,
}

/// Purged domains are remembered one by one up to this many, and as a purge of all beyond it.
const MAX_PURGE_TARGETS: usize = 4096;

/// When each domain was last purged, so that an answer asked for before a purge is not stored
/// after it.
#[derive(Default)]
struct Purges {
    count: AtomicU64,
    all: AtomicU64,
    targets: DashMap<String, u64>,
}

impl Purges {
    /// Comes before the purge removes anything: an insert that does not see it yet has put its
    /// entry where the purge will find it.
    fn note(&self, target: Option<&str>) {
        let now = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        match target {
            Some(target) if self.targets.len() < MAX_PURGE_TARGETS => {
                self.targets.insert(target.to_owned(), now);
            }
            _ => {
                self.all.store(now, Ordering::SeqCst);
                self.targets.clear();
            }
        }
    }

    fn since(&self, mark: PurgeMark, key: &CacheKey) -> bool {
        let later = |target: &str| self.targets.get(target).is_some_and(|at| *at > mark.0);
        self.count.load(Ordering::SeqCst) != mark.0
            && (self.all.load(Ordering::SeqCst) > mark.0 || later(&key.domain) || later(&key.host))
    }
}

/// The purges a request knows of, taken before it looks anything up.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PurgeMark(u64);

#[derive(Clone)]
pub(crate) enum CollapseOutcome {
    Pending,
    Ready {
        identity: Arc<CachedResponse>,
        encoded: Option<(CacheVariant, Arc<CachedResponse>)>,
    },
    Stale(Arc<CachedResponse>),
    /// The answer is not one to share, so everyone asks the origin.
    Release,
    /// The leader's client left before the origin answered. One of the followers takes over, or a
    /// client that hangs up would send all of them to the origin at once.
    Abandoned,
}

pub(crate) enum CollapseRole {
    Leader(CollapseLeaderGuard),
    Follower(watch::Receiver<CollapseOutcome>),
}

pub(crate) struct CollapseLeaderGuard {
    key: CacheKey,
    inflight: Arc<DashMap<CacheKey, watch::Sender<CollapseOutcome>>>,
    tx: watch::Sender<CollapseOutcome>,
    completed: bool,
}

impl CollapseLeaderGuard {
    pub(crate) fn complete(
        mut self,
        identity: Arc<CachedResponse>,
        encoded: Option<(CacheVariant, Arc<CachedResponse>)>,
    ) {
        self.completed = true;
        self.inflight.remove(&self.key);
        let _ = self.tx.send(CollapseOutcome::Ready { identity, encoded });
    }

    pub(crate) fn complete_stale(mut self, stale: Arc<CachedResponse>) {
        self.completed = true;
        self.inflight.remove(&self.key);
        let _ = self.tx.send(CollapseOutcome::Stale(stale));
    }

    pub(crate) fn release(mut self) {
        self.completed = true;
        self.inflight.remove(&self.key);
        let _ = self.tx.send(CollapseOutcome::Release);
    }
}

impl Drop for CollapseLeaderGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.inflight.remove(&self.key);
            let _ = self.tx.send(CollapseOutcome::Abandoned);
        }
    }
}

/// Bytes a cache fill holds while it collects an origin body, counted against one node-wide
/// budget so that concurrent misses on distinct keys cannot pin unbounded memory.
pub(crate) struct FillPermit {
    used: Arc<AtomicU64>,
    limit: u64,
    held: u64,
}

impl FillPermit {
    pub(crate) fn reserve_up_to(&mut self, total: u64) -> bool {
        let Some(more) = total.checked_sub(self.held).filter(|more| *more > 0) else {
            return true;
        };
        let limit = self.limit;
        let reserved = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(more).filter(|next| *next <= limit)
            })
            .is_ok();
        if reserved {
            self.held = total;
        }
        reserved
    }
}

impl Drop for FillPermit {
    fn drop(&mut self) {
        self.used.fetch_sub(self.held, Ordering::AcqRel);
    }
}

pub(crate) struct RevalidationGuard {
    key: CacheKey,
    revalidating: Arc<DashSet<CacheKey>>,
}

impl Drop for RevalidationGuard {
    fn drop(&mut self) {
        self.revalidating.remove(&self.key);
    }
}

/// The most entries one node lists for one domain.
pub const MAX_CACHE_LISTING: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntryInfo {
    pub host: String,
    pub uri: String,
    pub variant: String,
    pub tier: String,
    /// Not kept in the disk tier's index, so `None` there until the object is read.
    pub status: Option<u16>,
    pub bytes: u64,
    pub age_secs: Option<u64>,
    pub ttl_left_secs: u64,
    pub tags: Vec<String>,
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheListing {
    pub matching: usize,
    pub bytes: u64,
    pub entries: Vec<CacheEntryInfo>,
}

impl CacheVariant {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PurgeRequest {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

impl PurgeRequest {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
            && self.prefixes.is_empty()
            && self.tags.is_empty()
            && self.hosts.is_empty()
    }
}

/// Lock-free in-memory HTTP response cache backed by `moka` W-TinyLFU with per-domain TTLs
/// and hot-reloadable `global_cache_max_bytes` capacity.
#[derive(Clone)]
pub struct ResponseCache {
    inner: Arc<ArcSwap<InnerMokaCache>>,
    resize_lock: Arc<Mutex<()>>,
    inflight: Arc<DashMap<CacheKey, watch::Sender<CollapseOutcome>>>,
    revalidating: Arc<DashSet<CacheKey>>,
    filling: Arc<AtomicU64>,
    purges: Arc<Purges>,
    disk: Option<Arc<super::disk::DiskTier>>,
}

impl std::fmt::Debug for ResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.load();
        f.debug_struct("ResponseCache")
            .field("max_bytes", &guard.max_bytes)
            .field("entry_count", &guard.cache.entry_count())
            .field("weighted_size", &guard.cache.weighted_size())
            .finish()
    }
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new(DEFAULT_GLOBAL_CACHE_MAX_BYTES)
    }
}

impl ResponseCache {
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(InnerMokaCache {
                max_bytes,
                cache: build_moka_cache(max_bytes),
            })),
            resize_lock: Arc::new(Mutex::new(())),
            inflight: Arc::default(),
            revalidating: Arc::default(),
            filling: Arc::default(),
            purges: Arc::default(),
            disk: None,
        }
    }

    pub fn with_disk(mut self, config: &crate::config::DiskCacheConfig) -> std::io::Result<Self> {
        self.disk = Some(super::disk::DiskTier::open(config)?);
        Ok(self)
    }

    #[must_use]
    pub fn max_single_entry_bytes(&self, configured_max_bytes: u64) -> u64 {
        match &self.disk {
            Some(disk) => disk.max_bytes(),
            None => configured_max_bytes.min(MAX_SINGLE_CACHE_ENTRY_CAP),
        }
    }

    /// An eighth of the memory cache, and never less than one object of the largest default size.
    pub(crate) fn fill_permit(&self, configured_max_bytes: u64) -> FillPermit {
        FillPermit {
            used: Arc::clone(&self.filling),
            limit: (configured_max_bytes.min(memory_ceiling()) / 8).max(MAX_SINGLE_CACHE_ENTRY_CAP),
            held: 0,
        }
    }

    pub(crate) async fn lookup(
        &self,
        key: &CacheKey,
        configured_max_bytes: u64,
        probe: &super::disk::LazyProbe<'_>,
    ) -> Option<Arc<CachedResponse>> {
        if let Some(hit) = self.get(key, configured_max_bytes) {
            return Some(hit);
        }
        match &self.disk {
            Some(disk) if configured_max_bytes > 0 => disk.get(key, probe.get()).await,
            _ => None,
        }
    }

    #[must_use]
    pub fn get(&self, key: &CacheKey, configured_max_bytes: u64) -> Option<Arc<CachedResponse>> {
        if configured_max_bytes == 0 {
            return None;
        }
        let current = self.inner.load();
        if current.max_bytes == configured_max_bytes {
            return current.cache.get(key);
        }
        drop(current);
        self.load_with_capacity(configured_max_bytes).cache.get(key)
    }

    /// Each key lives in one tier, so that the other cannot later serve an older copy.
    pub fn insert(&self, key: CacheKey, value: Arc<CachedResponse>, configured_max_bytes: u64) {
        if configured_max_bytes == 0 || value.ttl.is_zero() {
            return;
        }
        let current = self.inner.load();
        let resized;
        let cache = if current.max_bytes == configured_max_bytes {
            &current.cache
        } else {
            resized = self.load_with_capacity(configured_max_bytes);
            &resized.cache
        };
        if let Some(disk) = &self.disk {
            if value.body.len() as u64 > disk.ram_max_object_bytes() {
                cache.invalidate(&key);
                if disk.admit(&key) {
                    disk.insert(key, value);
                }
                return;
            }
            disk.remove(&key);
        }
        cache.insert(key, value);
    }

    pub(crate) fn purge_mark(&self) -> PurgeMark {
        PurgeMark(self.purges.count.load(Ordering::SeqCst))
    }

    /// [`Self::insert`] for what was fetched or derived after `mark`, unless a purge came between.
    pub(crate) fn insert_since(
        &self,
        mark: PurgeMark,
        key: CacheKey,
        value: Arc<CachedResponse>,
        configured_max_bytes: u64,
    ) {
        self.insert(key.clone(), value, configured_max_bytes);
        // Checked after the insert, so that a purge running right now misses it at most here.
        if self.purges.since(mark, &key) {
            self.remove(&key);
        }
    }

    /// Drops every variant of `key` but `kept`: what the origin says now replaces them.
    pub(crate) fn discard_variants(&self, key: &CacheKey, kept: Option<CacheVariant>) {
        for variant in [
            CacheVariant::Identity,
            CacheVariant::Gzip,
            CacheVariant::Brotli,
            CacheVariant::Zstd,
        ] {
            if Some(variant) != kept {
                self.remove(&key.with_variant(variant));
            }
        }
    }

    fn remove(&self, key: &CacheKey) {
        if let Some(disk) = &self.disk {
            disk.remove(key);
        }
        self.inner.load().cache.invalidate(key);
    }

    pub(crate) fn begin_collapse(&self, key: CacheKey) -> CollapseRole {
        let key = key.with_variant(CacheVariant::Identity);
        match self.inflight.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(entry) => {
                CollapseRole::Follower(entry.get().subscribe())
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                let (tx, _rx) = watch::channel(CollapseOutcome::Pending);
                vacant.insert(tx.clone());
                CollapseRole::Leader(CollapseLeaderGuard {
                    key,
                    inflight: Arc::clone(&self.inflight),
                    tx,
                    completed: false,
                })
            }
        }
    }

    pub(crate) fn try_begin_revalidation(&self, key: &CacheKey) -> Option<RevalidationGuard> {
        let key = key.with_variant(CacheVariant::Identity);
        if self.revalidating.insert(key.clone()) {
            Some(RevalidationGuard {
                key,
                revalidating: Arc::clone(&self.revalidating),
            })
        } else {
            None
        }
    }

    /// One caller at a time compresses a variant; the others serve what is already there.
    pub(crate) fn try_begin_derive(&self, variant_key: &CacheKey) -> Option<RevalidationGuard> {
        self.revalidating
            .insert(variant_key.clone())
            .then(|| RevalidationGuard {
                key: variant_key.clone(),
                revalidating: Arc::clone(&self.revalidating),
            })
    }

    /// [`Self::invalidate_domain`] on the blocking pool: it walks every entry of both tiers.
    pub async fn invalidate_domain_off_reactor(&self, domain_or_host: &str) {
        let (cache, target) = (self.clone(), domain_or_host.to_owned());
        let _ = tokio::task::spawn_blocking(move || cache.invalidate_domain(&target)).await;
    }

    /// [`Self::purge`] on the blocking pool: it walks every entry of both tiers.
    pub async fn purge_off_reactor(&self, domain_or_host: &str, req: &PurgeRequest) {
        let (cache, target, req) = (self.clone(), domain_or_host.to_owned(), req.clone());
        let _ = tokio::task::spawn_blocking(move || cache.purge(&target, &req)).await;
    }

    /// [`Self::entries`] on the blocking pool: it walks every entry of both tiers.
    pub async fn entries_off_reactor(
        &self,
        domain: &str,
        search: &str,
        limit: usize,
    ) -> CacheListing {
        let (cache, domain, search) = (self.clone(), domain.to_owned(), search.to_owned());
        tokio::task::spawn_blocking(move || cache.entries(&domain, &search, limit))
            .await
            .unwrap_or_default()
    }

    /// Collects the keys first, so that no predicate is left for every later `get` to evaluate
    /// until moka's maintenance gets to it.
    fn invalidate_matching(&self, matches: impl Fn(&CacheKey, &CachedResponse) -> bool) {
        let state = self.inner.load();
        let doomed: Vec<Arc<CacheKey>> = state
            .cache
            .iter()
            .filter(|(key, value)| matches(key, value))
            .map(|(key, _)| key)
            .collect();
        for key in doomed {
            state.cache.invalidate(&*key);
        }
        state.cache.run_pending_tasks();
    }

    pub fn invalidate_domain(&self, domain_or_host: &str) {
        let target = normalize_domain(domain_or_host).into_owned();
        if target.is_empty() {
            return;
        }
        self.purges.note(Some(&target));
        if let Some(disk) = &self.disk {
            disk.remove_matching(|k, _| *k.domain == *target || k.host == target);
        }
        self.invalidate_matching(|k, _| *k.domain == *target || k.host == target);
    }

    pub fn purge(&self, domain_or_host: &str, req: &PurgeRequest) {
        if req.is_empty() {
            self.invalidate_domain(domain_or_host);
            return;
        }
        let target = normalize_domain(domain_or_host).into_owned();
        if target.is_empty() {
            return;
        }
        self.purges.note(Some(&target));
        let urls: Vec<PurgedUrl> = req.urls.iter().map(|url| PurgedUrl::parse(url)).collect();
        let prefixes: Vec<(Option<String>, String)> =
            req.prefixes.iter().map(|p| split_url_target(p)).collect();
        let tags: Vec<String> = req
            .tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let hosts: Vec<String> = req
            .hosts
            .iter()
            .map(|h| normalize_domain(h).into_owned())
            .filter(|h| !h.is_empty())
            .collect();

        let matches = Arc::new(move |k: &CacheKey, entry_tags: &[String]| {
            if *k.domain != *target && k.host != target {
                return false;
            }
            if hosts.iter().any(|h| h == &k.host) {
                return true;
            }
            if tags
                .iter()
                .any(|wanted| entry_tags.iter().any(|t| t == wanted))
            {
                return true;
            }
            if prefixes.iter().any(|(host, prefix)| {
                host.as_deref().is_none_or(|h| h == k.host) && k.uri.starts_with(prefix.as_str())
            }) {
                return true;
            }
            urls.iter().any(|url| url.matches(k))
        });
        if let Some(disk) = &self.disk {
            disk.remove_matching(|k, entry_tags| matches(k, entry_tags));
        }
        self.invalidate_matching(|k, v| matches(k, &v.tags));
    }

    /// What is cached for one domain right now, largest first, for the panel's inspector.
    #[must_use]
    pub fn entries(&self, domain: &str, search: &str, limit: usize) -> CacheListing {
        let target = normalize_domain(domain).into_owned();
        let search = search.trim().to_ascii_lowercase();
        let wanted = |key: &CacheKey| {
            (*key.domain == *target || key.host == target)
                && (search.is_empty() || contains_ignore_ascii_case(&key.uri, &search))
        };
        let now = Instant::now();
        let mut entries: Vec<CacheEntryInfo> = self
            .inner
            .load()
            .cache
            .iter()
            .filter(|(key, _)| wanted(key))
            .map(|(key, value)| CacheEntryInfo {
                host: key.host.clone(),
                uri: key.uri.clone(),
                variant: key.variant.label().to_owned(),
                tier: "memory".to_owned(),
                status: Some(value.status.as_u16()),
                bytes: (value.body.len() + value.raw_body.as_ref().map_or(0, Bytes::len)) as u64,
                age_secs: Some(value.age_secs(now)),
                ttl_left_secs: value
                    .ttl
                    .saturating_sub(now.saturating_duration_since(value.created_at))
                    .as_secs(),
                tags: value.tags.clone(),
                rule_id: Some(value.rule_id.clone()).filter(|rule| !rule.is_empty()),
            })
            .collect();
        if let Some(disk) = &self.disk {
            entries.extend(disk.entries(&wanted));
        }
        let matching = entries.len();
        let bytes = entries.iter().map(|entry| entry.bytes).sum();
        entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.uri.cmp(&b.uri)));
        entries.truncate(limit);
        CacheListing {
            matching,
            bytes,
            entries,
        }
    }

    pub fn invalidate_all(&self) {
        self.purges.note(None);
        if let Some(disk) = &self.disk {
            disk.remove_matching(|_, _| true);
        }
        let state = self.inner.load();
        state.cache.invalidate_all();
        state.cache.run_pending_tasks();
    }

    pub fn run_pending_tasks(&self) {
        self.inner.load().cache.run_pending_tasks();
    }

    #[must_use]
    pub fn entry_count(&self) -> u64 {
        self.inner.load().cache.entry_count()
    }

    #[must_use]
    pub fn weighted_size(&self) -> u64 {
        self.inner.load().cache.weighted_size()
    }

    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        self.inner.load().max_bytes
    }

    fn load_with_capacity(&self, configured_max_bytes: u64) -> Arc<InnerMokaCache> {
        let current = self.inner.load_full();
        if current.max_bytes == configured_max_bytes {
            return current;
        }

        let Ok(_guard) = self.resize_lock.lock() else {
            return current;
        };
        let rechecked = self.inner.load_full();
        if rechecked.max_bytes == configured_max_bytes {
            return rechecked;
        }

        let rebuilt = Arc::new(InnerMokaCache {
            max_bytes: configured_max_bytes,
            cache: build_moka_cache(configured_max_bytes),
        });
        self.inner.store(Arc::clone(&rebuilt));
        rebuilt
    }
}

/// A URL to purge, read as cache keys hold URLs.
struct PurgedUrl {
    host: Option<String>,
    path: String,
    /// The query's parameters in key order, or `None` for every entry of the path.
    params: Option<Vec<String>>,
}

impl PurgedUrl {
    fn parse(raw: &str) -> Self {
        let (host, target) = split_url_target(raw);
        let (path, params) = match target.split_once('?') {
            Some((path, query)) => {
                let sorted = normalize_query(Some(query), &QueryKey::Include);
                let params = sorted.split('&').filter(|param| !param.is_empty());
                (path.to_owned(), Some(params.map(str::to_owned).collect()))
            }
            None => (target, None),
        };
        Self { host, path, params }
    }

    /// The rule that made the key may have left parameters out, so a key matches when it holds no
    /// parameter the URL lacks.
    fn matches(&self, key: &CacheKey) -> bool {
        let (path, query) = key.uri.split_once('?').unwrap_or((&key.uri, ""));
        self.host.as_deref().is_none_or(|host| host == key.host)
            && path == self.path
            && self.params.as_ref().is_none_or(|params| {
                let mut params = params.iter();
                query
                    .split('&')
                    .filter(|kept| !kept.is_empty())
                    .all(|kept| params.any(|param| param == kept))
            })
    }
}

/// `haystack.to_ascii_lowercase().contains(lower_needle)` without the copy.
fn contains_ignore_ascii_case(haystack: &str, lower_needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(lower_needle.len())
        .any(|window| window.eq_ignore_ascii_case(lower_needle.as_bytes()))
}

fn split_url_target(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        match rest.find('/') {
            Some(slash) => {
                let host = normalize_domain(&rest[..slash]).into_owned();
                let pq = &rest[slash..];
                (
                    (!host.is_empty()).then_some(host),
                    if pq.is_empty() {
                        "/".to_string()
                    } else {
                        pq.to_string()
                    },
                )
            }
            None => {
                let host = normalize_domain(rest).into_owned();
                ((!host.is_empty()).then_some(host), "/".to_string())
            }
        }
    } else if trimmed.starts_with('/') {
        (None, trimmed.to_string())
    } else {
        (None, format!("/{trimmed}"))
    }
}

#[must_use]
pub fn normalize_query(raw_query: Option<&str>, key: &QueryKey) -> String {
    let mut out = String::new();
    push_normalized_query(&mut out, None, raw_query, key);
    out
}

/// Appends `lead` and the normalized query, or nothing when the query is empty.
fn push_normalized_query(
    out: &mut String,
    lead: Option<char>,
    raw_query: Option<&str>,
    key: &QueryKey,
) {
    let Some(raw) = raw_query.filter(|q| !q.is_empty()) else {
        return;
    };
    if *key == QueryKey::Ignore {
        return;
    }
    if *key == QueryKey::Include && is_normalized_query(raw) {
        out.extend(lead);
        out.push_str(raw);
        return;
    }
    let mut pairs: Vec<(&str, Option<&str>)> = raw
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        })
        .filter(|(k, _)| match key {
            QueryKey::Include => true,
            QueryKey::Ignore => false,
            QueryKey::Only(only) => only.iter().any(|wanted| wanted == k),
            QueryKey::Except(except) => !except.iter().any(|skipped| skipped == k),
        })
        .collect();
    if pairs.is_empty() {
        return;
    }
    if let Some(lead) = lead {
        out.push(lead);
    }
    // By name only and stable: an origin may read the first or the last of a repeated name, so
    // `a=1&a=2` and `a=2&a=1` must not share an entry.
    pairs.sort_by(|left, right| left.0.cmp(right.0));
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        if let Some(v) = v {
            out.push('=');
            out.push_str(v);
        }
    }
}

/// Whether every parameter is there already in key order, as for most URLs.
fn is_normalized_query(raw: &str) -> bool {
    let mut last = "";
    raw.split('&').all(|part| {
        let name = part.split_once('=').map_or(part, |(name, _)| name);
        let ordered = !part.is_empty() && last <= name;
        last = name;
        ordered
    })
}

/// Name and value of each request cookie, borrowed from the headers. In bytes, since the backend
/// gets a field with bytes outside ASCII as well; a cookie without `=` has an empty value.
fn request_cookies(headers: &HeaderMap) -> impl Iterator<Item = (&[u8], &[u8])> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.iter().position(|byte| *byte == b'=') {
            Some(at) => (pair[..at].trim_ascii(), pair[at + 1..].trim_ascii()),
            None => (pair, &[][..]),
        })
}

#[must_use]
pub fn cookie_matches_pattern(cookie_name: &str, pattern: &str) -> bool {
    cookie_name_matches(cookie_name.as_bytes(), pattern)
}

fn cookie_name_matches(cookie_name: &[u8], pattern: &str) -> bool {
    let pat = pattern.trim();
    if let Some(prefix) = pat.strip_suffix('*') {
        cookie_name.starts_with(prefix.as_bytes())
    } else {
        cookie_name == pat.as_bytes()
    }
}

#[must_use]
pub fn has_application_cookies(headers: &HeaderMap) -> bool {
    request_cookies(headers).any(|(name, _)| !name.starts_with(b"__ditch_"))
}

enum PathCondition {
    Any,
    Exact(String),
    Prefix(String),
    Regex(regex::Regex),
    /// A pattern that does not compile matches nothing.
    Never,
}

impl PathCondition {
    fn compile(when: &CacheCondition, domain: &str, rule_id: &str) -> Self {
        let (Some(match_type), Some(pattern)) = (when.match_type.as_ref(), when.pattern.as_deref())
        else {
            return Self::Any;
        };
        match match_type {
            PathMatchType::Exact => Self::Exact(pattern.to_owned()),
            PathMatchType::Prefix => Self::Prefix(pattern.to_owned()),
            PathMatchType::Regex => match regex::Regex::new(pattern) {
                Ok(regex) => Self::Regex(regex),
                Err(err) => {
                    tracing::error!(domain, rule_id, %err, "Skipping a cache rule with an invalid regex");
                    Self::Never
                }
            },
        }
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => path.starts_with(prefix.as_str()),
            Self::Regex(regex) => regex.is_match(path),
            Self::Never => false,
        }
    }
}

/// A cache rule with everything a request would otherwise work out again: the compiled path
/// pattern, the normalized hosts and the rule's counters.
pub struct CompiledCacheRule {
    rule: CacheRule,
    domain: Arc<str>,
    key_domain: Arc<str>,
    path: PathCondition,
    hosts: Vec<String>,
    series: OnceLock<CacheSeries>,
}

impl std::ops::Deref for CompiledCacheRule {
    type Target = CacheRule;

    fn deref(&self) -> &CacheRule {
        &self.rule
    }
}

impl CompiledCacheRule {
    fn compile(rule: CacheRule, domain: &Arc<str>) -> Arc<Self> {
        Arc::new(Self {
            path: PathCondition::compile(&rule.when, domain, &rule.id),
            hosts: rule
                .when
                .hosts
                .iter()
                .map(|host| normalize_domain(host).into_owned())
                .collect(),
            key_domain: normalize_domain(domain).into(),
            domain: Arc::clone(domain),
            series: OnceLock::new(),
            rule,
        })
    }

    /// The domain as cache keys hold it.
    pub(crate) fn key_domain(&self) -> Arc<str> {
        Arc::clone(&self.key_domain)
    }

    fn series(&self) -> &CacheSeries {
        self.series
            .get_or_init(|| metrics().cache_series(&self.domain, &self.rule.id))
    }

    pub(crate) fn record(&self, hit: bool, stale: bool, bytes_served: u64) {
        self.series().record(hit, stale, bytes_served);
    }

    pub(crate) fn record_collapsed(&self) {
        self.series().collapsed();
    }

    fn matches(
        &self,
        method: &Method,
        uri_path: &str,
        raw_query: Option<&str>,
        host: &str,
        headers: &HeaderMap,
        is_static: bool,
    ) -> bool {
        let when = &self.rule.when;
        if when.methods.is_empty() {
            if !matches!(*method, Method::GET | Method::HEAD) {
                return false;
            }
        } else if !when
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method.as_str()))
        {
            return false;
        }

        if !self.path.matches(uri_path) {
            return false;
        }

        if !when.extensions.is_empty() {
            let ext_ok = path_matches_extensions(uri_path, &when.extensions)
                || (is_static
                    && uri_path.ends_with('/')
                    && path_matches_extensions("index.html", &when.extensions));
            if !ext_ok {
                return false;
            }
        }

        if !self.hosts.is_empty() {
            let norm_host = normalize_domain(host);
            if !self.hosts.iter().any(|h| *h == norm_host) {
                return false;
            }
        }

        if let Some(presence) = when.query {
            let has_query = raw_query.is_some_and(|q| !q.is_empty());
            match presence {
                Presence::Present if !has_query => return false,
                Presence::Absent if has_query => return false,
                _ => {}
            }
        }

        for cond in &when.headers {
            let mut values = headers.get_all(cond.name.as_str()).iter().peekable();
            if values.peek().is_none() {
                return false;
            }
            if let Some(expected) = &cond.equals
                && !values.any(|v| v.as_bytes() == expected.as_bytes())
            {
                return false;
            }
        }

        when.cookies.iter().all(|required| {
            request_cookies(headers).any(|(name, _)| cookie_name_matches(name, required))
        })
    }
}

/// A domain's cache rules, compiled once per configuration.
pub struct CacheRules {
    rules: Vec<Arc<CompiledCacheRule>>,
    under_attack: Option<Arc<CompiledCacheRule>>,
    is_static: bool,
}

impl CacheRules {
    #[must_use]
    pub fn compile(domain_cfg: &DomainConfig) -> Self {
        let opt = &domain_cfg.optimization;
        let domain: Arc<str> = domain_cfg.domain.as_str().into();
        let under_attack = opt
            .cache
            .under_attack
            .filter(|ua| opt.cache_enabled && ua.anonymous_html_secs > 0)
            .map(|ua| {
                let rule = CacheRule {
                    id: UNDER_ATTACK_HTML_RULE_ID.to_string(),
                    when: CacheCondition::default(),
                    action: CacheAction::Cache,
                    edge_ttl: EdgeTtl::RespectOrigin {
                        default_secs: ua.anonymous_html_secs,
                    },
                    browser_ttl: BrowserTtl::Respect,
                    status_ttl: BTreeMap::new(),
                    key: CacheKeyConfig::default(),
                    bypass_on_cookies: Vec::new(),
                    strip_set_cookie: false,
                    ignore_vary: false,
                    cache_private: false,
                };
                CompiledCacheRule::compile(rule, &domain)
            });
        Self {
            rules: opt
                .cache_rules()
                .into_iter()
                .map(|rule| CompiledCacheRule::compile(rule, &domain))
                .collect(),
            under_attack,
            is_static: matches!(domain_cfg.mode, DomainMode::Static { .. }),
        }
    }
}

#[must_use]
pub fn match_cache_rule<'a>(
    rules: &'a CacheRules,
    method: &Method,
    uri_path: &str,
    raw_query: Option<&str>,
    host: &str,
    headers: &HeaderMap,
) -> Option<&'a Arc<CompiledCacheRule>> {
    let matched = rules
        .rules
        .iter()
        .find(|rule| rule.matches(method, uri_path, raw_query, host, headers, rules.is_static));
    matched.or_else(|| {
        rules.under_attack.as_ref().filter(|_| {
            matches!(*method, Method::GET | Method::HEAD) && !has_application_cookies(headers)
        })
    })
}

#[must_use]
pub fn should_bypass_on_cookies(headers: &HeaderMap, bypass_patterns: &[String]) -> bool {
    !bypass_patterns.is_empty()
        && request_cookies(headers).any(|(name, _)| {
            bypass_patterns
                .iter()
                .any(|pat| cookie_name_matches(name, pat))
        })
}

/// Headers a backend may build links, redirects or another method's answer from. They reach it
/// only when the rule keys them.
const UNKEYED_POISON_HEADERS: [&str; 12] = [
    "x-forwarded-host",
    "x-host",
    "x-forwarded-server",
    "x-original-url",
    "x-rewrite-url",
    "x-original-host",
    "x-forwarded-scheme",
    "x-forwarded-prefix",
    "x-forwarded-path",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

pub fn strip_unkeyed_poison_headers(headers: &mut HeaderMap, keyed_headers: &[String]) {
    for name in UNKEYED_POISON_HEADERS {
        if !keyed_headers.iter().any(|k| k.eq_ignore_ascii_case(name)) {
            headers.remove(name);
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CachePolicyDecision {
    pub ttl: Duration,
    pub override_header: Option<HeaderValue>,
    pub strip_set_cookie: bool,
}

/// Evaluates origin `Cache-Control` headers. Client request `Cache-Control: no-cache` is
/// deliberately ignored so attackers cannot bypass the RAM cache during an L7 flood.
#[cfg(test)]
#[must_use]
pub(crate) fn evaluate_cache_policy(
    req_headers: &HeaderMap,
    resp_headers: &HeaderMap,
    opt: &crate::config::OptimizationConfig,
) -> Option<CachePolicyDecision> {
    let rules = opt.cache_rules();
    let rule = rules.first()?;
    evaluate_rule_policy(req_headers, "/", StatusCode::OK, resp_headers, rule)
}

/// `path` is the one the rule matched.
#[must_use]
pub(crate) fn evaluate_rule_policy(
    req_headers: &HeaderMap,
    path: &str,
    status: StatusCode,
    resp_headers: &HeaderMap,
    rule: &CacheRule,
) -> Option<CachePolicyDecision> {
    if rule.action != CacheAction::Cache || req_headers.contains_key(AUTHORIZATION) {
        return None;
    }
    // These answer the client's own Range or preconditions, not the resource.
    if matches!(
        status,
        StatusCode::PARTIAL_CONTENT
            | StatusCode::NOT_MODIFIED
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::RANGE_NOT_SATISFIABLE
    ) {
        return None;
    }
    if rule.id == UNDER_ATTACK_HTML_RULE_ID && !is_html_content_type(resp_headers) {
        return None;
    }
    if !rule.when.extensions.is_empty() && !content_fits_extension(path, resp_headers) {
        return None;
    }

    let mut has_set_cookie = false;
    for val in resp_headers.get_all(SET_COOKIE) {
        has_set_cookie = true;
        if val.as_bytes().trim_ascii_start().starts_with(b"__ditch_") {
            return None;
        }
    }
    if has_set_cookie && !rule.strip_set_cookie {
        return None;
    }

    if !rule.ignore_vary && !vary_is_allowed(resp_headers, &rule.key.headers) {
        return None;
    }

    let directives = parse_cache_control(resp_headers);
    if directives.private && !rule.cache_private {
        return None;
    }
    if matches!(rule.edge_ttl, EdgeTtl::RespectOrigin { .. }) {
        if directives.no_store || directives.no_cache || directives.private {
            return None;
        }
        if !directives.saw_header && pragma_has_no_cache(resp_headers) {
            return None;
        }
    }

    let ttl_secs = if let Some(status_override) = lookup_status_ttl(&rule.status_ttl, status) {
        status_override
    } else if status == StatusCode::OK {
        match rule.edge_ttl {
            EdgeTtl::Override { secs } => secs,
            EdgeTtl::RespectOrigin { default_secs } => {
                if let Some(s_max) = directives.s_maxage {
                    s_max
                } else if let Some(m_age) = directives.max_age {
                    m_age
                } else if let Some(exp_secs) = parse_expires_ttl(resp_headers) {
                    exp_secs
                } else {
                    default_secs
                }
            }
        }
    } else {
        0
    };

    if ttl_secs == 0 {
        return None;
    }

    let override_header = match rule.browser_ttl {
        BrowserTtl::Respect => None,
        BrowserTtl::Override { secs: 0 } => Some(HeaderValue::from_static("no-cache")),
        BrowserTtl::Override { secs } => {
            HeaderValue::from_str(&format!("public, max-age={secs}")).ok()
        }
    };

    Some(CachePolicyDecision {
        ttl: Duration::from_secs(ttl_secs),
        override_header,
        strip_set_cookie: has_set_cookie && rule.strip_set_cookie,
    })
}

/// Whether the response's media type can be what a request for `path` names. A page or JSON under
/// `.css` is how a personalised answer from an origin that ignores trailing path info would reach
/// a static-looking key. A response without a type is not judged.
fn content_fits_extension(path: &str, headers: &HeaderMap) -> bool {
    let Some(media) = headers.get(CONTENT_TYPE) else {
        return true;
    };
    let media = media.to_str().unwrap_or_default();
    let media = media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let Some((_, extension)) = file_name.rsplit_once('.') else {
        return true;
    };
    let extension = extension.to_ascii_lowercase();

    let json = media == "application/json" || media == "text/json" || media.ends_with("+json");
    let binary = media == "application/octet-stream";
    match extension.as_str() {
        "css" => media == "text/css",
        "js" | "mjs" | "cjs" => matches!(
            media.as_str(),
            "text/javascript"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "text/ecmascript"
        ),
        "png" | "apng" | "jpg" | "jpeg" | "jfif" | "gif" | "webp" | "avif" | "jxl" | "heic"
        | "svg" | "ico" | "bmp" | "tif" | "tiff" => media.starts_with("image/") || binary,
        "woff" | "woff2" | "ttf" | "otf" | "eot" => {
            media.starts_with("font/")
                || media.starts_with("application/font-")
                || media.starts_with("application/x-font")
                || media == "application/vnd.ms-fontobject"
                || binary
        }
        "mp4" | "m4v" | "webm" | "mkv" | "mov" | "mp3" | "m4a" | "aac" | "ogg" | "oga" | "ogv"
        | "opus" | "wav" | "flac" => {
            media.starts_with("video/")
                || media.starts_with("audio/")
                || media == "application/ogg"
                || binary
        }
        "json" | "map" => json,
        "html" | "htm" => true,
        _ => !(json || is_html_media(&media)),
    }
}

fn is_html_media(media: &str) -> bool {
    media.eq_ignore_ascii_case("text/html") || media.eq_ignore_ascii_case("application/xhtml+xml")
}

/// The path cache rules judge, or `None` when an origin could resolve the raw path to another
/// resource than it reads as: `;` parameters, backslashes, empty or dot segments, encoded
/// separators, dots, `%` or controls, and the trailing dots and spaces Windows drops. The key
/// stays the raw path, since a decoded one would let `/a%2561` share an entry with `/aa`.
#[must_use]
pub fn cacheable_path(raw: &str) -> Option<Cow<'_, str>> {
    if !raw.starts_with('/') || raw.contains(['\\', ';']) || raw.contains("//") {
        return None;
    }
    let decoded = if raw.contains('%') {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'%' {
                out.push(bytes[index]);
                index += 1;
                continue;
            }
            let hex = bytes.get(index + 1..index + 3)?;
            let byte = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            if byte < 0x20 || matches!(byte, b'/' | b'\\' | b';' | b'.' | b'%' | b'?' | b'#' | 0x7f)
            {
                return None;
            }
            out.push(byte);
            index += 3;
        }
        Cow::Owned(String::from_utf8(out).ok()?)
    } else {
        Cow::Borrowed(raw)
    };
    let segments = decoded[1..].strip_suffix('/').unwrap_or(&decoded[1..]);
    let ambiguous = !segments.is_empty()
        && segments.split('/').any(|segment| {
            segment.contains("::$")
                || segment.ends_with(['.', ' '])
                || segment.trim_matches('.').is_empty()
        });
    (!ambiguous).then_some(decoded)
}

fn is_html_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| is_html_media(ct.split(';').next().unwrap_or(ct).trim()))
}

fn lookup_status_ttl(status_ttl: &BTreeMap<String, u64>, status: StatusCode) -> Option<u64> {
    if status_ttl.is_empty() {
        return None;
    }
    let code = status.as_u16();
    if let Some(exact) = status_ttl.get(&code.to_string()) {
        return Some(*exact);
    }
    let class = code / 100;
    for (k, v) in status_ttl {
        if parse_status_key(k) == Some((class, true)) {
            return Some(*v);
        }
    }
    None
}

pub(crate) fn vary_is_allowed(headers: &HeaderMap, key_headers: &[String]) -> bool {
    for val in headers.get_all(VARY) {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if token == "*" {
                return false;
            }
            if !token.eq_ignore_ascii_case("accept-encoding")
                && !key_headers.iter().any(|h| h.eq_ignore_ascii_case(token))
            {
                return false;
            }
        }
    }
    true
}

pub fn extract_and_strip_cache_tags(headers: &mut HeaderMap) -> Vec<String> {
    let mut tags = Vec::new();
    for val in headers.get_all(&CACHE_TAG) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                let trimmed = part.trim();
                if !trimmed.is_empty() && !tags.iter().any(|t| t == trimmed) {
                    tags.push(trimmed.to_string());
                }
            }
        }
    }
    headers.remove(&CACHE_TAG);
    tags
}

#[derive(Default)]
struct ParsedCacheControl {
    saw_header: bool,
    no_store: bool,
    no_cache: bool,
    private: bool,
    max_age: Option<u64>,
    s_maxage: Option<u64>,
}

fn parse_cache_control(headers: &HeaderMap) -> ParsedCacheControl {
    let mut out = ParsedCacheControl::default();

    for val in headers.get_all(CACHE_CONTROL) {
        out.saw_header = true;
        let Ok(raw) = val.to_str() else {
            out.no_store = true;
            return out;
        };

        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (name, maybe_val) = match trimmed.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v.trim().trim_matches('"'))),
                None => (trimmed, None),
            };

            if name.eq_ignore_ascii_case("no-store") {
                out.no_store = true;
            } else if name.eq_ignore_ascii_case("no-cache") {
                out.no_cache = true;
            } else if name.eq_ignore_ascii_case("private") {
                out.private = true;
            } else if name.eq_ignore_ascii_case("max-age") {
                out.max_age = Some(maybe_val.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0));
            } else if name.eq_ignore_ascii_case("s-maxage") {
                out.s_maxage = Some(maybe_val.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0));
            }
        }
    }

    out
}

fn pragma_has_no_cache(headers: &HeaderMap) -> bool {
    headers
        .get_all(PRAGMA)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("no-cache"))
}

fn parse_expires_ttl(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(EXPIRES)?.to_str().ok()?;
    let Some(exp_unix) = parse_http_date(raw) else {
        return Some(0);
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if exp_unix <= now_unix {
        Some(0)
    } else {
        Some((exp_unix - now_unix) as u64)
    }
}

/// Parses IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`),
/// or ANSI C `asctime()` (`Sun Nov  6 08:49:37 1994`) into Unix seconds.
#[must_use]
pub fn parse_http_date(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (day, month, year, hms) = if let Some((_, rest)) = s.split_once(',') {
        let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
        if parts.len() == 5 && parts[4] == "GMT" {
            let d: u32 = parts[0].parse().ok()?;
            let m = parse_month(parts[1])?;
            let y: i32 = parts[2].parse().ok()?;
            (d, m, y, parts[3])
        } else if parts.len() == 3 && parts[2] == "GMT" {
            let mut dmy = parts[0].split('-');
            let d: u32 = dmy.next()?.parse().ok()?;
            let m = parse_month(dmy.next()?)?;
            let y2: i32 = dmy.next()?.parse().ok()?;
            let y = if y2 >= 70 { 1900 + y2 } else { 2000 + y2 };
            (d, m, y, parts[1])
        } else {
            return None;
        }
    } else {
        let parts: Vec<&str> = s.split_ascii_whitespace().collect();
        if parts.len() != 5 {
            return None;
        }
        let m = parse_month(parts[1])?;
        let d: u32 = parts[2].parse().ok()?;
        let y: i32 = parts[4].parse().ok()?;
        (d, m, y, parts[3])
    };

    if !(1..=31).contains(&day) || year < 1970 {
        return None;
    }
    let mut time_parts = hms.split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let min: u32 = time_parts.next()?.parse().ok()?;
    let sec: u32 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec.min(59)))
}

fn parse_month(m: &str) -> Option<u32> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[must_use]
pub fn client_conditional_matches(req_headers: &HeaderMap, cached_headers: &HeaderMap) -> bool {
    if req_headers.contains_key(http::header::IF_NONE_MATCH) {
        let Some(cached_etag) = cached_headers.get(ETAG).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let cached_weak = strip_weak_etag(cached_etag);
        for val in req_headers.get_all(http::header::IF_NONE_MATCH) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            if raw.trim() == "*" {
                return true;
            }
            for candidate in raw.split(',') {
                let candidate = candidate.trim();
                if !candidate.is_empty() && strip_weak_etag(candidate) == cached_weak {
                    return true;
                }
            }
        }
        return false;
    }

    if let Some(ims) = req_headers
        .get(http::header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        && let Some(lm) = cached_headers
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
    {
        if ims.trim() == lm.trim() {
            return true;
        }
        if let (Some(ims_ts), Some(lm_ts)) = (parse_http_date(ims), parse_http_date(lm)) {
            return lm_ts <= ims_ts;
        }
    }

    false
}

fn strip_weak_etag(etag: &str) -> &str {
    let trimmed = etag.trim();
    trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeSpec {
    NotPresent,
    Satisfiable { start: usize, end: usize },
    Unsatisfiable,
}

#[must_use]
pub fn parse_byte_range(
    req_headers: &HeaderMap,
    cached_headers: &HeaderMap,
    total_len: usize,
) -> ByteRangeSpec {
    let Some(raw_range) = req_headers
        .get(http::header::RANGE)
        .and_then(|v| v.to_str().ok())
    else {
        return ByteRangeSpec::NotPresent;
    };

    if let Some(if_range) = req_headers
        .get(http::header::IF_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        let if_range = if_range.trim();
        let matches = if if_range.starts_with('"') || if_range.starts_with("W/\"") {
            cached_headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|etag| etag.trim() == if_range)
        } else {
            cached_headers
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|lm| lm.trim() == if_range)
        };
        if !matches {
            return ByteRangeSpec::NotPresent;
        }
    }

    let Some(spec) = raw_range.trim().strip_prefix("bytes=") else {
        return ByteRangeSpec::NotPresent;
    };
    if spec.contains(',') {
        return ByteRangeSpec::NotPresent;
    }
    if total_len == 0 {
        return ByteRangeSpec::Unsatisfiable;
    }
    let Some((start_str, end_str)) = spec.trim().split_once('-') else {
        return ByteRangeSpec::Unsatisfiable;
    };
    let (start_str, end_str) = (start_str.trim(), end_str.trim());
    if start_str.is_empty() {
        let Ok(suffix) = end_str.parse::<usize>() else {
            return ByteRangeSpec::Unsatisfiable;
        };
        if suffix == 0 {
            return ByteRangeSpec::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        ByteRangeSpec::Satisfiable {
            start,
            end: total_len - 1,
        }
    } else {
        let Ok(start) = start_str.parse::<usize>() else {
            return ByteRangeSpec::Unsatisfiable;
        };
        if start >= total_len {
            return ByteRangeSpec::Unsatisfiable;
        }
        let end = if end_str.is_empty() {
            total_len - 1
        } else {
            let Ok(parsed_end) = end_str.parse::<usize>() else {
                return ByteRangeSpec::Unsatisfiable;
            };
            if parsed_end < start {
                return ByteRangeSpec::Unsatisfiable;
            }
            parsed_end.min(total_len - 1)
        };
        ByteRangeSpec::Satisfiable { start, end }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheTestRequest {
    pub url: String,
    #[serde(default = "default_test_method")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
}

fn default_test_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheTestResult {
    pub matched_rule: Option<String>,
    pub action: Option<CacheAction>,
    pub bypassed_by_cookie: bool,
    pub cache_key: Option<String>,
    pub edge_ttl: Option<EdgeTtl>,
    pub browser_ttl: Option<BrowserTtl>,
}

#[must_use]
pub fn evaluate_request_for_test(
    domain_cfg: &DomainConfig,
    req: &CacheTestRequest,
) -> CacheTestResult {
    let method = Method::from_bytes(req.method.trim().as_bytes()).unwrap_or(Method::GET);
    let (maybe_host, pq) = split_url_target(&req.url);
    let host = maybe_host.unwrap_or_else(|| normalize_domain(&domain_cfg.domain).into_owned());
    let (path, raw_query) = match pq.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (pq.as_str(), None),
    };

    let mut headers = HeaderMap::new();
    for (k, v) in &req.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.append(name, val);
        }
    }
    if !req.cookies.is_empty() {
        let joined = req
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if let Ok(val) = HeaderValue::from_str(&joined) {
            headers.append(COOKIE, val);
        }
    }

    let rules = CacheRules::compile(domain_cfg);
    let rule = cacheable_path(path).and_then(|rule_path| {
        match_cache_rule(&rules, &method, &rule_path, raw_query, &host, &headers)
    });
    let Some(rule) = rule else {
        return CacheTestResult {
            matched_rule: None,
            action: None,
            bypassed_by_cookie: false,
            cache_key: None,
            edge_ttl: None,
            browser_ttl: None,
        };
    };

    let bypassed_by_cookie = rule.action == CacheAction::Cache
        && should_bypass_on_cookies(&headers, &rule.bypass_on_cookies);
    let cache_key = if rule.action == CacheAction::Cache && !bypassed_by_cookie {
        let key = CacheKey::build(
            normalize_domain(&domain_cfg.domain).into(),
            &host,
            path,
            raw_query,
            &headers,
            &rule.key,
            CacheVariant::Identity,
        );
        Some(key.display_key())
    } else {
        None
    };

    CacheTestResult {
        matched_rule: Some(rule.id.clone()),
        action: Some(if bypassed_by_cookie {
            CacheAction::Bypass
        } else {
            rule.action
        }),
        bypassed_by_cookie,
        cache_key,
        edge_ttl: Some(rule.edge_ttl),
        browser_ttl: Some(rule.browser_ttl),
    }
}

#[must_use]
pub fn path_matches_extensions(uri_path: &str, configured_extensions: &[String]) -> bool {
    let file_name = uri_path.rsplit('/').next().unwrap_or(uri_path);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }

    configured_extensions.iter().any(|raw| {
        let candidate = raw.trim().trim_start_matches('.');
        !candidate.is_empty() && ext.eq_ignore_ascii_case(candidate)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OptimizationConfig;

    #[test]
    fn the_scheme_and_a_host_spelled_with_a_port_get_their_own_entries() {
        let key = |encrypted: bool, authority: &str| {
            CacheKey::new(
                "site.example".into(),
                "site.example".to_owned(),
                "/app.js".to_owned(),
                Vec::new(),
                CacheVariant::Identity,
            )
            .with_origin(encrypted, authority)
        };
        let plain = key(true, "site.example");
        assert!(plain.extra.is_empty());
        assert_ne!(plain, key(false, "site.example"));
        assert_ne!(plain, key(true, "site.example:1337"));
        assert_ne!(key(false, "site.example"), key(true, "site.example:1337"));
        assert_eq!(
            key(true, "site.example:1337"),
            key(true, "site.example:1337")
        );

        for spelling in ["Site.Example", "site.example.", "SITE.EXAMPLE."] {
            let req = http::Request::builder()
                .header(http::header::HOST, spelling)
                .body(())
                .expect("request");
            let told = crate::proxy::client_host_value(&req, "site.example").expect("host");
            assert_eq!(
                key(true, told.to_str().expect("text")),
                plain,
                "{spelling} shares the entry"
            );
        }
    }

    /// Pinned strings: `display_key` is hashed into disk object names.
    #[test]
    fn cache_keys_keep_their_golden_form() {
        let key_cfg = CacheKeyConfig {
            query: QueryKey::Except(vec!["utm".to_owned()]),
            headers: vec!["Accept-Language".to_owned(), "X-Ver".to_owned()],
            cookies: vec!["lang".to_owned(), "missing".to_owned()],
        };
        let mut headers = HeaderMap::new();
        headers.append("accept-language", HeaderValue::from_static(" pl "));
        headers.append("accept-language", HeaderValue::from_static("en"));
        headers.append(COOKIE, HeaderValue::from_static("a=1; lang=cs"));
        let key = |raw_query: Option<&str>, cfg: &CacheKeyConfig, encrypted, authority: &str| {
            let two_step = CacheKey::build(
                "site.example".into(),
                "site.example",
                "/p/a.js",
                raw_query,
                &headers,
                cfg,
                CacheVariant::Identity,
            )
            .with_origin(encrypted, authority);
            let key = CacheKey::build_with_origin(
                "site.example".into(),
                "site.example",
                "/p/a.js",
                raw_query,
                &headers,
                cfg,
                encrypted,
                authority,
                CacheVariant::Identity,
            );
            assert_eq!(key, two_step);
            key
        };
        let cases = [
            (
                key(Some("z=1&utm=x&a&a=0"), &key_cfg, true, "site.example"),
                "site.example:site.example/p/a.js?a&a=0&z=1|h:accept-language=pl,en|h:x-ver=|c:lang=cs|c:missing=",
            ),
            (
                key(None, &key_cfg, false, "site.example:8080"),
                "site.example:site.example/p/a.js|scheme=http|authority=site.example:8080|h:accept-language=pl,en|h:x-ver=|c:lang=cs|c:missing=",
            ),
            (
                key(
                    Some("b=2"),
                    &CacheKeyConfig::default(),
                    false,
                    "site.example",
                ),
                "site.example:site.example/p/a.js?b=2|scheme=http",
            ),
            (
                key(Some("utm=x"), &key_cfg, true, "Site.example"),
                "site.example:site.example/p/a.js|authority=Site.example|h:accept-language=pl,en|h:x-ver=|c:lang=cs|c:missing=",
            ),
        ];
        for (key, golden) in cases {
            assert_eq!(key.display_key(), golden);
        }
    }

    #[test]
    fn values_outside_ascii_and_repeated_ones_are_keyed_and_seen() {
        let headers = |lines: &[(&'static str, &[u8])]| {
            let mut headers = HeaderMap::new();
            for (name, value) in lines {
                headers.append(*name, HeaderValue::from_bytes(value).expect("value"));
            }
            headers
        };
        let session = headers(&[("cookie", b"session=1; name=Zo\xc3\xab")]);
        assert!(should_bypass_on_cookies(&session, &["session".to_owned()]));
        assert!(has_application_cookies(&session));
        assert!(!has_application_cookies(&headers(&[(
            "cookie",
            b"__ditch_a=1;"
        )])));

        let key_cfg = CacheKeyConfig {
            headers: vec!["X-Lang".to_owned()],
            cookies: vec!["lang".to_owned()],
            ..CacheKeyConfig::default()
        };
        let shapes: [&[(&'static str, &[u8])]; 12] = [
            &[],
            &[("x-lang", b"")],
            &[("x-lang", b"pl")],
            &[("x-lang", b"pl\xff")],
            &[("x-lang", b"pl\xfe")],
            &[("x-lang", b"pl\xc3\xbf")],
            &[("cookie", b"lang=")],
            &[("cookie", b"lang=en")],
            &[("cookie", b"lang=en\xff")],
            &[("cookie", b"lang=en; lang=xx")],
            &[("cookie", b"lang=en"), ("cookie", b"lang=xy")],
            &[("cookie", b"lang=; lang=")],
        ];
        let keys: Vec<CacheKey> = shapes
            .iter()
            .map(|lines| {
                CacheKey::build(
                    "site.example".into(),
                    "site.example",
                    "/",
                    None,
                    &headers(lines),
                    &key_cfg,
                    CacheVariant::Identity,
                )
            })
            .collect();
        for (at, key) in keys.iter().enumerate() {
            for (other_at, other) in keys.iter().enumerate() {
                assert_eq!(
                    key == other,
                    at == other_at,
                    "{:?} against {:?}",
                    shapes[at],
                    shapes[other_at]
                );
            }
        }
    }

    #[test]
    fn a_purged_url_matches_whatever_the_order_of_its_query() {
        let stored = |cache: &ResponseCache, query: &str, key: QueryKey| {
            let key = CacheKey::build(
                "site.example".into(),
                "site.example",
                "/list",
                Some(query),
                &HeaderMap::new(),
                &CacheKeyConfig {
                    query: key,
                    ..CacheKeyConfig::default()
                },
                CacheVariant::Identity,
            );
            let entry = CachedResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"list"),
                raw_body: None,
                ttl: Duration::from_secs(60),
                store_ttl: Duration::from_secs(60),
                created_at: Instant::now(),
                tags: Vec::new(),
                rule_id: "all".to_owned(),
            };
            cache.insert(key.clone(), Arc::new(entry), 1 << 20);
            key
        };
        let cache = ResponseCache::new(1 << 20);
        let sorted = stored(&cache, "z=1&a=2", QueryKey::Include);
        let filtered = stored(
            &cache,
            "utm=x&b=3",
            QueryKey::Except(vec!["utm".to_owned()]),
        );
        let other = stored(&cache, "a=3&z=1", QueryKey::Include);
        cache.purge(
            "site.example",
            &PurgeRequest {
                urls: vec!["/list?z=1&a=2".to_owned(), "/list?utm=x&b=3".to_owned()],
                ..PurgeRequest::default()
            },
        );
        assert!(cache.get(&sorted, 1 << 20).is_none());
        assert!(cache.get(&filtered, 1 << 20).is_none());
        assert!(cache.get(&other, 1 << 20).is_some());
    }

    #[test]
    fn matches_configured_extensions_with_or_without_leading_dot() {
        let exts = vec![".css".to_string(), "woff2".to_string(), ".JS".to_string()];
        assert!(path_matches_extensions("/assets/app.css", &exts));
        assert!(path_matches_extensions("/assets/FONT.WOFF2", &exts));
        assert!(path_matches_extensions("/bundle.min.js", &exts));
        assert!(!path_matches_extensions("/nodejs", &exts));
        assert!(!path_matches_extensions("/.css", &exts));
        assert!(!path_matches_extensions("/dir.css/index.html", &exts));
    }

    #[test]
    fn respects_and_overrides_cache_control_directives() {
        let mut opt = OptimizationConfig {
            cache_ttl_secs: 600,
            override_cache_control: false,
            ..OptimizationConfig::default()
        };

        let req_h = HeaderMap::new();

        let mut no_store_h = HeaderMap::new();
        no_store_h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private, no-store, max-age=0"),
        );
        assert!(evaluate_cache_policy(&req_h, &no_store_h, &opt).is_none());

        let mut max_age_h = HeaderMap::new();
        max_age_h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=120, s-maxage=300"),
        );
        let dec = evaluate_cache_policy(&req_h, &max_age_h, &opt).expect("cacheable");
        assert_eq!(dec.ttl, Duration::from_secs(300));
        assert!(dec.override_header.is_none());

        opt.override_cache_control = true;
        assert!(evaluate_cache_policy(&req_h, &no_store_h, &opt).is_none());
        let mut public_no_store_h = HeaderMap::new();
        public_no_store_h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        let overridden = evaluate_cache_policy(&req_h, &public_no_store_h, &opt)
            .expect("override caches no-store");
        assert_eq!(overridden.ttl, Duration::from_secs(600));
        assert_eq!(
            overridden
                .override_header
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=600")
        );
    }

    fn typed(content_type: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(content_type).expect("type"),
        );
        headers
    }

    #[test]
    fn a_private_answer_is_stored_under_override_only_when_the_rule_allows_it() {
        let mut rule = OptimizationConfig {
            override_cache_control: true,
            ..OptimizationConfig::default()
        }
        .cache_rules()
        .remove(0);
        let mut private = typed("text/css");
        private.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60"),
        );
        let policy = |rule: &CacheRule| {
            evaluate_rule_policy(&HeaderMap::new(), "/a.css", StatusCode::OK, &private, rule)
        };

        assert!(policy(&rule).is_none());
        rule.cache_private = true;
        assert!(policy(&rule).is_some());
    }

    #[test]
    fn an_extension_rule_stores_only_a_type_that_fits_the_extension() {
        let rule = OptimizationConfig {
            override_cache_control: true,
            cached_extensions: vec![".css".into(), ".js".into(), ".png".into(), ".dat".into()],
            ..OptimizationConfig::default()
        }
        .cache_rules()
        .remove(0);
        let stores = |path: &str, headers: &HeaderMap| {
            evaluate_rule_policy(&HeaderMap::new(), path, StatusCode::OK, headers, &rule).is_some()
        };

        assert!(stores("/a.css", &typed("text/css; charset=utf-8")));
        assert!(stores("/a.js", &typed("application/javascript")));
        assert!(stores("/a.PNG", &typed("image/png")));
        assert!(stores("/a.dat", &typed("application/octet-stream")));
        assert!(stores("/a.css", &HeaderMap::new()));

        assert!(!stores(
            "/account/settings/x.css",
            &typed("text/html; charset=utf-8")
        ));
        assert!(!stores("/profile.php/a.js", &typed("application/json")));
        assert!(!stores("/a.png", &typed("text/plain")));
        assert!(!stores("/a.dat", &typed("text/html")));
        assert!(!stores("/a.dat", &typed("application/problem+json")));

        let path_rule = CacheRule {
            when: CacheCondition::default(),
            ..rule.clone()
        };
        assert!(
            evaluate_rule_policy(
                &HeaderMap::new(),
                "/page.css",
                StatusCode::OK,
                &typed("text/html"),
                &path_rule,
            )
            .is_some()
        );
    }

    #[test]
    fn answers_shaped_by_the_request_are_never_stored() {
        let mut rule = OptimizationConfig {
            override_cache_control: true,
            cached_extensions: vec![".js".into()],
            ..OptimizationConfig::default()
        }
        .cache_rules()
        .remove(0);
        for class in ["2xx", "3xx", "4xx"] {
            rule.status_ttl.insert(class.into(), 300);
        }
        let headers = typed("application/javascript");
        let stores = |status| {
            evaluate_rule_policy(&HeaderMap::new(), "/a.js", status, &headers, &rule).is_some()
        };
        assert!(stores(StatusCode::OK));
        for status in [
            StatusCode::PARTIAL_CONTENT,
            StatusCode::NOT_MODIFIED,
            StatusCode::PRECONDITION_FAILED,
            StatusCode::RANGE_NOT_SATISFIABLE,
        ] {
            assert!(!stores(status), "{status}");
        }
    }

    #[test]
    fn only_paths_that_cannot_resolve_elsewhere_are_judged_by_cache_rules() {
        for (raw, judged) in [
            ("/", "/"),
            ("/a/b.css", "/a/b.css"),
            ("/dir/", "/dir/"),
            ("/my%20photo.jpg", "/my photo.jpg"),
            ("/%C3%A9t%C3%A9.css", "/\u{e9}t\u{e9}.css"),
            ("/.well-known/x.txt", "/.well-known/x.txt"),
        ] {
            assert_eq!(cacheable_path(raw).as_deref(), Some(judged), "{raw}");
        }
        for raw in [
            "/account;x.css",
            "/account/x;.css",
            "/a%2Fb.css",
            "/a%2fb.css",
            "/a%2Ecss",
            "/a%5Cb.css",
            "/a%3Bx.css",
            "/a%253B.css",
            "/a%3Fx.css",
            "/a%00.css",
            "/a%zz.css",
            "/a%2",
            "/a%FF.css",
            "/a\\b.css",
            "//a.css",
            "/a//b.css",
            "/./a.css",
            "/b/../a.css",
            "/a.css.",
            "/a.css%20",
            "/a.css::$DATA",
            "a.css",
        ] {
            assert_eq!(cacheable_path(raw), None, "{raw}");
        }
    }

    fn domain_with_rules(rules: serde_json::Value) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "a.example",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");
        domain.optimization.cache_enabled = true;
        domain.optimization.cache.rules = Some(serde_json::from_value(rules).expect("rules"));
        domain
    }

    fn matched(rules: &CacheRules, path: &str, cookie: Option<&'static str>) -> Option<String> {
        let mut headers = HeaderMap::new();
        if let Some(cookie) = cookie {
            headers.insert(COOKIE, HeaderValue::from_static(cookie));
        }
        match_cache_rule(rules, &Method::GET, path, None, "a.example", &headers)
            .map(|rule| rule.id.clone())
    }

    #[test]
    fn compiled_rules_match_as_the_configured_ones_read() {
        let rules = CacheRules::compile(&domain_with_rules(serde_json::json!([
            { "id": "broken", "when": { "match_type": "regex", "pattern": "(" }, "action": "cache" },
            { "id": "member", "when": { "match_type": "prefix", "pattern": "/shop/", "cookies": ["sid*"] },
              "action": "bypass" },
            { "id": "images", "when": { "match_type": "regex", "pattern": "^/img/[0-9]+\\.png$" },
              "action": "cache" },
            { "id": "exact", "when": { "match_type": "exact", "pattern": "/About",
              "hosts": ["A.Example."] }, "action": "cache" },
        ])));

        assert_eq!(
            matched(&rules, "/img/42.png", None).as_deref(),
            Some("images")
        );
        assert_eq!(matched(&rules, "/IMG/42.png", None), None);
        assert_eq!(matched(&rules, "/shop/cart", None), None);
        assert_eq!(
            matched(&rules, "/shop/cart", Some("theme=dark; sid_1=abc")).as_deref(),
            Some("member")
        );
        assert_eq!(matched(&rules, "/About", None).as_deref(), Some("exact"));
        assert_eq!(matched(&rules, "/about", None), None);
    }

    #[test]
    fn under_attack_caches_anonymous_pages_after_the_configured_rules() {
        let mut domain = domain_with_rules(serde_json::json!([
            { "id": "api", "when": { "match_type": "prefix", "pattern": "/api/" }, "action": "bypass" },
        ]));
        domain.optimization.cache.under_attack = Some(crate::config::UnderAttackCaching {
            anonymous_html_secs: 30,
        });
        let rules = CacheRules::compile(&domain);

        assert_eq!(matched(&rules, "/api/x", None).as_deref(), Some("api"));
        assert_eq!(
            matched(&rules, "/", Some("__ditch_clearance=1")).as_deref(),
            Some(UNDER_ATTACK_HTML_RULE_ID)
        );
        assert_eq!(matched(&rules, "/", Some("session=1")), None);

        domain.optimization.cache_enabled = false;
        assert_eq!(matched(&CacheRules::compile(&domain), "/", None), None);
    }

    #[test]
    fn inspector_search_ignores_ascii_case() {
        for (uri, search, found) in [
            ("/Media/Photo.JPG", "photo.jpg", true),
            ("/media/photo.jpg", "media/p", true),
            ("/media/photo.jpg", "png", false),
            ("/a", "/abc", false),
            ("/Zażółć.txt", "zażółć", true),
            ("/ZAŻÓŁĆ.txt", "zażółć", false),
        ] {
            assert_eq!(
                contains_ignore_ascii_case(uri, search),
                uri.to_ascii_lowercase().contains(search),
                "{uri} {search}"
            );
            assert_eq!(contains_ignore_ascii_case(uri, search), found);
        }
    }

    #[test]
    fn query_key_normalizes_and_filters_parameters() {
        let q = Some("b=2&a=1&utm=x&b=1");
        assert_eq!(normalize_query(q, &QueryKey::Include), "a=1&b=2&b=1&utm=x");
        assert_eq!(normalize_query(q, &QueryKey::Ignore), "");
        assert_eq!(
            normalize_query(q, &QueryKey::Only(vec!["b".to_string()])),
            "b=2&b=1"
        );
        assert_eq!(
            normalize_query(q, &QueryKey::Except(vec!["utm".to_string()])),
            "a=1&b=2&b=1"
        );
        assert_ne!(
            normalize_query(Some("b=1&b=2"), &QueryKey::Include),
            normalize_query(Some("b=2&b=1"), &QueryKey::Include),
            "repeated names keep their order"
        );
        assert_eq!(
            normalize_query(Some("z&a=1&a"), &QueryKey::Include),
            "a=1&a&z"
        );
    }

    #[test]
    fn http_dates_parse_across_rfc_formats() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777)
        );
    }
}
