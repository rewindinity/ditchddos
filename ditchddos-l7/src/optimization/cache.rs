use crate::config::{OptimizationConfig, normalize_domain};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::StatusCode;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, HeaderMap, HeaderName, HeaderValue, PRAGMA, SET_COOKIE,
};
use moka::Expiry;
use moka::sync::Cache;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const X_CACHE: HeaderName = HeaderName::from_static("x-cache");

pub const DEFAULT_GLOBAL_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SINGLE_CACHE_ENTRY_CAP: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheVariant {
    Identity,
    Gzip,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub domain: String,
    pub host: String,
    pub uri: String,
    pub variant: CacheVariant,
}

#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub ttl: Duration,
    pub created_at: Instant,
}

struct ResponseExpiry;

impl Expiry<CacheKey, Arc<CachedResponse>> for ResponseExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &Arc<CachedResponse>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

fn entry_byte_weight(key: &CacheKey, value: &Arc<CachedResponse>) -> u32 {
    let key_bytes = key
        .domain
        .len()
        .saturating_add(key.host.len())
        .saturating_add(key.uri.len());
    let header_bytes: usize = value
        .headers
        .iter()
        .map(|(k, v)| k.as_str().len().saturating_add(v.as_bytes().len()))
        .sum();
    let total = value
        .body
        .len()
        .saturating_add(key_bytes)
        .saturating_add(header_bytes);
    total.clamp(1, u32::MAX as usize) as u32
}

fn build_moka_cache(max_bytes: u64) -> Cache<CacheKey, Arc<CachedResponse>> {
    Cache::builder()
        .max_capacity(max_bytes)
        .weigher(entry_byte_weight)
        .expire_after(ResponseExpiry)
        .support_invalidation_closures()
        .build()
}

struct InnerMokaCache {
    max_bytes: u64,
    cache: Cache<CacheKey, Arc<CachedResponse>>,
}

/// Lock-free in-memory HTTP response cache backed by `moka` W-TinyLFU with per-domain TTLs
/// and hot-reloadable `global_cache_max_bytes` capacity.
#[derive(Clone)]
pub struct ResponseCache {
    inner: Arc<ArcSwap<InnerMokaCache>>,
    resize_lock: Arc<Mutex<()>>,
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
        }
    }

    #[must_use]
    pub fn max_single_entry_bytes(&self, configured_max_bytes: u64) -> u64 {
        configured_max_bytes.min(MAX_SINGLE_CACHE_ENTRY_CAP)
    }

    #[must_use]
    pub fn get(&self, key: &CacheKey, configured_max_bytes: u64) -> Option<Arc<CachedResponse>> {
        if configured_max_bytes == 0 {
            return None;
        }
        let state = self.load_with_capacity(configured_max_bytes);
        state.cache.get(key)
    }

    pub fn insert(&self, key: CacheKey, value: Arc<CachedResponse>, configured_max_bytes: u64) {
        if configured_max_bytes == 0 || value.ttl.is_zero() {
            return;
        }
        let state = self.load_with_capacity(configured_max_bytes);
        state.cache.insert(key, value);
    }

    pub fn invalidate_domain(&self, domain_or_host: &str) {
        let target = normalize_domain(domain_or_host).into_owned();
        if target.is_empty() {
            return;
        }
        let state = self.inner.load();
        let _ = state
            .cache
            .invalidate_entries_if(move |k, _v| k.domain == target || k.host == target);
        state.cache.run_pending_tasks();
    }

    pub fn invalidate_all(&self) {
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

#[derive(Debug, Clone)]
pub(crate) struct CachePolicyDecision {
    pub ttl: Duration,
    pub override_header: Option<HeaderValue>,
}

/// Evaluates origin `Cache-Control` headers. Client request `Cache-Control: no-cache` is
/// deliberately ignored so attackers cannot bypass the RAM cache during an L7 flood.
#[must_use]
pub(crate) fn evaluate_cache_policy(
    req_headers: &HeaderMap,
    resp_headers: &HeaderMap,
    opt: &OptimizationConfig,
) -> Option<CachePolicyDecision> {
    if !opt.cache_enabled || resp_headers.contains_key(SET_COOKIE) {
        return None;
    }

    if opt.override_cache_control {
        if opt.cache_ttl_secs == 0 {
            return None;
        }
        let header = HeaderValue::from_str(&format!("public, max-age={}", opt.cache_ttl_secs)).ok();
        return Some(CachePolicyDecision {
            ttl: Duration::from_secs(opt.cache_ttl_secs),
            override_header: header,
        });
    }

    let directives = parse_cache_control(resp_headers);
    if directives.no_store || directives.no_cache || directives.private {
        return None;
    }

    if !directives.saw_header && pragma_has_no_cache(resp_headers) {
        return None;
    }

    if req_headers.contains_key(AUTHORIZATION)
        && !directives.public
        && directives.s_maxage.is_none()
    {
        return None;
    }

    let ttl_secs = if let Some(s_max) = directives.s_maxage {
        s_max
    } else if let Some(m_age) = directives.max_age {
        m_age
    } else {
        opt.cache_ttl_secs
    };

    if ttl_secs == 0 {
        return None;
    }

    Some(CachePolicyDecision {
        ttl: Duration::from_secs(ttl_secs),
        override_header: None,
    })
}

#[derive(Default)]
struct ParsedCacheControl {
    saw_header: bool,
    no_store: bool,
    no_cache: bool,
    private: bool,
    public: bool,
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
            } else if name.eq_ignore_ascii_case("public") {
                out.public = true;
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
        let overridden =
            evaluate_cache_policy(&req_h, &no_store_h, &opt).expect("override caches no-store");
        assert_eq!(overridden.ttl, Duration::from_secs(600));
        assert_eq!(
            overridden
                .override_header
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=600")
        );
    }
}
