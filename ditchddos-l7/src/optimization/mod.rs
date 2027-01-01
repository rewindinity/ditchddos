pub mod cache;
mod disk;
pub mod gzip;

use crate::config::{
    ApiAuth, CacheAction, CacheRule, DomainConfig, DomainMode, OptimizationConfig,
};
use crate::proxy::{ReverseProxy, strip_hop_by_hop_headers, strip_request_hop_by_hop_headers};
use crate::server::handler::{
    ReqBody, RespBody, empty_response_body, full_response_body, guard_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use crate::static_host::StaticFileServer;
use bytes::{Bytes, BytesMut};
use cache::{
    ByteRangeSpec, CachePolicyDecision, CollapseOutcome, CollapseRole, CompiledCacheRule,
    FillPermit, PurgeMark, RevalidationGuard, cacheable_path, client_conditional_matches,
    compute_store_ttl, evaluate_rule_policy, extract_and_strip_cache_tags, match_cache_rule,
    own_body, own_header_values, parse_byte_range, should_bypass_on_cookies,
    strip_unkeyed_poison_headers, vary_is_allowed,
};
use disk::LazyProbe;
use gzip::{
    AcceptedEncodings, ReplayResponseBody, apply_encoded_response_headers, compress_bytes,
    ensure_vary_accept_encoding, has_no_transform_directive, has_non_identity_encoding,
    is_gzip_encoded, maybe_gzip_response_stream, parse_single_content_length,
};
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, AGE, AUTHORIZATION, CACHE_CONTROL, CONNECTION,
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, EXPIRES, HeaderMap,
    HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RANGE, SET_COOKIE, VARY,
};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use cache::{
    CACHE_TAG, CacheEntryInfo, CacheKey, CacheListing, CacheRules, CacheTestRequest,
    CacheTestResult, CacheVariant, CachedResponse, DEFAULT_GLOBAL_CACHE_MAX_BYTES,
    MAX_CACHE_LISTING, PurgeRequest, ResponseCache, X_CACHE, evaluate_request_for_test,
    path_matches_extensions,
};
pub use gzip::{client_accepts_gzip, is_compressible_content_type};

/// How long an open request stream may take to show whether it carries a body.
const BODY_START_WAIT: Duration = Duration::from_secs(1);

/// Whether the request has a body, which no cache key covers. HTTP/3 shows the end of an empty
/// request only when it is read, so a stream that is still open is read up to its first frame.
async fn has_request_body(req: &mut Request<ReqBody>) -> bool {
    if req.body().is_end_stream() {
        return false;
    }
    if parse_single_content_length(req.headers()).is_some_and(|len| len > 0) {
        return true;
    }
    let first = match tokio::time::timeout(BODY_START_WAIT, req.body_mut().frame()).await {
        Err(_) => return true,
        Ok(None) => {
            *req.body_mut() = empty_response_body();
            return false;
        }
        Ok(Some(first)) => first,
    };
    let rest = std::mem::replace(req.body_mut(), empty_response_body());
    *req.body_mut() = match first {
        Ok(frame) => ReplayResponseBody::new(VecDeque::from([frame]), Some(rest)).boxed(),
        Err(err) => ReplayResponseBody::with_error(VecDeque::new(), err).boxed(),
    };
    true
}

/// Whether `Connection` names a header that the proxy will take out of the request.
fn nominates_headers(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        let value = value.as_bytes();
        !value.eq_ignore_ascii_case(b"keep-alive") && !value.eq_ignore_ascii_case(b"close")
    })
}

/// Whether the answer may be the caller's own: with `Authorization`, or with the key this
/// domain's API guard checks unless the rule keys entries by it.
fn has_credentials(headers: &HeaderMap, domain_cfg: &DomainConfig, rule: &CacheRule) -> bool {
    if headers.contains_key(AUTHORIZATION) {
        return true;
    }
    let Some(ApiAuth::ApiKey { header, .. }) = &domain_cfg.waf.api.auth else {
        return false;
    };
    headers.contains_key(header.as_str())
        && !rule
            .key
            .headers
            .iter()
            .any(|keyed| keyed.eq_ignore_ascii_case(header))
}

/// `entry` as this client can read it, since a collapsed request shares the answer to another
/// client's `Accept-Encoding`.
fn readable_copy(
    entry: Arc<CachedResponse>,
    accepted: AcceptedEncodings,
    is_range: bool,
) -> Option<Arc<CachedResponse>> {
    if !has_non_identity_encoding(&entry.headers)
        || (accepted.gzip && !is_range && is_gzip_encoded(&entry.headers))
    {
        return Some(entry);
    }
    entry.raw_body.is_some().then(|| identity_view(&entry))
}

/// The key variant an origin answer is stored under; other codings than gzip are not stored.
fn stored_as(headers: &HeaderMap) -> Option<CacheVariant> {
    if !has_non_identity_encoding(headers) {
        Some(CacheVariant::Identity)
    } else if is_gzip_encoded(headers) {
        Some(CacheVariant::Gzip)
    } else {
        None
    }
}

/// Whether an answer that is not stored still tells that an older copy is out of date. The other
/// statuses are about one request or its client, or about the backend's health.
const fn supersedes_stored(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200..=205 | 207..=303 | 305..=308 | 401 | 403 | 404 | 410 | 451
    )
}

pub(crate) async fn execute_optimized_request(
    mut req: Request<ReqBody>,
    ctx: &RequestContext,
    proxy: &ReverseProxy,
    static_host: &StaticFileServer,
    cache: &ResponseCache,
) -> Response<RespBody> {
    let Some(domain_idx) = ctx.domain_index() else {
        return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
    };
    let config_snapshot = ctx.config();
    let Some(domain_cfg) = config_snapshot.domains.get(domain_idx) else {
        return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
    };

    // The rules and the key judge what the backend will see.
    if nominates_headers(req.headers()) {
        strip_request_hop_by_hop_headers(req.headers_mut(), false, domain_cfg);
    }
    let method = req.method().clone();
    let opt = &domain_cfg.optimization;
    let global_max_bytes = config_snapshot.global_cache_max_bytes;
    let accepted = AcceptedEncodings::of(req.headers());
    let client_wants_gzip = opt.gzip_enabled && accepted.gzip;
    let is_range = req.headers().contains_key(RANGE);
    let wanted = accepted.stored_variant(opt).filter(|_| !is_range);

    let uri = req.uri().clone();
    let uri_path = uri.path();
    let raw_query = uri.query();
    let host = ctx.host();

    let (matched_rule, rule_path) = match cacheable_path(uri_path) {
        Some(path) => {
            let rule = ctx
                .cache_rules()
                // What signed-in people see is not for the next visitor.
                .filter(|_| {
                    global_max_bytes > 0 && domain_cfg.access.mode == crate::config::AccessMode::Off
                })
                .and_then(|rules| {
                    match_cache_rule(rules, &method, &path, raw_query, host, req.headers())
                })
                .cloned();
            (rule, Some(path))
        }
        None => (None, None),
    };

    let (Some(rule), Some(rule_path)) = (matched_rule, rule_path) else {
        let mut resp =
            forward_uncached(req, ctx, domain_cfg, proxy, static_host, client_wants_gzip).await;
        extract_and_strip_cache_tags(resp.headers_mut());
        return maybe_gzip_response_stream(
            resp,
            &method,
            client_wants_gzip,
            opt.gzip_enabled,
            opt.gzip_min_bytes,
        )
        .await;
    };

    if rule.action == CacheAction::Bypass
        || should_bypass_on_cookies(req.headers(), &rule.bypass_on_cookies)
        || has_request_body(&mut req).await
    {
        let mut resp =
            forward_uncached(req, ctx, domain_cfg, proxy, static_host, client_wants_gzip).await;
        extract_and_strip_cache_tags(resp.headers_mut());
        resp.headers_mut()
            .insert(X_CACHE, HeaderValue::from_static("BYPASS"));
        return maybe_gzip_response_stream(
            resp,
            &method,
            client_wants_gzip,
            opt.gzip_enabled,
            opt.gzip_min_bytes,
        )
        .await;
    }

    let client_host = crate::proxy::client_host_value(&req, host);
    let authority = client_host
        .as_ref()
        .and_then(|value| value.to_str().ok())
        .unwrap_or(host);
    let id_key = CacheKey::build_with_origin(
        rule.key_domain(),
        host,
        uri_path,
        raw_query,
        req.headers(),
        &rule.key,
        ctx.connection().is_encrypted(),
        authority,
        CacheVariant::Identity,
    );
    let gzip_key = id_key.with_variant(CacheVariant::Gzip);
    let req_has_auth = has_credentials(req.headers(), domain_cfg, &rule);
    let purge_mark = cache.purge_mark();

    let mut expired_entry: Option<Arc<CachedResponse>> = None;
    if !req_has_auth {
        let now = Instant::now();
        match lookup_cached_entry(
            cache,
            &id_key,
            &gzip_key,
            wanted,
            accepted.gzip,
            opt.gzip_enabled,
            is_range,
            opt.gzip_min_bytes,
            global_max_bytes,
            purge_mark,
            &LazyProbe::new(&method, req.headers()),
            now,
        )
        .await
        {
            LookupOutcome::Fresh(hit) => {
                let resp = build_cached_response(&hit, &method, req.headers(), "HIT", now);
                let served_bytes = response_body_len(&resp, &method, &hit);
                rule.record(true, false, served_bytes);
                return resp;
            }
            LookupOutcome::Expired(stale) => {
                if stale.within_stale_window(now, opt.cache.serve_stale.while_revalidate_secs) {
                    let status = if let Some(guard) = cache.try_begin_revalidation(&id_key) {
                        let mut refresh = Request::new(empty_response_body());
                        *refresh.uri_mut() = uri.clone();
                        *refresh.headers_mut() = req.headers().clone();
                        crate::edge::copy_rewrite(&req, &mut refresh);
                        spawn_background_refresh(BackgroundRefresh {
                            req: refresh,
                            rule_path: rule_path.into_owned(),
                            ctx: ctx.clone(),
                            proxy: proxy.clone(),
                            static_host: *static_host,
                            cache: cache.clone(),
                            id_key: id_key.clone(),
                            gzip_key: gzip_key.clone(),
                            rule: rule.clone(),
                            stale: Arc::clone(&stale),
                            global_max_bytes,
                            purge_mark,
                            guard,
                        });
                        "STALE"
                    } else {
                        "UPDATING"
                    };
                    let resp = build_cached_response(&stale, &method, req.headers(), status, now);
                    let served_bytes = response_body_len(&resp, &method, &stale);
                    rule.record(true, true, served_bytes);
                    return resp;
                }
                expired_entry = Some(stale);
            }
            LookupOutcome::Miss => {}
        }
    }

    let mut collapse_leader = None;
    if opt.cache.collapse_misses && !req_has_auth && matches!(method, Method::GET | Method::HEAD) {
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(opt.cache.collapse_wait_ms);
        let mut counted = false;
        loop {
            let mut rx = match cache.begin_collapse(id_key.clone()) {
                CollapseRole::Leader(leader) => {
                    collapse_leader = Some(leader);
                    break;
                }
                CollapseRole::Follower(rx) => rx,
            };
            if !counted {
                rule.record_collapsed();
                counted = true;
            }
            let outcome = tokio::time::timeout_at(deadline, async move {
                loop {
                    let current = rx.borrow_and_update().clone();
                    if !matches!(current, CollapseOutcome::Pending) {
                        return Some(current);
                    }
                    if rx.changed().await.is_err() {
                        return None;
                    }
                }
            })
            .await
            .ok()
            .flatten();

            let shared = match outcome {
                Some(CollapseOutcome::Abandoned) => continue,
                Some(CollapseOutcome::Ready { identity, encoded }) => {
                    let chosen = match encoded {
                        Some((variant, entry)) if wanted.is_some() && accepted.allows(variant) => {
                            entry
                        }
                        _ => identity,
                    };
                    Some((chosen, "HIT"))
                }
                Some(CollapseOutcome::Stale(stale)) => Some((stale, "STALE")),
                Some(CollapseOutcome::Release | CollapseOutcome::Pending) | None => None,
            };
            if let Some((entry, status)) = shared
                && let Some(entry) = readable_copy(entry, accepted, is_range)
            {
                let now = Instant::now();
                let resp = build_cached_response(&entry, &method, req.headers(), status, now);
                let served_bytes = response_body_len(&resp, &method, &entry);
                rule.record(true, status == "STALE", served_bytes);
                return resp;
            }
            break;
        }
    }

    strip_unkeyed_poison_headers(req.headers_mut(), &rule.key.headers);
    let client_req_headers = req.headers().clone();
    // Only identity and gzip are stored, and the denser codings are derived from those, so a
    // backend is not asked for one that would keep its answer out of the cache.
    if !req_has_auth && matches!(method, Method::GET | Method::HEAD) {
        if accepted.gzip {
            req.headers_mut()
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        } else {
            req.headers_mut().remove(ACCEPT_ENCODING);
        }
    }
    let added_conditional = if let Some(ref expired) = expired_entry
        && method == Method::GET
        && !client_req_headers.contains_key(IF_NONE_MATCH)
        && !client_req_headers.contains_key(IF_MODIFIED_SINCE)
        && expired.has_validator()
    {
        if let Some(etag) = expired.headers.get(ETAG) {
            req.headers_mut().insert(IF_NONE_MATCH, etag.clone());
        }
        if let Some(lm) = expired.headers.get(LAST_MODIFIED) {
            req.headers_mut().insert(IF_MODIFIED_SINCE, lm.clone());
        }
        true
    } else {
        false
    };

    let mut resp = forward_to_origin(req, ctx, domain_cfg, proxy, static_host).await;
    let resp_tags = extract_and_strip_cache_tags(resp.headers_mut());

    if added_conditional
        && resp.status() == StatusCode::NOT_MODIFIED
        && let Some(ref expired) = expired_entry
    {
        let now = Instant::now();
        let (refreshed, may_store) = refresh_cached_entry(
            expired,
            resp.headers(),
            &resp_tags,
            &client_req_headers,
            &rule_path,
            &rule,
            domain_cfg,
            now,
        );
        if may_store {
            let target_key = if is_gzip_encoded(&refreshed.headers) {
                gzip_key
            } else {
                id_key
            };
            cache.insert_since(
                purge_mark,
                target_key,
                Arc::clone(&refreshed),
                global_max_bytes,
            );
            if let Some(leader) = collapse_leader.take() {
                leader.complete(Arc::clone(&refreshed), None);
            }
        } else {
            cache.discard_variants(&id_key, None);
            if let Some(leader) = collapse_leader.take() {
                leader.release();
            }
        }
        let out =
            build_cached_response(&refreshed, &method, &client_req_headers, "REVALIDATED", now);
        let served_bytes = response_body_len(&out, &method, &refreshed);
        rule.record(true, false, served_bytes);
        return out;
    }

    if resp.status().is_server_error()
        && let Some(ref expired) = expired_entry
        && expired.within_stale_window(Instant::now(), opt.cache.serve_stale.if_error_secs)
    {
        let now = Instant::now();
        if let Some(leader) = collapse_leader.take() {
            leader.complete_stale(Arc::clone(expired));
        }
        let out = build_cached_response(expired, &method, &client_req_headers, "STALE", now);
        let served_bytes = response_body_len(&out, &method, expired);
        rule.record(true, true, served_bytes);
        return out;
    }

    let miss_label = if expired_entry.is_some() {
        "EXPIRED"
    } else {
        "MISS"
    };

    // A refusal made for one client says nothing about the resource, whatever a `5xx` TTL says.
    let held_back = resp
        .extensions()
        .get::<crate::adaptive::HeldBack>()
        .is_some();
    if method == Method::GET
        && !req_has_auth
        && !held_back
        && let Some(policy) = evaluate_rule_policy(
            &client_req_headers,
            &rule_path,
            resp.status(),
            resp.headers(),
            &rule,
        )
    {
        let max_entry_bytes = cache
            .max_single_entry_bytes(global_max_bytes)
            .min(opt.cache.max_object_bytes);
        let declared_len = parse_single_content_length(resp.headers());
        if declared_len.is_some_and(|len| len > opt.cache.collapse_max_bytes)
            && let Some(leader) = collapse_leader.take()
        {
            leader.release();
        }

        let mut fill = cache.fill_permit(global_max_bytes);
        if !declared_len.is_some_and(|len| len > max_entry_bytes || !fill.reserve_up_to(len)) {
            let (mut parts, body) = resp.into_parts();
            match collect_body_bounded(body, max_entry_bytes, &mut fill).await {
                BoundedCollect::Complete(raw_bytes) => {
                    if raw_bytes.len() as u64 > opt.cache.collapse_max_bytes
                        && let Some(leader) = collapse_leader.take()
                    {
                        leader.release();
                    }
                    let now = Instant::now();
                    let id_entry = new_cache_entry(
                        parts.status,
                        std::mem::take(&mut parts.headers),
                        raw_bytes,
                        policy,
                        opt,
                        opt.gzip_enabled,
                        resp_tags,
                        &rule.id,
                        now,
                    );
                    parts.headers = id_entry.headers.clone();
                    let can_compress = can_compress_stored(&parts.headers);

                    // Stored codings are derived on the first hit, so that a flood of one-off
                    // keys costs only the cheap dynamic gzip below.
                    let stored = stored_as(&parts.headers);
                    if expired_entry.is_some() {
                        cache.discard_variants(&id_key, stored);
                    }
                    if let Some(variant) = stored {
                        cache.insert_since(
                            purge_mark,
                            id_key.with_variant(variant),
                            Arc::clone(&id_entry),
                            global_max_bytes,
                        );
                    }

                    if let Some(leader) = collapse_leader.take() {
                        leader.complete(Arc::clone(&id_entry), None);
                    }
                    rule.record(false, false, 0);

                    if is_range
                        && parts.status == StatusCode::OK
                        && !is_gzip_encoded(&parts.headers)
                    {
                        return hold_fill(
                            build_cached_response(
                                &id_entry,
                                &method,
                                &client_req_headers,
                                miss_label,
                                now,
                            ),
                            fill,
                        );
                    }

                    parts
                        .headers
                        .insert(X_CACHE, HeaderValue::from_static(miss_label));
                    let out = maybe_gzip_response_stream(
                        Response::from_parts(parts, full_response_body(id_entry.body.clone())),
                        &method,
                        client_wants_gzip && can_compress && !is_range,
                        opt.gzip_enabled,
                        opt.gzip_min_bytes,
                    )
                    .await;
                    return hold_fill(out, fill);
                }
                BoundedCollect::Overflow(replayed) => {
                    if let Some(leader) = collapse_leader.take() {
                        leader.release();
                    }
                    resp = Response::from_parts(parts, guard_body(replayed, fill));
                }
                BoundedCollect::Failed(err_body) => {
                    if let Some(ref expired) = expired_entry
                        && expired.within_stale_window(
                            Instant::now(),
                            opt.cache.serve_stale.if_error_secs,
                        )
                    {
                        let now = Instant::now();
                        if let Some(leader) = collapse_leader.take() {
                            leader.complete_stale(Arc::clone(expired));
                        }
                        let out = build_cached_response(
                            expired,
                            &method,
                            &client_req_headers,
                            "STALE",
                            now,
                        );
                        let served_bytes = response_body_len(&out, &method, expired);
                        rule.record(true, true, served_bytes);
                        return out;
                    }
                    if let Some(leader) = collapse_leader.take() {
                        leader.release();
                    }
                    rule.record(false, false, 0);
                    return Response::from_parts(parts, guard_body(err_body, fill));
                }
            }
        }
    }

    if expired_entry.is_some()
        && method == Method::GET
        && !held_back
        && supersedes_stored(resp.status())
    {
        cache.discard_variants(&id_key, None);
    }
    if let Some(leader) = collapse_leader.take() {
        leader.release();
    }
    rule.record(false, false, 0);

    if method == Method::HEAD
        && !req_has_auth
        && let Some(policy) = evaluate_rule_policy(
            &client_req_headers,
            &rule_path,
            resp.status(),
            resp.headers(),
            &rule,
        )
    {
        if policy.strip_set_cookie {
            resp.headers_mut().remove(SET_COOKIE);
        }
        if let Some(override_cc) = policy.override_header {
            resp.headers_mut().insert(CACHE_CONTROL, override_cc);
        }
    }
    resp.headers_mut()
        .insert(X_CACHE, HeaderValue::from_static(miss_label));

    maybe_gzip_response_stream(
        resp,
        &method,
        client_wants_gzip,
        opt.gzip_enabled,
        opt.gzip_min_bytes,
    )
    .await
}

async fn forward_to_origin(
    req: Request<ReqBody>,
    ctx: &RequestContext,
    domain_cfg: &DomainConfig,
    proxy: &ReverseProxy,
    static_host: &StaticFileServer,
) -> Response<RespBody> {
    forward_uncached(req, ctx, domain_cfg, proxy, static_host, false).await
}

/// `gzip` lets a static file arrive already encoded, which only a response that bypasses the
/// cache may: the cache stores what the origin sent.
async fn forward_uncached(
    req: Request<ReqBody>,
    ctx: &RequestContext,
    domain_cfg: &DomainConfig,
    proxy: &ReverseProxy,
    static_host: &StaticFileServer,
    gzip: bool,
) -> Response<RespBody> {
    match &domain_cfg.mode {
        // Boxed, so that a request the cache or a file answers does not carry its room.
        DomainMode::Proxy(_) => Box::pin(proxy.forward(req, ctx)).await,
        DomainMode::Static { root_dir } => {
            static_host
                .serve_encoded(&req, domain_cfg, root_dir, ctx.client_ip(), gzip)
                .await
        }
    }
}

enum LookupOutcome {
    Fresh(Arc<CachedResponse>),
    Expired(Arc<CachedResponse>),
    Miss,
}

fn can_be_encoded(identity: &CachedResponse, gzip_min_bytes: usize) -> bool {
    !has_non_identity_encoding(&identity.headers)
        && !has_no_transform_directive(&identity.headers)
        && !identity.headers.contains_key(CONTENT_RANGE)
        && is_compressible_content_type(&identity.headers)
        && identity.body.len() > gzip_min_bytes
}

/// Compresses `identity` into `variant` and stores it, unless another request is already doing
/// so. A hit then costs each coding one compression however many clients wait for it.
async fn derive_variant(
    cache: &ResponseCache,
    id_key: &CacheKey,
    identity: &CachedResponse,
    variant: CacheVariant,
    global_max_bytes: u64,
    purge_mark: PurgeMark,
) -> Option<Arc<CachedResponse>> {
    let key = id_key.with_variant(variant);
    let _deriving = cache.try_begin_derive(&key)?;
    let compressed = compress_bytes(variant, identity.body.clone()).await.ok()?;
    let mut headers = identity.headers.clone();
    apply_encoded_response_headers(&mut headers, variant, Some(compressed.len()));
    let derived = Arc::new(CachedResponse {
        status: identity.status,
        headers,
        body: compressed,
        raw_body: (variant == CacheVariant::Gzip).then(|| identity.body.clone()),
        ttl: identity.ttl,
        store_ttl: identity.store_ttl,
        created_at: identity.created_at,
        tags: identity.tags.clone(),
        rule_id: identity.rule_id.clone(),
    });
    cache.insert_since(purge_mark, key, Arc::clone(&derived), global_max_bytes);
    Some(derived)
}

/// `takes_gzip` is the client's word; `compress` is whether the domain has us compress. A gzip
/// answer of the backend is served to whoever takes it, with either setting.
#[allow(clippy::too_many_arguments)]
async fn lookup_cached_entry(
    cache: &ResponseCache,
    id_key: &CacheKey,
    gzip_key: &CacheKey,
    wanted: Option<CacheVariant>,
    takes_gzip: bool,
    compress: bool,
    is_range: bool,
    gzip_min_bytes: usize,
    global_max_bytes: u64,
    purge_mark: PurgeMark,
    probe: &LazyProbe<'_>,
    now: Instant,
) -> LookupOutcome {
    let mut expired_candidate: Option<Arc<CachedResponse>> = None;

    // Brotli and zstd entries are only ever derived, so an expired one is not worth keeping:
    // the identity or gzip entry beside it carries the validators.
    let denser = wanted.filter(|variant| *variant != CacheVariant::Gzip);
    if let Some(variant) = denser
        && let Some(hit) = cache
            .lookup(&id_key.with_variant(variant), global_max_bytes, probe)
            .await
        && hit.is_fresh(now)
    {
        return LookupOutcome::Fresh(hit);
    }

    if takes_gzip && !is_range {
        if let Some(hit) = cache.lookup(gzip_key, global_max_bytes, probe).await {
            if hit.is_fresh(now) {
                if let Some(variant) = denser
                    && hit.raw_body.is_some()
                    && let Some(derived) = derive_variant(
                        cache,
                        id_key,
                        &identity_view(&hit),
                        variant,
                        global_max_bytes,
                        purge_mark,
                    )
                    .await
                {
                    return LookupOutcome::Fresh(derived);
                }
                return LookupOutcome::Fresh(hit);
            }
            expired_candidate = Some(hit);
        }

        if let Some(hit) = cache.lookup(id_key, global_max_bytes, probe).await {
            if hit.is_fresh(now) {
                if can_be_encoded(&hit, gzip_min_bytes) {
                    for variant in denser
                        .into_iter()
                        .chain(compress.then_some(CacheVariant::Gzip))
                    {
                        if let Some(derived) = derive_variant(
                            cache,
                            id_key,
                            &hit,
                            variant,
                            global_max_bytes,
                            purge_mark,
                        )
                        .await
                        {
                            return LookupOutcome::Fresh(derived);
                        }
                    }
                }
                return LookupOutcome::Fresh(hit);
            }
            if expired_candidate.is_none() {
                expired_candidate = Some(hit);
            }
        }

        return match expired_candidate {
            Some(stale) => LookupOutcome::Expired(stale),
            None => LookupOutcome::Miss,
        };
    }

    if let Some(hit) = cache.lookup(id_key, global_max_bytes, probe).await {
        if hit.is_fresh(now) {
            if let Some(variant) = denser
                && can_be_encoded(&hit, gzip_min_bytes)
                && let Some(derived) =
                    derive_variant(cache, id_key, &hit, variant, global_max_bytes, purge_mark).await
            {
                return LookupOutcome::Fresh(derived);
            }
            return LookupOutcome::Fresh(hit);
        }
        expired_candidate = Some(hit);
    }

    if let Some(gz_hit) = cache.lookup(gzip_key, global_max_bytes, probe).await {
        if is_range && gz_hit.is_fresh(now) && gz_hit.raw_body.is_some() {
            return LookupOutcome::Fresh(identity_view(&gz_hit));
        }
        if !gz_hit.is_fresh(now) && expired_candidate.is_none() && gz_hit.raw_body.is_some() {
            expired_candidate = Some(identity_view(&gz_hit));
        }
    }

    match expired_candidate {
        Some(stale) => LookupOutcome::Expired(stale),
        None => LookupOutcome::Miss,
    }
}

fn identity_view(gz_hit: &CachedResponse) -> Arc<CachedResponse> {
    let raw = gz_hit
        .raw_body
        .clone()
        .unwrap_or_else(|| gz_hit.body.clone());
    let mut headers = gz_hit.headers.clone();
    headers.remove(CONTENT_ENCODING);
    headers.insert(CONTENT_LENGTH, HeaderValue::from(raw.len()));
    Arc::new(CachedResponse {
        status: gz_hit.status,
        headers,
        body: raw,
        raw_body: None,
        ttl: gz_hit.ttl,
        store_ttl: gz_hit.store_ttl,
        created_at: gz_hit.created_at,
        tags: gz_hit.tags.clone(),
        rule_id: gz_hit.rule_id.clone(),
    })
}

fn build_cached_response(
    hit: &CachedResponse,
    method: &Method,
    req_headers: &HeaderMap,
    x_cache: &'static str,
    now: Instant,
) -> Response<RespBody> {
    let age = hit.age_secs(now);

    if matches!(*method, Method::GET | Method::HEAD)
        && hit.status == StatusCode::OK
        && client_conditional_matches(req_headers, &hit.headers)
    {
        let mut resp = Response::new(empty_response_body());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        for name in [
            ETAG,
            LAST_MODIFIED,
            CACHE_CONTROL,
            http::header::EXPIRES,
            VARY,
        ] {
            for val in hit.headers.get_all(&name) {
                resp.headers_mut().append(&name, val.clone());
            }
        }
        resp.headers_mut().insert(AGE, HeaderValue::from(age));
        resp.headers_mut()
            .insert(X_CACHE, HeaderValue::from_static(x_cache));
        return resp;
    }

    if *method == Method::GET && hit.status == StatusCode::OK {
        let raw_bytes = hit.raw_body.as_ref().unwrap_or(&hit.body);
        match parse_byte_range(req_headers, &hit.headers, raw_bytes.len()) {
            ByteRangeSpec::NotPresent => {}
            ByteRangeSpec::Satisfiable { start, end } => {
                let slice = raw_bytes.slice(start..=end);
                let slice_len = slice.len();
                let mut resp = Response::new(full_response_body(slice));
                *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                *resp.headers_mut() = hit.headers.clone();
                resp.headers_mut().remove(CONTENT_ENCODING);
                resp.headers_mut()
                    .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                if let Ok(cr) =
                    HeaderValue::from_str(&format!("bytes {start}-{end}/{}", raw_bytes.len()))
                {
                    resp.headers_mut().insert(CONTENT_RANGE, cr);
                }
                resp.headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(slice_len));
                resp.headers_mut().insert(AGE, HeaderValue::from(age));
                resp.headers_mut()
                    .insert(X_CACHE, HeaderValue::from_static(x_cache));
                return resp;
            }
            ByteRangeSpec::Unsatisfiable => {
                let mut resp = Response::new(empty_response_body());
                *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{}", raw_bytes.len())) {
                    resp.headers_mut().insert(CONTENT_RANGE, cr);
                }
                resp.headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(0usize));
                resp.headers_mut().insert(AGE, HeaderValue::from(age));
                resp.headers_mut()
                    .insert(X_CACHE, HeaderValue::from_static(x_cache));
                return resp;
            }
        }
    }

    let body = if *method == Method::HEAD || hit.body.is_empty() {
        empty_response_body()
    } else {
        full_response_body(hit.body.clone())
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = hit.status;
    *resp.headers_mut() = hit.headers.clone();
    if hit.status == StatusCode::OK && !has_non_identity_encoding(&hit.headers) {
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    resp.headers_mut().insert(AGE, HeaderValue::from(age));
    resp.headers_mut()
        .insert(X_CACHE, HeaderValue::from_static(x_cache));
    resp
}

fn response_body_len(resp: &Response<RespBody>, method: &Method, hit: &CachedResponse) -> u64 {
    if *method == Method::HEAD
        || resp.status() == StatusCode::NOT_MODIFIED
        || resp.status() == StatusCode::RANGE_NOT_SATISFIABLE
    {
        return 0;
    }
    parse_single_content_length(resp.headers()).unwrap_or(hit.body.len() as u64)
}

/// The expired entry renewed by a `304`, and whether it may be stored again: what the origin says
/// now counts, as it would on a `200`.
#[allow(clippy::too_many_arguments)]
fn refresh_cached_entry(
    expired: &CachedResponse,
    new_headers: &HeaderMap,
    new_tags: &[String],
    req_headers: &HeaderMap,
    path: &str,
    rule: &CacheRule,
    domain_cfg: &DomainConfig,
    now: Instant,
) -> (Arc<CachedResponse>, bool) {
    let mut merged_headers = expired.headers.clone();
    for name in [
        CACHE_CONTROL,
        http::header::EXPIRES,
        ETAG,
        LAST_MODIFIED,
        VARY,
        CONTENT_TYPE,
    ] {
        if new_headers.contains_key(&name) {
            merged_headers.remove(&name);
            for val in new_headers.get_all(&name) {
                merged_headers.append(&name, val.clone());
            }
        }
    }
    let policy = evaluate_rule_policy(req_headers, path, expired.status, &merged_headers, rule);
    // The stored `Cache-Control` may be this rule's own `browser_ttl`, so without a policy only
    // what the `304` itself brings tells that the entry must go.
    let may_store = policy.is_some()
        || !(new_headers.contains_key(CACHE_CONTROL)
            || (new_headers.contains_key(EXPIRES) && !expired.headers.contains_key(CACHE_CONTROL))
            || (!rule.ignore_vary && !vary_is_allowed(new_headers, &rule.key.headers)));
    let ttl = policy.as_ref().map_or(expired.ttl, |p| p.ttl);
    if let Some(override_cc) = policy.and_then(|p| p.override_header) {
        merged_headers.insert(CACHE_CONTROL, override_cc);
    }
    own_header_values(&mut merged_headers);
    let opt = &domain_cfg.optimization;
    let store_ttl = compute_store_ttl(
        ttl,
        &merged_headers,
        opt.cache.serve_stale,
        opt.cache.rules.is_some(),
    );
    let tags = if new_tags.is_empty() {
        expired.tags.clone()
    } else {
        new_tags.to_vec()
    };
    let renewed = Arc::new(CachedResponse {
        status: expired.status,
        headers: merged_headers,
        body: expired.body.clone(),
        raw_body: expired.raw_body.clone(),
        ttl,
        store_ttl,
        created_at: now,
        tags,
        rule_id: expired.rule_id.clone(),
    });
    (renewed, may_store)
}

struct BackgroundRefresh {
    /// The client's GET with its request header rules still attached, and without a body.
    req: Request<ReqBody>,
    rule_path: String,
    ctx: RequestContext,
    proxy: ReverseProxy,
    static_host: StaticFileServer,
    cache: ResponseCache,
    id_key: CacheKey,
    gzip_key: CacheKey,
    rule: Arc<CompiledCacheRule>,
    stale: Arc<CachedResponse>,
    global_max_bytes: u64,
    purge_mark: PurgeMark,
    guard: RevalidationGuard,
}

fn spawn_background_refresh(task: BackgroundRefresh) {
    tokio::spawn(async move {
        let _guard = task.guard;
        let Some(domain_idx) = task.ctx.domain_index() else {
            return;
        };
        let config_snapshot = Arc::clone(task.ctx.config_arc());
        let Some(domain_cfg) = config_snapshot.domains.get(domain_idx) else {
            return;
        };

        let mut bg_req = task.req;
        let client_req_headers = bg_req.headers().clone();
        strip_unkeyed_poison_headers(bg_req.headers_mut(), &task.rule.key.headers);
        bg_req.headers_mut().remove(RANGE);
        bg_req.headers_mut().remove(ACCEPT_ENCODING);
        if let Some(etag) = task.stale.headers.get(ETAG) {
            bg_req.headers_mut().insert(IF_NONE_MATCH, etag.clone());
        }
        if let Some(lm) = task.stale.headers.get(LAST_MODIFIED) {
            bg_req.headers_mut().insert(IF_MODIFIED_SINCE, lm.clone());
        }

        let mut resp = forward_to_origin(
            bg_req,
            &task.ctx,
            domain_cfg,
            &task.proxy,
            &task.static_host,
        )
        .await;
        let tags = extract_and_strip_cache_tags(resp.headers_mut());
        let now = Instant::now();

        // As in the foreground, an error never replaces a copy that may stand in for it.
        let held_back = resp
            .extensions()
            .get::<crate::adaptive::HeldBack>()
            .is_some();
        if held_back
            || (resp.status().is_server_error()
                && task.stale.within_stale_window(
                    now,
                    domain_cfg.optimization.cache.serve_stale.if_error_secs,
                ))
        {
            return;
        }

        if resp.status() == StatusCode::NOT_MODIFIED {
            let (refreshed, may_store) = refresh_cached_entry(
                &task.stale,
                resp.headers(),
                &tags,
                &client_req_headers,
                &task.rule_path,
                &task.rule,
                domain_cfg,
                now,
            );
            if !may_store {
                task.cache.discard_variants(&task.id_key, None);
                return;
            }
            let target_key = if is_gzip_encoded(&refreshed.headers) {
                task.gzip_key
            } else {
                task.id_key
            };
            task.cache.insert_since(
                task.purge_mark,
                target_key,
                refreshed,
                task.global_max_bytes,
            );
            return;
        }

        if let Some(policy) = evaluate_rule_policy(
            &client_req_headers,
            &task.rule_path,
            resp.status(),
            resp.headers(),
            &task.rule,
        ) {
            let opt = &domain_cfg.optimization;
            let max_entry_bytes = task
                .cache
                .max_single_entry_bytes(task.global_max_bytes)
                .min(opt.cache.max_object_bytes);
            let (parts, body) = resp.into_parts();
            let mut fill = task.cache.fill_permit(task.global_max_bytes);
            if let BoundedCollect::Complete(raw_bytes) =
                collect_body_bounded(body, max_entry_bytes, &mut fill).await
            {
                let entry = new_cache_entry(
                    parts.status,
                    parts.headers,
                    raw_bytes,
                    policy,
                    opt,
                    false,
                    tags,
                    &task.rule.id,
                    now,
                );
                let stored = stored_as(&entry.headers);
                task.cache.discard_variants(&task.id_key, stored);
                if let Some(variant) = stored {
                    task.cache.insert_since(
                        task.purge_mark,
                        task.id_key.with_variant(variant),
                        entry,
                        task.global_max_bytes,
                    );
                }
            }
        } else if supersedes_stored(resp.status()) {
            task.cache.discard_variants(&task.id_key, None);
        }
    });
}

fn can_compress_stored(headers: &HeaderMap) -> bool {
    !has_non_identity_encoding(headers)
        && !has_no_transform_directive(headers)
        && !headers.contains_key(CONTENT_RANGE)
        && is_compressible_content_type(headers)
}

/// Readies an origin response for the cache: the header steps run in this order so that the
/// stored header order stays the same.
#[allow(clippy::too_many_arguments)]
fn new_cache_entry(
    status: StatusCode,
    mut headers: HeaderMap,
    body: Bytes,
    policy: CachePolicyDecision,
    opt: &OptimizationConfig,
    vary_when_compressible: bool,
    tags: Vec<String>,
    rule_id: &str,
    now: Instant,
) -> Arc<CachedResponse> {
    strip_hop_by_hop_headers(&mut headers);
    if policy.strip_set_cookie {
        headers.remove(SET_COOKIE);
    }
    if let Some(override_cc) = policy.override_header {
        headers.insert(CACHE_CONTROL, override_cc);
    }
    if vary_when_compressible && can_compress_stored(&headers) {
        ensure_vary_accept_encoding(&mut headers);
    }
    headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    own_header_values(&mut headers);
    let body = own_body(body);
    let store_ttl = compute_store_ttl(
        policy.ttl,
        &headers,
        opt.cache.serve_stale,
        opt.cache.rules.is_some(),
    );
    Arc::new(CachedResponse {
        status,
        headers,
        body,
        raw_body: None,
        ttl: policy.ttl,
        store_ttl,
        created_at: now,
        tags,
        rule_id: rule_id.to_owned(),
    })
}

/// The collected bytes stay in memory until a slow client has read them, so the fill's share of
/// the budget is released only when the response body is dropped.
fn hold_fill(response: Response<RespBody>, fill: FillPermit) -> Response<RespBody> {
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, guard_body(body, fill))
}

enum BoundedCollect {
    Complete(Bytes),
    Overflow(RespBody),
    Failed(RespBody),
}

/// Overflows when the body is larger than `max_bytes` or the node's fill budget runs out, so
/// the caller streams it through without storing it.
async fn collect_body_bounded(
    mut body: RespBody,
    max_bytes: u64,
    fill: &mut FillPermit,
) -> BoundedCollect {
    if body.is_end_stream() {
        return BoundedCollect::Complete(Bytes::new());
    }

    let mut frames: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut total_bytes: u64 = 0;

    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Err(err) => {
                return BoundedCollect::Failed(ReplayResponseBody::with_error(frames, err).boxed());
            }
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    total_bytes = total_bytes.saturating_add(data.len() as u64);
                    if total_bytes > max_bytes || !fill.reserve_up_to(total_bytes) {
                        frames.push_back(frame);
                        return BoundedCollect::Overflow(
                            ReplayResponseBody::new(frames, Some(body)).boxed(),
                        );
                    }
                }
                frames.push_back(frame);
            }
        }
    }

    if frames.len() == 1
        && let Some(single) = frames.pop_front()
        && let Ok(bytes) = single.into_data()
    {
        return BoundedCollect::Complete(bytes);
    }

    let mut merged = BytesMut::with_capacity(total_bytes as usize);
    for frame in frames {
        if let Ok(data) = frame.into_data() {
            merged.extend_from_slice(&data);
        }
    }
    BoundedCollect::Complete(merged.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::handler::BodyError;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Like an HTTP/3 stream, it shows its end only when it is read.
    struct LateEnd(VecDeque<Bytes>);

    impl Body for LateEnd {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            Poll::Ready(self.0.pop_front().map(|data| Ok(Frame::data(data))))
        }
    }

    #[tokio::test]
    async fn an_open_stream_without_a_body_is_told_from_one_with_a_body() {
        let empty = LateEnd(VecDeque::new());
        assert!(!empty.is_end_stream());
        let mut req = Request::new(empty.boxed());
        assert!(!has_request_body(&mut req).await);
        assert!(req.body().is_end_stream());

        let parts = [Bytes::from_static(b"p="), Bytes::from_static(b"evil")];
        let mut req = Request::new(LateEnd(VecDeque::from(parts)).boxed());
        assert!(has_request_body(&mut req).await);
        let body = req.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body, "p=evil", "what was read is still forwarded");
    }

    async fn answer_over_a_connection() -> (HeaderMap, Bytes) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(near))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let origin = async {
            let mut request = [0; 1024];
            let _ = far.read(&mut request).await.expect("request");
            far.write_all(
                b"HTTP/1.1 200 OK\r\nserver: origin/1.0\r\ncontent-type: image/x-icon\r\n\
                  etag: \"0123456789abcdef\"\r\nlast-modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n\
                  cache-control: max-age=3600\r\ncontent-length: 4\r\n\r\nicon",
            )
            .await
            .expect("answer");
        };
        let request = Request::new(empty_response_body());
        let (response, ()) = tokio::join!(sender.send_request(request), origin);
        let (parts, body) = response.expect("response").into_parts();
        let body = body.map_err(BodyError::from).boxed();
        let cache = ResponseCache::new(1 << 20);
        let BoundedCollect::Complete(body) =
            collect_body_bounded(body, 1024, &mut cache.fill_permit(1 << 20)).await
        else {
            panic!("a complete body");
        };
        (parts.headers, body)
    }

    #[tokio::test]
    async fn an_entry_does_not_hold_the_connections_read_buffer() {
        let (headers, body) = answer_over_a_connection().await;
        let distance =
            (body.as_ptr() as usize).abs_diff(headers[ETAG].as_bytes().as_ptr() as usize);
        assert!(distance < 1024, "both are slices of one read buffer");

        let policy = CachePolicyDecision {
            ttl: Duration::from_secs(60),
            override_header: None,
            strip_set_cookie: false,
        };
        let entry = new_cache_entry(
            StatusCode::OK,
            headers.clone(),
            body.clone(),
            policy,
            &OptimizationConfig::default(),
            false,
            Vec::new(),
            "rule",
            Instant::now(),
        );
        assert_eq!(entry.body, body);
        assert_ne!(entry.body.as_ptr(), body.as_ptr());
        for (name, value) in &headers {
            assert_eq!(entry.headers[name], value);
            assert_ne!(
                entry.headers[name].as_bytes().as_ptr(),
                value.as_bytes().as_ptr(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_stored_origin_response_is_sanitized_in_a_fixed_order() {
        let mut origin = HeaderMap::new();
        origin.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        origin.insert(SET_COOKIE, HeaderValue::from_static("s=1"));
        origin.insert(http::header::CONNECTION, HeaderValue::from_static("x-hop"));
        origin.insert("x-hop", HeaderValue::from_static("1"));
        origin.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        origin.insert(CACHE_CONTROL, HeaderValue::from_static("private"));
        origin.insert(ETAG, HeaderValue::from_static("\"v1\""));
        let opt = OptimizationConfig::default();
        let policy = |strip_set_cookie| CachePolicyDecision {
            ttl: Duration::from_secs(60),
            override_header: Some(HeaderValue::from_static("public, max-age=60")),
            strip_set_cookie,
        };
        let entry = |headers, strip, vary| {
            new_cache_entry(
                StatusCode::OK,
                headers,
                Bytes::from_static(b"<p>hello</p>"),
                policy(strip),
                &opt,
                vary,
                vec!["t".to_owned()],
                "rule",
                Instant::now(),
            )
        };
        let names = |entry: &CachedResponse| {
            entry
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {}", value.to_str().expect("text")))
                .collect::<Vec<_>>()
        };

        let foreground = entry(origin.clone(), true, true);
        assert_eq!(
            names(&foreground),
            [
                "content-type: text/html",
                "etag: \"v1\"",
                "cache-control: public, max-age=60",
                "vary: Accept-Encoding",
                "content-length: 12",
            ]
        );
        assert_eq!(foreground.ttl, Duration::from_secs(60));
        assert_eq!(foreground.rule_id, "rule");
        assert_eq!(foreground.tags, ["t"]);

        let background = entry(origin.clone(), false, false);
        assert_eq!(
            names(&background),
            [
                "content-type: text/html",
                "set-cookie: s=1",
                "cache-control: public, max-age=60",
                "etag: \"v1\"",
                "content-length: 12",
            ]
        );

        origin.insert(CACHE_CONTROL, HeaderValue::from_static("no-transform"));
        let mut no_override = policy(true);
        no_override.override_header = None;
        let kept = new_cache_entry(
            StatusCode::OK,
            origin,
            Bytes::from_static(b"<p>hello</p>"),
            no_override,
            &opt,
            true,
            Vec::new(),
            "rule",
            Instant::now(),
        );
        assert_eq!(kept.headers[CACHE_CONTROL], "no-transform");
        assert!(
            !kept.headers.contains_key(VARY),
            "no-transform is never re-encoded"
        );
    }
}
