pub mod cache;
mod disk;
pub mod gzip;

use crate::config::{CacheAction, CacheRule, DomainConfig, DomainMode, OptimizationConfig};
use crate::proxy::{ReverseProxy, strip_hop_by_hop_headers};
use crate::server::handler::{
    ReqBody, RespBody, empty_response_body, full_response_body, guard_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use crate::static_host::StaticFileServer;
use bytes::{Bytes, BytesMut};
use cache::{
    ByteRangeSpec, CachePolicyDecision, CollapseOutcome, CollapseRole, CompiledCacheRule,
    FillPermit, RevalidationGuard, cacheable_path, client_conditional_matches, compute_store_ttl,
    evaluate_rule_policy, extract_and_strip_cache_tags, match_cache_rule, parse_byte_range,
    should_bypass_on_cookies, strip_unkeyed_poison_headers,
};
use disk::LazyProbe;
use gzip::{
    AcceptedEncodings, ReplayResponseBody, apply_encoded_response_headers, compress_bytes,
    ensure_vary_accept_encoding, has_no_transform_directive, has_non_identity_encoding,
    is_gzip_encoded, maybe_gzip_response_stream, parse_single_content_length,
};
use http::header::{
    ACCEPT_RANGES, AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderMap, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    LAST_MODIFIED, RANGE, SET_COOKIE, VARY,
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

    let method = req.method().clone();
    let opt = &domain_cfg.optimization;
    let global_max_bytes = config_snapshot.global_cache_max_bytes;
    let accepted = AcceptedEncodings::of(req.headers());
    let client_wants_gzip = opt.gzip_enabled && accepted.gzip;
    let is_range = req.headers().contains_key(RANGE);
    let wanted = accepted.stored_variant(opt).filter(|_| !is_range);

    let uri_path = req.uri().path();
    let raw_query = req.uri().query();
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
            let path = rule.is_some().then(|| path.into_owned());
            (rule, path)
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
    let req_has_auth = req.headers().contains_key(AUTHORIZATION);

    let mut expired_entry: Option<Arc<CachedResponse>> = None;
    if !req_has_auth {
        let now = Instant::now();
        match lookup_cached_entry(
            cache,
            &id_key,
            &gzip_key,
            wanted,
            client_wants_gzip,
            is_range,
            opt.gzip_min_bytes,
            global_max_bytes,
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
                        spawn_background_refresh(BackgroundRefresh {
                            req_uri: req.uri().clone(),
                            rule_path: rule_path.clone(),
                            req_headers: req.headers().clone(),
                            ctx: ctx.clone(),
                            proxy: proxy.clone(),
                            static_host: *static_host,
                            cache: cache.clone(),
                            id_key: id_key.clone(),
                            gzip_key: gzip_key.clone(),
                            rule: rule.clone(),
                            stale: Arc::clone(&stale),
                            global_max_bytes,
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
    if opt.cache.collapse_misses
        && !req_has_auth
        && expired_entry.is_none()
        && matches!(method, Method::GET | Method::HEAD)
    {
        match cache.begin_collapse(id_key.clone()) {
            CollapseRole::Leader(leader) => {
                collapse_leader = Some(leader);
            }
            CollapseRole::Follower(mut rx) => {
                rule.record_collapsed();
                let wait = Duration::from_millis(opt.cache.collapse_wait_ms);
                let outcome = tokio::time::timeout(wait, async move {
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

                match outcome {
                    Some(CollapseOutcome::Ready { identity, encoded }) => {
                        let now = Instant::now();
                        let chosen = match encoded {
                            Some((variant, entry))
                                if wanted.is_some() && accepted.allows(variant) =>
                            {
                                entry
                            }
                            _ => identity,
                        };
                        let resp =
                            build_cached_response(&chosen, &method, req.headers(), "HIT", now);
                        let served_bytes = response_body_len(&resp, &method, &chosen);
                        rule.record(true, false, served_bytes);
                        return resp;
                    }
                    Some(CollapseOutcome::Stale(stale)) => {
                        let now = Instant::now();
                        let resp =
                            build_cached_response(&stale, &method, req.headers(), "STALE", now);
                        let served_bytes = response_body_len(&resp, &method, &stale);
                        rule.record(true, true, served_bytes);
                        return resp;
                    }
                    Some(CollapseOutcome::Release | CollapseOutcome::Pending) | None => {}
                }
            }
        }
    }

    strip_unkeyed_poison_headers(req.headers_mut(), &rule.key.headers);
    let client_req_headers = req.headers().clone();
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
        let refreshed = refresh_cached_entry(
            expired,
            resp.headers(),
            &resp_tags,
            &client_req_headers,
            &rule_path,
            &rule,
            domain_cfg,
            now,
        );
        let target_key = if is_gzip_encoded(&refreshed.headers) {
            gzip_key.clone()
        } else {
            id_key.clone()
        };
        cache.insert(target_key, Arc::clone(&refreshed), global_max_bytes);
        if let Some(leader) = collapse_leader.take() {
            leader.complete(Arc::clone(&refreshed), None);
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
                        raw_bytes.clone(),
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
                    if !has_non_identity_encoding(&parts.headers) {
                        cache.insert(id_key, Arc::clone(&id_entry), global_max_bytes);
                    } else if is_gzip_encoded(&parts.headers) {
                        cache.insert(gzip_key, Arc::clone(&id_entry), global_max_bytes);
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
                        Response::from_parts(parts, full_response_body(raw_bytes)),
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

    if let Some(leader) = collapse_leader.take() {
        leader.release();
    }
    rule.record(false, false, 0);

    if method == Method::HEAD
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
        DomainMode::Proxy(_) => proxy.forward(req, ctx).await,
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
    cache.insert(key, Arc::clone(&derived), global_max_bytes);
    Some(derived)
}

#[allow(clippy::too_many_arguments)]
async fn lookup_cached_entry(
    cache: &ResponseCache,
    id_key: &CacheKey,
    gzip_key: &CacheKey,
    wanted: Option<CacheVariant>,
    client_wants_gzip: bool,
    is_range: bool,
    gzip_min_bytes: usize,
    global_max_bytes: u64,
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

    if client_wants_gzip && !is_range {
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
                    for variant in denser.into_iter().chain([CacheVariant::Gzip]) {
                        if let Some(derived) =
                            derive_variant(cache, id_key, &hit, variant, global_max_bytes).await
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
                    derive_variant(cache, id_key, &hit, variant, global_max_bytes).await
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
) -> Arc<CachedResponse> {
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
    let ttl = policy.as_ref().map_or(expired.ttl, |p| p.ttl);
    if let Some(override_cc) = policy.and_then(|p| p.override_header) {
        merged_headers.insert(CACHE_CONTROL, override_cc);
    }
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
    Arc::new(CachedResponse {
        status: expired.status,
        headers: merged_headers,
        body: expired.body.clone(),
        raw_body: expired.raw_body.clone(),
        ttl,
        store_ttl,
        created_at: now,
        tags,
        rule_id: expired.rule_id.clone(),
    })
}

struct BackgroundRefresh {
    req_uri: http::Uri,
    rule_path: String,
    req_headers: HeaderMap,
    ctx: RequestContext,
    proxy: ReverseProxy,
    static_host: StaticFileServer,
    cache: ResponseCache,
    id_key: CacheKey,
    gzip_key: CacheKey,
    rule: Arc<CompiledCacheRule>,
    stale: Arc<CachedResponse>,
    global_max_bytes: u64,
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

        let mut bg_req = Request::new(empty_response_body());
        *bg_req.method_mut() = Method::GET;
        *bg_req.uri_mut() = task.req_uri;
        *bg_req.headers_mut() = task.req_headers.clone();
        strip_unkeyed_poison_headers(bg_req.headers_mut(), &task.rule.key.headers);
        bg_req.headers_mut().remove(RANGE);
        bg_req.headers_mut().remove(http::header::ACCEPT_ENCODING);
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

        if resp.status() == StatusCode::NOT_MODIFIED {
            let refreshed = refresh_cached_entry(
                &task.stale,
                resp.headers(),
                &tags,
                &task.req_headers,
                &task.rule_path,
                &task.rule,
                domain_cfg,
                now,
            );
            let target_key = if is_gzip_encoded(&refreshed.headers) {
                task.gzip_key
            } else {
                task.id_key
            };
            task.cache
                .insert(target_key, refreshed, task.global_max_bytes);
            return;
        }

        if let Some(policy) = evaluate_rule_policy(
            &task.req_headers,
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
                task.cache.insert(task.id_key, entry, task.global_max_bytes);
            }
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
