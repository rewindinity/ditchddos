pub mod cache;
pub mod gzip;

use crate::config::{DomainMode, normalize_domain};
use crate::metrics::metrics;
use crate::proxy::{ReverseProxy, strip_hop_by_hop_headers};
use crate::server::handler::{
    ReqBody, RespBody, empty_response_body, full_response_body, plain_status_response,
};
use crate::server::metadata::RequestContext;
use crate::static_host::StaticFileServer;
use bytes::{Bytes, BytesMut};
use cache::evaluate_cache_policy;
use gzip::{
    ReplayResponseBody, apply_gzip_response_headers, compress_bytes_gzip,
    ensure_vary_accept_encoding, has_no_transform_directive, has_non_identity_encoding,
    is_gzip_encoded, maybe_gzip_response_stream, parse_single_content_length,
};
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, HeaderValue, SET_COOKIE};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use cache::{
    CacheKey, CacheVariant, CachedResponse, DEFAULT_GLOBAL_CACHE_MAX_BYTES, ResponseCache, X_CACHE,
    path_matches_extensions,
};
pub use gzip::{client_accepts_gzip, is_compressible_content_type};

pub(crate) async fn execute_optimized_request(
    req: Request<ReqBody>,
    ctx: RequestContext,
    proxy: &ReverseProxy,
    static_host: &StaticFileServer,
    cache: &ResponseCache,
) -> Response<RespBody> {
    let Some(domain_idx) = ctx.domain_index() else {
        return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
    };
    let config_snapshot = Arc::clone(ctx.config_arc());
    let Some(domain_cfg) = config_snapshot.domains.get(domain_idx) else {
        return plain_status_response(StatusCode::NOT_FOUND, "Domain not configured\n");
    };

    let method = req.method().clone();
    let opt = &domain_cfg.optimization;
    let global_max_bytes = config_snapshot.global_cache_max_bytes;
    let client_wants_gzip = opt.gzip_enabled && client_accepts_gzip(req.headers());

    let uri_path = req.uri().path();
    let ext_matches = path_matches_extensions(uri_path, &opt.cached_extensions)
        || (matches!(domain_cfg.mode, DomainMode::Static { .. })
            && uri_path.ends_with('/')
            && path_matches_extensions("index.html", &opt.cached_extensions));

    let cache_eligible = opt.cache_enabled
        && global_max_bytes > 0
        && matches!(method, Method::GET | Method::HEAD)
        && ext_matches;

    let cache_lookup_meta = if cache_eligible {
        let domain = normalize_domain(&domain_cfg.domain).into_owned();
        let host = ctx.host().to_string();
        let uri = req
            .uri()
            .path_and_query()
            .map_or_else(|| uri_path.to_string(), |pq| pq.as_str().to_string());
        Some((domain, host, uri))
    } else {
        None
    };

    if let Some((ref domain, ref host, ref uri)) = cache_lookup_meta
        && let Some(hit_resp) = try_serve_from_cache(
            cache,
            domain,
            host,
            uri,
            &method,
            client_wants_gzip,
            opt.gzip_min_bytes,
            global_max_bytes,
        )
        .await
    {
        metrics().cache_lookup(&domain_cfg.domain, true);
        return hit_resp;
    }
    if cache_eligible {
        metrics().cache_lookup(&domain_cfg.domain, false);
    }

    let req_headers_for_cache = if cache_eligible && method == Method::GET {
        Some(req.headers().clone())
    } else {
        None
    };

    let mut resp = match &domain_cfg.mode {
        DomainMode::Proxy(_) => proxy.forward(req, ctx).await,
        DomainMode::Static { root_dir } => static_host.serve(&req, domain_cfg, root_dir).await,
    };

    if let (Some((domain, host, uri)), Some(req_headers)) =
        (cache_lookup_meta, req_headers_for_cache)
        && resp.status() == StatusCode::OK
        && let Some(policy) = evaluate_cache_policy(&req_headers, resp.headers(), opt)
    {
        let max_entry_bytes = cache.max_single_entry_bytes(global_max_bytes);
        let declared_exceeds =
            parse_single_content_length(resp.headers()).is_some_and(|len| len > max_entry_bytes);

        if !declared_exceeds {
            let (mut parts, body) = resp.into_parts();
            match collect_body_bounded(body, max_entry_bytes).await {
                BoundedCollect::Complete(raw_bytes) => {
                    strip_hop_by_hop_headers(&mut parts.headers);
                    if let Some(override_cc) = policy.override_header {
                        parts.headers.insert(CACHE_CONTROL, override_cc);
                    }

                    let can_compress = !has_non_identity_encoding(&parts.headers)
                        && !has_no_transform_directive(&parts.headers)
                        && !parts.headers.contains_key(CONTENT_RANGE)
                        && is_compressible_content_type(&parts.headers);

                    if can_compress && opt.gzip_enabled {
                        ensure_vary_accept_encoding(&mut parts.headers);
                    }

                    let final_bytes = if can_compress
                        && client_wants_gzip
                        && raw_bytes.len() > opt.gzip_min_bytes
                    {
                        match compress_bytes_gzip(&raw_bytes).await {
                            Ok(compressed) => {
                                apply_gzip_response_headers(
                                    &mut parts.headers,
                                    Some(compressed.len()),
                                );
                                compressed
                            }
                            Err(_) => {
                                parts
                                    .headers
                                    .insert(CONTENT_LENGTH, HeaderValue::from(raw_bytes.len()));
                                raw_bytes
                            }
                        }
                    } else {
                        parts
                            .headers
                            .insert(CONTENT_LENGTH, HeaderValue::from(raw_bytes.len()));
                        raw_bytes
                    };

                    let variant = if !has_non_identity_encoding(&parts.headers) {
                        Some(CacheVariant::Identity)
                    } else if is_gzip_encoded(&parts.headers) {
                        Some(CacheVariant::Gzip)
                    } else {
                        None
                    };

                    if let Some(variant) = variant {
                        let key = CacheKey {
                            domain,
                            host,
                            uri,
                            variant,
                        };
                        let entry = Arc::new(CachedResponse {
                            status: parts.status,
                            headers: parts.headers.clone(),
                            body: final_bytes.clone(),
                            ttl: policy.ttl,
                            created_at: Instant::now(),
                        });
                        cache.insert(key, entry, global_max_bytes);
                    }

                    parts
                        .headers
                        .insert(X_CACHE, HeaderValue::from_static("MISS"));
                    return Response::from_parts(parts, full_response_body(final_bytes));
                }
                BoundedCollect::Overflow(replayed) => {
                    resp = Response::from_parts(parts, replayed);
                }
                BoundedCollect::Failed(err_body) => {
                    return Response::from_parts(parts, err_body);
                }
            }
        }
    }

    if cache_eligible {
        if method == Method::HEAD
            && resp.status() == StatusCode::OK
            && opt.override_cache_control
            && opt.cache_ttl_secs > 0
            && !resp.headers().contains_key(SET_COOKIE)
            && let Ok(cc) =
                HeaderValue::from_str(&format!("public, max-age={}", opt.cache_ttl_secs))
        {
            resp.headers_mut().insert(CACHE_CONTROL, cc);
        }
        resp.headers_mut()
            .insert(X_CACHE, HeaderValue::from_static("MISS"));
    }

    maybe_gzip_response_stream(
        resp,
        &method,
        client_wants_gzip,
        opt.gzip_enabled,
        opt.gzip_min_bytes,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_serve_from_cache(
    cache: &ResponseCache,
    domain: &str,
    host: &str,
    uri: &str,
    method: &Method,
    client_wants_gzip: bool,
    gzip_min_bytes: usize,
    global_max_bytes: u64,
) -> Option<Response<RespBody>> {
    if client_wants_gzip {
        let gzip_key = CacheKey {
            domain: domain.to_string(),
            host: host.to_string(),
            uri: uri.to_string(),
            variant: CacheVariant::Gzip,
        };
        if let Some(hit) = cache.get(&gzip_key, global_max_bytes) {
            return Some(build_cached_response(&hit, method));
        }

        let id_key = CacheKey {
            domain: domain.to_string(),
            host: host.to_string(),
            uri: uri.to_string(),
            variant: CacheVariant::Identity,
        };
        if let Some(hit) = cache.get(&id_key, global_max_bytes) {
            let needs_gzip = !has_non_identity_encoding(&hit.headers)
                && !has_no_transform_directive(&hit.headers)
                && !hit.headers.contains_key(CONTENT_RANGE)
                && is_compressible_content_type(&hit.headers)
                && hit.body.len() > gzip_min_bytes;

            if !needs_gzip {
                return Some(build_cached_response(&hit, method));
            }

            let rem_ttl = hit.ttl.saturating_sub(hit.created_at.elapsed());
            if rem_ttl > Duration::ZERO
                && let Ok(compressed) = compress_bytes_gzip(&hit.body).await
            {
                let mut gzip_headers = hit.headers.clone();
                apply_gzip_response_headers(&mut gzip_headers, Some(compressed.len()));
                let derived = Arc::new(CachedResponse {
                    status: hit.status,
                    headers: gzip_headers,
                    body: compressed,
                    ttl: rem_ttl,
                    created_at: Instant::now(),
                });
                cache.insert(gzip_key, Arc::clone(&derived), global_max_bytes);
                return Some(build_cached_response(&derived, method));
            }
        }
        return None;
    }

    let id_key = CacheKey {
        domain: domain.to_string(),
        host: host.to_string(),
        uri: uri.to_string(),
        variant: CacheVariant::Identity,
    };
    cache
        .get(&id_key, global_max_bytes)
        .map(|hit| build_cached_response(&hit, method))
}

fn build_cached_response(hit: &CachedResponse, method: &Method) -> Response<RespBody> {
    let body = if *method == Method::HEAD || hit.body.is_empty() {
        empty_response_body()
    } else {
        full_response_body(hit.body.clone())
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = hit.status;
    *resp.headers_mut() = hit.headers.clone();
    resp.headers_mut()
        .insert(X_CACHE, HeaderValue::from_static("HIT"));
    resp
}

enum BoundedCollect {
    Complete(Bytes),
    Overflow(RespBody),
    Failed(RespBody),
}

async fn collect_body_bounded(mut body: RespBody, max_bytes: u64) -> BoundedCollect {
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
                    if total_bytes > max_bytes {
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
