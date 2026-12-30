use super::{ApiState, key_matches};
use crate::cluster::wire::API_PREFIX;
use crate::config::DitchConfig;
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::header::AUTHORIZATION;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use std::net::IpAddr;

fn is_authorized(config: &DitchConfig, req: &Request<Incoming>) -> bool {
    let Some(expected) = config.cluster.api_key.as_deref() else {
        return false;
    };
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|presented| key_matches(expected, presented))
}

fn query_value(query: Option<&str>, name: &str) -> String {
    query
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .map(|value| {
            percent_encoding::percent_decode_str(&value.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned()
        })
        .unwrap_or_default()
}

impl ApiState {
    pub(super) async fn handle(&self, req: Request<Incoming>, peer: IpAddr) -> ApiResponse {
        // Ahead of everything else, so that an unauthenticated client cannot make this node read a
        // body or touch the disk.
        if !is_authorized(&self.context.engine.load(), &req) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "invalid API key",
            )));
        }
        self.admission.authenticated(peer);

        let path = req.uri().path().to_owned();
        let route = path.strip_prefix(API_PREFIX).unwrap_or_default();
        let method = req.method().clone();
        let segments: Vec<&str> = route.trim_start_matches('/').splitn(3, '/').collect();

        match (&method, segments.as_slice()) {
            (&Method::GET, ["state"]) => reply(self.state().await),
            (&Method::PUT, ["config"]) => {
                let query = req.uri().query().map(str::to_owned);
                reply(self.put_config(req.into_body(), query.as_deref()).await)
            }
            (&Method::POST, ["reload"]) => reply(self.reload().await),
            (&Method::PUT, ["files", kind, name]) => reply(self.put_file(kind, name, req).await),
            (&Method::DELETE, ["files", kind, name]) => reply(self.delete_file(kind, name).await),
            (&Method::GET, ["xdp", "bans"]) => reply(self.bans(req.uri().query()).await),
            (&Method::GET, ["xdp", "status"]) => reply(self.xdp_status().await),
            (&Method::GET, ["xdp", "drops"]) => reply(self.xdp_drops().await),
            (&Method::GET, ["upstreams"]) => {
                reply(Ok::<_, Refusal>(self.context.watch.upstreams.snapshot()))
            }
            (&Method::PUT, ["api-key"]) => reply(self.put_api_key(req.into_body()).await),
            (&Method::PUT, ["tls"]) => reply(self.put_tls(req.into_body()).await),
            (&Method::POST, ["leave"]) => reply(self.leave(req.into_body()).await),
            (&Method::PUT, ["feeds", "mode"]) => reply(self.put_feeds_mode(req.into_body()).await),
            (&Method::PUT, ["xdp", "limits"]) => reply(self.put_node_limits(req.into_body()).await),
            (&Method::GET, ["cache", domain]) => {
                let search = query_value(req.uri().query(), "search");
                reply(Ok::<_, Refusal>(
                    self.context
                        .cache
                        .entries_off_reactor(
                            domain,
                            &search,
                            crate::optimization::MAX_CACHE_LISTING,
                        )
                        .await,
                ))
            }
            (&Method::GET, ["connections", domain]) => {
                let filter = query_value(req.uri().query(), "filter");
                reply(Ok::<_, Refusal>(
                    crate::server::live::LiveConnections::listing_off_reactor(
                        (*domain).to_owned(),
                        filter,
                    )
                    .await,
                ))
            }
            (&Method::DELETE | &Method::POST, ["cache", domain]) => {
                reply(self.purge_cache(domain, req.into_body()).await)
            }
            (&Method::DELETE, ["xdp", "bans", ip]) => reply(self.unban(ip)),
            (&Method::DELETE, ["xdp", "presets", preset]) => reply(self.flush_preset(preset)),
            (&Method::GET, ["certificates"]) => reply(self.certificates()),
            (&Method::GET, ["report"]) => reply(Ok::<_, Refusal>(self.report())),
            (&Method::GET, ["feeds"]) => reply(self.feeds().map(crate::feeds::Feeds::report)),
            (&Method::POST, ["feeds", name, "update"]) => reply(self.update_feed(name).await),
            (&Method::POST, ["feeds", name, "apply-held"]) => {
                reply(self.apply_held_feed(name).await)
            }
            (&Method::GET, ["feeds", name, "history"]) => reply(self.feed_history(name)),
            (&Method::GET, ["countries"]) => {
                reply(self.feeds().map(crate::feeds::Feeds::countries_report))
            }
            (&Method::POST, ["countries", "update"]) => {
                reply(self.update_countries(req.into_body()).await)
            }
            (&Method::POST, ["countries", iso, "apply-held"]) => {
                reply(self.apply_held_country(iso).await)
            }
            (&Method::GET, ["asns"]) => reply(self.feeds().map(crate::feeds::Feeds::asns_report)),
            (&Method::POST, ["asns", "update"]) => reply(self.update_asns(req.into_body()).await),
            (&Method::POST, ["asns", name, "apply-held"]) => reply(self.apply_held_asn(name).await),
            (&Method::POST, ["certificates", domain, "renew"]) => {
                reply(self.renew_certificate(domain).await)
            }
            (&Method::POST, ["replay"]) => reply(self.replay(req.into_body()).await),
            (&Method::POST, ["defense"]) => reply(self.act_on_defense(req.into_body()).await),
            (&Method::GET, ["shared-bans"]) => {
                let value = |name| query_value(req.uri().query(), name);
                reply(self.shared_bans(&value("epoch"), &value("after")))
            }
            (&Method::POST, ["shared-bans"]) => {
                reply(self.accept_shared_bans(req.into_body()).await)
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}
