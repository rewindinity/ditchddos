use super::Panel;
use super::api::{download, find_domain_index, json_body, query_param};
use super::tokens::TokenGrant;
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKeyRequest {
    name: String,
}

impl Panel {
    /// Boxed apart from `signed_in_route` for the same reason as `account_route`.
    pub(super) async fn capability_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::POST, ["domains", name, "api", "openapi"]) => {
                match json_body::<serde_json::Value>(req).await {
                    Ok(document) => reply(self.import_openapi(name, &document, grant).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["domains", name, "api", "keys"]) => match json_body(req).await {
                Ok(request) => reply(self.create_api_key(name, request, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["rules", "test"]) => match json_body(req).await {
                Ok(query) => reply(self.test_rules(query, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["rules", "tests"]) => reply(self.all_rule_tests(grant).await),
            (&Method::PUT, ["rules", "tests", name]) => match super::api::config_body(req).await {
                Ok(tests) => reply(self.put_rule_tests(name, tests, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["rules", "sample"]) => reply(Ok::<_, Refusal>(self.traffic_sample())),
            (&Method::PUT, ["rules", "sample"]) => match super::api::config_body(req).await {
                Ok(settings) => reply(self.put_traffic_sample(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["signatures"]) => reply(Ok::<_, Refusal>(
                crate::waf::signatures::global()
                    .list()
                    .into_iter()
                    .filter(|entry| grant.is_none_or(|grant| grant.covers(&entry.domain)))
                    .collect::<Vec<_>>(),
            )),
            (&Method::POST, ["signatures", domain, id, "enforce"]) => reply(self.signature_change(
                grant,
                domain,
                id,
                crate::waf::signatures::Signatures::enforce,
            )),
            (&Method::DELETE, ["signatures", domain, id]) => reply(self.signature_change(
                grant,
                domain,
                id,
                crate::waf::signatures::Signatures::remove,
            )),
            (&Method::GET, ["cluster", "sync"]) => reply(self.sync_view().await),
            (&Method::POST, ["cluster", "sync", "promote"]) => reply(self.promote(true).await),
            (&Method::POST, ["cluster", "sync", "demote"]) => reply(self.promote(false).await),
            (&Method::POST, ["cluster", "sync", "held"]) => match json_body(req).await {
                Ok(accept) => reply(self.accept_held(accept).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["cluster", "sync", "held"]) => reply(self.discard_held().await),
            (&Method::GET, ["cluster", "preview"]) => {
                let node = query_param(req.uri(), "node").unwrap_or_default();
                reply(self.sync_preview(&node))
            }
            (&Method::GET, ["xdp", "captures"]) => reply(self.capture_view().await),
            (&Method::POST, ["xdp", "captures"]) => match json_body(req).await {
                Ok(request) => reply(self.start_capture(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["xdp", "captures", name]) => match self.capture_file(name).await {
                Ok(bytes) => download(bytes, "application/vnd.tcpdump.pcap", name),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["xdp", "captures", name]) => reply(self.delete_capture(name).await),
            (&Method::GET, ["xdp", "firewall"]) => reply(self.firewall_view().await),
            (&Method::PUT, ["xdp", "firewall"]) => match json_body(req).await {
                Ok(update) => reply(self.update_firewall(update, peer.ip()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["xdp", "firewall", "confirm"]) => reply(self.confirm_firewall().await),
            (&Method::PUT, ["xdp", "protocols"]) => match json_body(req).await {
                Ok(update) => reply(self.update_protocols(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn import_openapi(
        &self,
        name: &str,
        document: &serde_json::Value,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(name)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        let bytes = serde_json::to_vec(document).map_err(Refusal::internal)?;
        let endpoints =
            tokio::task::spawn_blocking(move || crate::apiguard::openapi::import(&bytes))
                .await
                .map_err(Refusal::internal)?
                .map_err(Refusal::unprocessable)?;
        let count = endpoints.len();
        let name = name.to_owned();
        self.edit_config_noted(
            Some(format!("Imported {count} API operations for {name}")),
            move |config| {
                let index = find_domain_index(config, &name)?;
                config.domains[index].waf.api.endpoints = endpoints;
                Ok(())
            },
        )
        .await?;
        Ok(json!({ "endpoints": count }))
    }

    /// Makes a key, stores only its digest, and shows it this once.
    async fn create_api_key(
        &self,
        name: &str,
        request: ApiKeyRequest,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(name)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        let label = request.name.trim().to_owned();
        if label.is_empty() || label.len() > 64 {
            return Err(Refusal::unprocessable(
                "a key needs a name of 1 to 64 characters",
            ));
        }
        let mut raw = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
            .map_err(|_| Refusal::internal("no randomness"))?;
        let key = format!(
            "dk_{}",
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
        );
        let entry = crate::config::ApiKeyEntry {
            name: label.clone(),
            sha256: crate::cluster::sha256_hex(key.as_bytes()),
        };
        let domain = name.to_owned();
        self.edit_config_noted(
            Some(format!("Created API key {label} for {domain}")),
            move |config| {
                let index = find_domain_index(config, &domain)?;
                let auth = &mut config.domains[index].waf.api.auth;
                match auth {
                    Some(crate::config::ApiAuth::ApiKey { keys, .. }) => {
                        keys.retain(|existing| existing.name != entry.name);
                        keys.push(entry);
                    }
                    _ => {
                        *auth = Some(crate::config::ApiAuth::ApiKey {
                            header: "x-api-key".to_string(),
                            keys: vec![entry],
                        });
                    }
                }
                Ok(())
            },
        )
        .await?;
        Ok(json!({ "name": label, "key": key }))
    }

    fn signature_change(
        &self,
        grant: Option<&TokenGrant>,
        domain: &str,
        id: &str,
        change: fn(&crate::waf::signatures::Signatures, &str, &str) -> bool,
    ) -> Result<serde_json::Value, Refusal> {
        if grant.is_some_and(|grant| !grant.covers(domain)) {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "this token does not cover the domain",
            ));
        }
        if !change(crate::waf::signatures::global(), domain, id) {
            return Err(Refusal::not_found("no such signature"));
        }
        self.activity.record(
            super::activity::ActivityKind::Config,
            format!("Changed attack signature {id} of {domain}"),
            Vec::new(),
        );
        Ok(serde_json::json!({ "domain": domain, "id": id }))
    }
}
