use super::Panel;
use super::api::json_body;
use super::tokens::TokenGrant;
use crate::config::DomainConfig;
use crate::edge::{PreflightPreview, check_domain, preview_preflight};
use crate::proxy::DomainUpstreams;
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;

const MAX_JA4_ENTRIES: usize = 1000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviewRequest {
    origin: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    request_headers: String,
    #[serde(default)]
    private_network: bool,
}

fn default_method() -> String {
    "GET".to_owned()
}

fn default_path() -> String {
    "/".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EdgeCheck {
    domain: DomainConfig,
    #[serde(default)]
    preview: Option<PreviewRequest>,
}

#[derive(Debug, Serialize)]
pub(super) struct EdgeReport {
    errors: Vec<String>,
    preview: Option<PreflightPreview>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ja4Update {
    fingerprints: Vec<String>,
}

/// A full JA4 (`a_b_c`) or its TLS stack (`b_c`), where `b` and `c` are 12 hex digits.
pub(super) fn check_ja4_entries(entries: &[String], field: &str) -> Result<(), Refusal> {
    if entries.len() > MAX_JA4_ENTRIES {
        return Err(Refusal::unprocessable(format!(
            "{field} holds at most {MAX_JA4_ENTRIES} entries"
        )));
    }
    let hex12 = |part: &str| part.len() == 12 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    for entry in entries {
        let parts: Vec<&str> = entry.trim().split('_').collect();
        let valid = match parts.as_slice() {
            [b, c] => hex12(b) && hex12(c),
            [a, b, c] => {
                !a.is_empty()
                    && a.len() <= 16
                    && a.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    && hex12(b)
                    && hex12(c)
            }
            _ => false,
        };
        if !valid {
            return Err(Refusal::unprocessable(format!(
                "{field}: `{entry}` is neither a JA4 nor its `b_c` stack"
            )));
        }
    }
    Ok(())
}

impl Panel {
    /// This node first, then every worker. Each lists only domains that have had traffic.
    pub(super) async fn upstreams(&self) -> serde_json::Value {
        let local = self.context.local.as_ref().map(|local| {
            json!({
                "node": self.context.engine.load().node_id,
                "domains": local.watch.upstreams.snapshot(),
                "error": null,
            })
        });
        let workers = self.context.manager.upstreams().await;
        let nodes: Vec<serde_json::Value> = local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (domains, error): (Option<Vec<DomainUpstreams>>, _) = match reply.result {
                    Ok(domains) => (Some(domains), None),
                    Err(error) => (None, Some(error)),
                };
                json!({ "node": reply.url, "domains": domains, "error": error })
            }))
            .collect();
        json!(nodes)
    }

    /// Checks an unsaved domain, so editors can show every error at once and preview a preflight.
    pub(super) fn check_edge(check: EdgeCheck) -> Result<EdgeReport, Refusal> {
        let errors = check_domain(&check.domain);
        let preview = match check.preview {
            Some(request) if errors.iter().all(|err| !err.starts_with("cors")) => Some(
                preview_preflight(
                    &check.domain,
                    &request.origin,
                    &request.method,
                    &request.path,
                    &request.request_headers,
                    request.private_network,
                )
                .map_err(Refusal::unprocessable)?,
            ),
            _ => None,
        };
        Ok(EdgeReport { errors, preview })
    }

    pub(super) async fn update_ja4(&self, update: Ja4Update) -> Result<serde_json::Value, Refusal> {
        let fingerprints: Vec<String> = update
            .fingerprints
            .iter()
            .map(|entry| entry.trim().to_ascii_lowercase())
            .filter(|entry| !entry.is_empty())
            .collect();
        check_ja4_entries(&fingerprints, "ja4_tool_fingerprints")?;
        self.edit_config(move |config| {
            config.ja4_tool_fingerprints = fingerprints;
            Ok(())
        })
        .await?;
        Ok(self.settings())
    }
}

impl Panel {
    pub(super) async fn edge_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::POST, ["edge", "check"]) => match json_body(req).await {
                Ok(check) => reply(Self::check_edge(check)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ja4_entries_take_either_form_and_nothing_else() {
        let ok = |entry: &str| check_ja4_entries(&[entry.to_string()], "x").is_ok();

        assert!(ok("t13d1516h2_8daaf6152771_e5627efa2ab1"));
        assert!(ok("8daaf6152771_e5627efa2ab1"));
        assert!(!ok("8daaf6152771"));
        assert!(!ok("t13d1516h2_8daaf615277_e5627efa2ab1"));
        assert!(!ok("t13d1516h2_8daaf6152771_e5627efa2ab1_x"));
        assert!(!ok("<script>_8daaf6152771_e5627efa2ab1"));
    }
}
