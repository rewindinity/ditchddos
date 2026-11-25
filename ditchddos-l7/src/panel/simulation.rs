//! "Check protection": runs on this node, or on a worker against another node's address.

use super::Panel;
use super::activity::ActivityKind;
use crate::server::admin::Refusal;
use crate::simulation::{self, RemoteRequest, StartRequest, Status, l7::Check};
use http::{StatusCode, Uri};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PanelStart {
    #[serde(default)]
    l3: bool,
    #[serde(default)]
    checks: Vec<Check>,
    #[serde(default)]
    domain: Option<String>,
    /// A worker URL that runs the checks; this node without it.
    #[serde(default)]
    from: Option<String>,
    /// The address the worker aims at, with the domain as the host name.
    #[serde(default)]
    target: Option<IpAddr>,
    #[serde(default = "default_http")]
    http_port: u16,
    #[serde(default = "default_https")]
    https_port: u16,
}

const fn default_http() -> u16 {
    80
}

const fn default_https() -> u16 {
    443
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PanelAbort {
    #[serde(default)]
    from: Option<String>,
}

impl Panel {
    pub(super) async fn simulation_view(&self, uri: &Uri) -> Result<Status, Refusal> {
        match super::api::query_param(uri, "node") {
            Some(url) => self
                .context
                .manager
                .simulation(&url)
                .await
                .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err)),
            None => Ok(simulation::status(&self.context.engine.snapshot())),
        }
    }

    pub(super) async fn start_simulation(&self, start: PanelStart) -> Result<Status, Refusal> {
        let config = self.context.engine.snapshot();
        let what = format!(
            "{}{}",
            if start.l3 { "L3 self-test " } else { "" },
            start
                .checks
                .iter()
                .map(|check| format!("{check:?}").to_lowercase())
                .collect::<Vec<_>>()
                .join(", ")
        );
        match start.from.clone() {
            None => {
                simulation::start_local(
                    &config,
                    StartRequest {
                        l3: start.l3,
                        checks: start.checks,
                        domain: start.domain,
                    },
                )
                .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
                self.activity.record(
                    ActivityKind::Simulation,
                    format!("Protection check on this node: {what}"),
                    Vec::new(),
                );
                Ok(simulation::status(&config))
            }
            Some(url) => {
                let target = start.target.ok_or_else(|| {
                    Refusal::unprocessable("a check from a worker needs a target address")
                })?;
                let host = start
                    .domain
                    .or_else(|| config.domains.first().map(|domain| domain.domain.clone()))
                    .ok_or_else(|| Refusal::unprocessable("no domain to send as the host name"))?;
                if start.l3 {
                    return Err(Refusal::unprocessable(
                        "the L3 self-test runs on a node itself",
                    ));
                }
                let request = RemoteRequest {
                    http: SocketAddr::new(target, start.http_port),
                    https: Some(SocketAddr::new(target, start.https_port)),
                    host,
                    checks: start.checks,
                };
                self.context
                    .manager
                    .start_simulation(&url, &request)
                    .await
                    .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err))?;
                self.activity.record(
                    ActivityKind::Simulation,
                    format!("Protection check from {url} against {target}: {what}"),
                    Vec::new(),
                );
                self.context
                    .manager
                    .simulation(&url)
                    .await
                    .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err))
            }
        }
    }

    pub(super) async fn abort_simulation(&self, abort: PanelAbort) -> Result<bool, Refusal> {
        match abort.from {
            None => Ok(simulation::abort()),
            Some(url) => self
                .context
                .manager
                .abort_simulation(&url)
                .await
                .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err)),
        }
    }
}
