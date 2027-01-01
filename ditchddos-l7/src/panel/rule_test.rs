//! What the filters would do with a request the administrator describes.

use super::tokens::TokenGrant;
use super::{LocalNode, Panel};
use crate::config::{ApiAccess, ApiArea, DitchConfig};
use crate::rule_test::{self, Action, Query, Report, Step};
use crate::server::admin::Refusal;
use crate::xdp::probe;
use http::StatusCode;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// A long series keeps a core busy, so one runs at a time.
static RUNNING: Semaphore = Semaphore::const_new(1);

impl Panel {
    pub(super) async fn test_rules(
        &self,
        query: Query,
        grant: Option<&TokenGrant>,
    ) -> Result<Report, Refusal> {
        let (_, uri, _) = rule_test::parse(&query).map_err(Refusal::unprocessable)?;
        let config = self
            .context
            .under_attack
            .derive(&self.context.engine.snapshot());
        if let Some(grant) = grant.filter(|grant| grant.is_limited()) {
            let host = uri.host().unwrap_or_default();
            // As if it did not exist, whether it does or not.
            if !config
                .find_domain(host)
                .is_some_and(|domain| grant.covers(&domain.domain))
            {
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "this account or token does not cover that domain",
                ));
            }
        }
        let Ok(_running) = RUNNING.try_acquire() else {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "another rule test is running",
            ));
        };
        // Bans and the packet filter belong to the node and not to a domain.
        let sees_node = grant.is_none_or(|grant| {
            !grant.is_limited() && grant.token.allows(ApiArea::Bans, ApiAccess::Read)
        });
        let local = self.context.local.clone().filter(|_| sees_node);
        let manual_bans = self.context.manual_bans.clone();
        let ip_sets = self.context.ip_sets.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut report = runtime.block_on(rule_test::run(&query, &config, ip_sets))?;
            let mut before = Vec::new();
            if sees_node {
                let now = crate::challenge::unix_now();
                let manual = manual_bans.blocks(report.client_ip, &config.node_id, now);
                before.push(ban(manual, local.as_ref(), report.client_ip));
            }
            if let Some(step) = local
                .as_ref()
                .and_then(|local| packet(local, &config, &query, uri.scheme_str() == Some("https")))
            {
                before.push(step);
            }
            report.put_first(before);
            Ok(report)
        })
        .await
        .map_err(|err| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .map_err(|why: String| Refusal::unprocessable(why))
    }
}

fn ban(manual: bool, local: Option<&LocalNode>, client: IpAddr) -> Step {
    let mut step = Step::new("ban", Action::Pass);
    if manual {
        step.action = Action::Drop;
        step.rule = Some("ban:manual".to_string());
        return step;
    }
    let Some(local) = local else {
        return step;
    };
    let live = match &local.maps {
        Some(maps) => maps.live_ban(client),
        None => local
            .xdp
            .bans(usize::MAX)
            .bans
            .iter()
            .find(|ban| ban.ip == client)
            .map(|ban| ban.preset),
    };
    if let Some(preset) = live {
        step.action = Action::Drop;
        step.rule = Some(preset.ban_rule_id().to_string());
    }
    step
}

/// Asks the attached XDP program itself, or `None` without one.
fn packet(
    local: &LocalNode,
    config: &Arc<DitchConfig>,
    query: &Query,
    encrypted: bool,
) -> Option<Step> {
    let pin_dir = &config.xdp.bpf_pin_dir;
    if !local.xdp_active || !probe::available(pin_dir) {
        return None;
    }
    let listeners = &config.listeners;
    let bind = if encrypted {
        &listeners.https_bind
    } else {
        &listeners.http_bind
    };
    let port = bind
        .parse::<SocketAddr>()
        .map_or(if encrypted { 443 } else { 80 }, |bind| bind.port());
    let source = query.client_ip.to_canonical();
    let own: Vec<IpAddr> = crate::bans::local_addresses()
        .into_iter()
        .map(|address| address.to_canonical())
        .filter(|address| address.is_ipv4() == source.is_ipv4() && !address.is_loopback())
        .collect();
    let target = own
        .iter()
        .find(|address| crate::net::is_public(**address))
        .or_else(|| own.first())?;
    let answer = probe::connect(
        pin_dir,
        SocketAddr::new(source, 40_000),
        SocketAddr::new(*target, port),
    );
    let mut step = Step::new("packet", Action::Pass);
    match answer {
        Ok(Some(answer)) => {
            step.action = match answer.verdict {
                "drop" | "aborted" => Action::Drop,
                // The SYN proxy answers with a cookie, which any real client returns.
                "tx" => Action::Challenge,
                _ => Action::Pass,
            };
            step.solved = answer.verdict == "tx";
            step.detail = Some(answer.counter);
        }
        Ok(None) => return None,
        Err(err) => {
            tracing::debug!(%err, "The rule test could not ask the XDP program");
            return None;
        }
    }
    Some(step)
}
