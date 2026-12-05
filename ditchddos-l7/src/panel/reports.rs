use super::Panel;
use super::api::json_body;
use super::tokens::TokenGrant;
use crate::notify::{AttackReport, ClientTally, Hitter, ReportSummary};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;

const SHARES_LISTED: usize = 12;

#[derive(Debug, Serialize)]
pub(super) struct ReportsView {
    reports: Vec<ReportSummary>,
    retention_days: u32,
    ipinfo_token_set: bool,
}

/// Left out, the token stays; empty, it is removed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReportSettings {
    retention_days: u32,
    #[serde(default)]
    ipinfo_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Share {
    key: String,
    label: Option<String>,
    count: u64,
    stopped: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct ReportDetail {
    report: AttackReport,
    /// Still going on, so the timeline grows.
    live: bool,
    countries: Vec<Share>,
    networks: Vec<Share>,
    /// Packet captures on this node taken while the attack went on.
    captures: Vec<crate::xdp::capture::CaptureFile>,
}

/// Requests for L7 and dropped packets for L3, with what of them did not reach the backend.
fn weight(client: &ClientTally) -> (u64, u64) {
    let total = client.requests.saturating_add(client.dropped_packets);
    (total, total.saturating_sub(client.passed))
}

fn shares(
    clients: &[ClientTally],
    key: impl Fn(&ClientTally) -> Option<(String, Option<String>)>,
    fallback: &[Hitter],
) -> Vec<Share> {
    if clients.is_empty() {
        return fallback
            .iter()
            .map(|hitter| Share {
                key: hitter.key.clone(),
                label: None,
                count: hitter.count,
                stopped: 0,
            })
            .collect();
    }
    let mut grouped: HashMap<String, Share> = HashMap::new();
    for client in clients {
        let (key, label) = key(client).unwrap_or_else(|| ("Unknown".to_string(), None));
        let (count, stopped) = weight(client);
        let share = grouped.entry(key.clone()).or_insert(Share {
            key,
            label: None,
            count: 0,
            stopped: 0,
        });
        share.count = share.count.saturating_add(count);
        share.stopped = share.stopped.saturating_add(stopped);
        if share.label.is_none() {
            share.label = label;
        }
    }
    let mut list: Vec<Share> = grouped.into_values().collect();
    list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    list.truncate(SHARES_LISTED);
    list
}

impl Panel {
    pub(super) fn reports(&self) -> ReportsView {
        let config = self.context.engine.load();
        self.report_store.prune(
            crate::challenge::unix_now(),
            u64::from(config.reports.retention_days) * 86_400,
        );
        ReportsView {
            reports: self.report_store.list(),
            retention_days: config.reports.retention_days,
            ipinfo_token_set: config.reports.ipinfo_token.is_some(),
        }
    }

    pub(super) async fn report(&self, id: &str) -> Result<ReportDetail, Refusal> {
        let (mut report, live) = match self.notifier.live_report(id) {
            Some(report) => (report, true),
            None => (
                self.report_store
                    .get(id)
                    .ok_or_else(|| Refusal::not_found("no such report"))?,
                false,
            ),
        };
        let token = self.context.engine.load().reports.ipinfo_token.clone();
        if let Some(token) = token
            && !report.enriched
        {
            let complete = self.ipinfo.enrich(&token, &mut report.clients).await;
            if complete && !live {
                report.enriched = true;
                let store = self.report_store.clone();
                let saved = report.clone();
                let _ = tokio::task::spawn_blocking(move || store.save(&saved)).await;
            }
        }
        let top = &report.incident.top;
        let countries = shares(
            &report.clients,
            |client| client.country.clone().map(|country| (country, None)),
            &top.countries,
        );
        let networks = shares(
            &report.clients,
            |client| client.asn.clone().map(|asn| (asn, client.as_name.clone())),
            &top.asns,
        );
        let started = report.incident.started_at;
        let ended = report
            .incident
            .ended_at
            .unwrap_or_else(crate::challenge::unix_now);
        let captures = self.captures().between(started, ended);
        Ok(ReportDetail {
            report,
            live,
            countries,
            networks,
            captures,
        })
    }

    pub(super) fn delete_report(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        if self.notifier.live_report(id).is_some() {
            return Err(Refusal::new(
                http::StatusCode::CONFLICT,
                "this attack is still going on",
            ));
        }
        if !self.report_store.delete(id) {
            return Err(Refusal::not_found("no such report"));
        }
        Ok(serde_json::json!({}))
    }

    pub(super) async fn update_report_settings(
        &self,
        settings: ReportSettings,
    ) -> Result<ReportsView, Refusal> {
        self.edit_config(move |config| {
            config.reports.retention_days = settings.retention_days;
            match settings.ipinfo_token.map(|token| token.trim().to_owned()) {
                Some(token) if token.is_empty() => config.reports.ipinfo_token = None,
                Some(token) => config.reports.ipinfo_token = Some(token),
                None => {}
            }
            config.reports.validate().map_err(Refusal::unprocessable)
        })
        .await?;
        Ok(self.reports())
    }
}

impl Panel {
    pub(super) async fn reports_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["reports"]) => reply(Ok::<_, Refusal>(self.reports())),
            (&Method::PUT, ["reports", "settings"]) => match json_body(req).await {
                Ok(settings) => reply(self.update_report_settings(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["reports", id]) => reply(self.report(id).await),
            (&Method::DELETE, ["reports", id]) => reply(self.delete_report(id)),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_group_clients_and_fall_back_to_the_sampled_lists() {
        let client = |ip: &str, country: Option<&str>, requests, passed| ClientTally {
            ip: ip.to_string(),
            requests,
            passed,
            country: country.map(str::to_owned),
            ..ClientTally::default()
        };
        let clients = [
            client("1.1.1.1", Some("DE"), 100, 10),
            client("1.1.1.2", Some("DE"), 50, 0),
            client("1.1.1.3", None, 70, 70),
        ];
        let by_country = shares(&clients, |c| c.country.clone().map(|k| (k, None)), &[]);
        assert_eq!(
            by_country,
            [
                Share {
                    key: "DE".into(),
                    label: None,
                    count: 150,
                    stopped: 140
                },
                Share {
                    key: "Unknown".into(),
                    label: None,
                    count: 70,
                    stopped: 0
                },
            ]
        );

        let sampled = [Hitter {
            key: "PL".into(),
            count: 9,
        }];
        assert_eq!(shares(&[], |_| None, &sampled)[0].key, "PL");
    }
}
