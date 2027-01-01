use crate::config::{NotificationEvent, Step};
use crate::defense::DefenseReport;
use crate::defense::link::LinkState;
use crate::defense::mitigation::{Mitigation, MitigationState};
use crate::notify::NodeReport;
use crate::notify::discord::{COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, escape_markdown};
use crate::notify::notifier::{Book, Outgoing, alert};
use std::collections::HashMap;

/// After a restart of the panel, only what happened this recently is still news.
const NEWS_SECS: u64 = 300;

/// What the panel last told about one node.
#[derive(Debug, Default)]
pub(in crate::notify::notifier) struct DefenseSeen {
    links: HashMap<String, LinkState>,
    changes_until: u64,
    mitigations: HashMap<String, (MitigationState, bool)>,
}

impl DefenseSeen {
    fn alerts(&mut self, node: &str, report: &DefenseReport, now: u64) -> Vec<Outgoing> {
        let node = escape_markdown(node, 100);
        let mut outgoing = Vec::new();
        for link in &report.links {
            let before = self
                .links
                .insert(link.interface.clone(), link.state)
                .unwrap_or_default();
            let (node, name) = (node.clone(), escape_markdown(&link.interface, 32));
            let (percent, mbps) = (link.percent.unwrap_or_default(), link.rx_bps / 1_000_000);
            let lost = link.rx_lost_pps;
            if link.state > before {
                let full = link.state == LinkState::Saturated;
                outgoing.push(alert(
                    NotificationEvent::LinkSaturated,
                    None,
                    if full { COLOR_ALERT } else { COLOR_WARNING },
                    full,
                    move |l| {
                        let title = if full {
                            l.trf("The link of {node} is full", &[("node", &node)])
                        } else {
                            l.trf("The link of {node} is filling up", &[("node", &node)])
                        };
                        (
                            title,
                            l.trf(
                                "Interface {name} receives {mbps} Mbit/s, {percent}% of its capacity, and loses {lost} packets a second. Filters on the server cannot free a full link; only the provider can.",
                                &[
                                    ("name", &name),
                                    ("mbps", &mbps),
                                    ("percent", &percent),
                                    ("lost", &lost),
                                ],
                            ),
                        )
                    },
                ));
            } else if link.state == LinkState::Ok && before > LinkState::Ok {
                outgoing.push(alert(
                    NotificationEvent::LinkSaturated,
                    None,
                    COLOR_RESOLVED,
                    false,
                    move |l| {
                        (
                            l.trf("The link of {node} has room again", &[("node", &node)]),
                            l.trf(
                                "Interface {name} receives {mbps} Mbit/s, {percent}% of its capacity.",
                                &[("name", &name), ("mbps", &mbps), ("percent", &percent)],
                            ),
                        )
                    },
                ));
            }
        }

        self.links
            .retain(|name, _| report.links.iter().any(|link| link.interface == *name));

        // Oldest first, as they happened. The last step of a ladder means that a person is needed.
        for change in report.changes.iter().rev() {
            if change.at <= self.changes_until
                || change.at + NEWS_SECS < now
                || change.to < change.from
                || change.to < Step::Ban
            {
                continue;
            }
            let node = node.clone();
            let enforced = change.enforced;
            let scope = change
                .domain
                .as_deref()
                .map(|domain| escape_markdown(domain, 200));
            let step = change.to;
            outgoing.push(alert(
                NotificationEvent::Escalation,
                change.domain.clone(),
                COLOR_ALERT,
                true,
                move |l| {
                    let title = match &scope {
                        Some(domain) => l.trf(
                            "The attack on {domain} is still getting through",
                            &[("domain", domain)],
                        ),
                        None => l.trf(
                            "The attack on {node} is still getting through",
                            &[("node", &node)],
                        ),
                    };
                    let step = match step {
                        Step::Upstream => l.tr("asking the provider"),
                        _ => l.tr("quicker bans"),
                    };
                    let text = if enforced {
                        l.trf(
                            "{node} moved to its next step: {step}. Please have a look.",
                            &[("node", &node), ("step", &step)],
                        )
                    } else {
                        l.trf(
                            "The next step on {node} would be: {step}. Escalation only observes, so nothing changed. Please have a look.",
                            &[("node", &node), ("step", &step)],
                        )
                    };
                    (title, text)
                },
            ));
        }
        self.changes_until = report
            .changes
            .iter()
            .map(|change| change.at)
            .max()
            .unwrap_or(0)
            .max(self.changes_until);

        for entry in report.mitigations.iter().rev() {
            let seen = (entry.state, entry.error.is_some());
            let before = self.mitigations.insert(entry.id.clone(), seen);
            if before == Some(seen) || (before.is_none() && entry.created_at + NEWS_SECS < now) {
                continue;
            }
            outgoing.extend(told(&node, entry, before.map(|(state, _)| state)));
        }
        self.mitigations
            .retain(|id, _| report.mitigations.iter().any(|entry| entry.id == *id));
        outgoing
    }
}

fn told(node: &str, entry: &Mitigation, before: Option<MitigationState>) -> Option<Outgoing> {
    use MitigationState as S;
    // What an operator just did needs no message; how it went does.
    let (color, mention) = match entry.state {
        S::Suggested => (COLOR_ALERT, true),
        S::Active if entry.automatic => (COLOR_WARNING, true),
        S::Failed => (COLOR_ALERT, true),
        S::Stopping if entry.error.is_some() => (COLOR_ALERT, true),
        S::Ended if before.is_some_and(|state| state != S::Suggested) => (COLOR_RESOLVED, false),
        _ => return None,
    };
    let node = node.to_owned();
    let target = entry.target.to_string();
    let state = entry.state;
    let how = match entry.rule {
        Some(rule) => format!("FlowSpec, {}", rule.matches),
        None => match &entry.via {
            Some(via) => escape_markdown(via, 64),
            None => "RTBH".to_owned(),
        },
    };
    let minutes = entry.ttl_secs.div_ceil(60);
    let error = escape_markdown(entry.error.as_deref().unwrap_or_default(), 300);
    Some(alert(
        NotificationEvent::UpstreamMitigation,
        None,
        color,
        mention,
        move |l| {
            let args: [(&str, &dyn std::fmt::Display); 5] = [
                ("node", &node),
                ("target", &target),
                ("how", &how),
                ("minutes", &minutes),
                ("error", &error),
            ];
            match state {
                S::Suggested => (
                    l.tr("The provider's help is suggested").to_owned(),
                    l.trf(
                        "{node} suggests filtering {target} at the provider ({how}). Approve or reject it on the panel's Attack response page.",
                        &args,
                    ),
                ),
                S::Active => (
                    l.trf("The provider was asked to filter {target}", &args),
                    l.trf(
                        "Asked by {node} ({how}), for {minutes} minutes. It ends by itself.",
                        &args,
                    ),
                ),
                S::Ended => (
                    l.trf("Filtering of {target} at the provider ended", &args),
                    l.trf("Started by {node} ({how}).", &args),
                ),
                S::Stopping => (
                    l.trf("Filtering of {target} at the provider cannot be stopped", &args),
                    l.trf(
                        "{node} keeps trying ({how}): {error}. Until it succeeds the provider may still drop this traffic.",
                        &args,
                    ),
                ),
                _ => (
                    l.trf("The provider did not take the request for {target}", &args),
                    l.trf("Sent by {node} ({how}): {error}", &args),
                ),
            }
        },
    ))
}

impl Book {
    pub(in crate::notify::notifier) fn defense_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut outgoing = Vec::new();
        for (node, report) in reports {
            let Ok(NodeReport {
                defense: Some(defense),
                node_id,
                ..
            }) = report
            else {
                continue;
            };
            outgoing.extend(
                self.defense_seen
                    .entry(node.clone())
                    .or_default()
                    .alerts(node_id, defense, now),
            );
            self.defense
                .insert(node.clone(), (now, node_id.clone(), (**defense).clone()));
        }
        let known = |node: &String| reports.iter().any(|(name, _)| name == node);
        self.defense.retain(|node, _| known(node));
        self.defense_seen.retain(|node, _| known(node));
        outgoing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defense::escalation::{Change, Reason};
    use crate::defense::link::LinkStatus;

    fn titles(outgoing: Vec<Outgoing>) -> Vec<String> {
        let l = crate::i18n::source();
        outgoing.iter().map(|out| (out.message)(l).title).collect()
    }

    #[test]
    fn each_turn_of_an_attack_is_told_once() {
        let mut seen = DefenseSeen::default();
        let mut report = DefenseReport {
            links: vec![LinkStatus {
                interface: "eth0".into(),
                state: LinkState::Saturated,
                percent: Some(99),
                ..LinkStatus::default()
            }],
            changes: vec![Change {
                at: 1000,
                domain: None,
                from: Step::Limit,
                to: Step::Upstream,
                reason: Reason::LinkSaturated,
                enforced: true,
            }],
            ..DefenseReport::default()
        };
        assert_eq!(
            titles(seen.alerts("edge", &report, 1001)),
            [
                "The link of edge is full",
                "The attack on edge is still getting through"
            ]
        );
        assert!(seen.alerts("edge", &report, 1004).is_empty());

        let mitigation = |state: &str, error: Option<&str>| -> Mitigation {
            serde_json::from_value(serde_json::json!({
                "id": "1", "method": "blackhole", "target": "198.51.100.7/32", "state": state,
                "automatic": true, "mbps": 1, "created_at": 1000, "ttl_secs": 600,
                "expires_at": 1600, "error": error,
            }))
            .expect("mitigation")
        };
        let mut tell = |entry: Mitigation| {
            report.mitigations = vec![entry];
            report.links[0].state = LinkState::Ok;
            titles(seen.alerts("edge", &report, 1010))
        };
        assert_eq!(
            tell(mitigation("suggested", None)),
            [
                "The link of edge has room again",
                "The provider's help is suggested"
            ]
        );
        assert!(tell(mitigation("starting", None)).is_empty());
        assert_eq!(
            tell(mitigation("active", None)),
            ["The provider was asked to filter 198.51.100.7/32"]
        );
        assert_eq!(
            tell(mitigation("stopping", Some("HTTP 500"))),
            ["Filtering of 198.51.100.7/32 at the provider cannot be stopped"]
        );
        assert_eq!(
            tell(mitigation("ended", None)),
            ["Filtering of 198.51.100.7/32 at the provider ended"]
        );
    }

    #[test]
    fn a_restarted_panel_does_not_repeat_old_news() {
        let report = DefenseReport {
            changes: vec![Change {
                at: 1000,
                domain: Some("a.example".into()),
                from: Step::Challenge,
                to: Step::Ban,
                reason: Reason::StillGettingThrough,
                enforced: true,
            }],
            ..DefenseReport::default()
        };
        assert_eq!(
            DefenseSeen::default().alerts("edge", &report, 1100).len(),
            1
        );
        assert!(
            DefenseSeen::default()
                .alerts("edge", &report, 9000)
                .is_empty()
        );
    }
}
