use crate::config::NotificationEvent;
use crate::notify::NodeReport;
use crate::notify::discord::{COLOR_RESOLVED, COLOR_WARNING, escape_markdown};
use crate::notify::notifier::messages::nodes_line;
use crate::notify::notifier::{AttackSeen, Book, HISTORY_KEPT, Outgoing, UnderAttackEvent, alert};
use crate::under_attack::Source;
use std::collections::{BTreeMap, BTreeSet};

impl Book {
    /// Once per domain for the whole cluster: on when the first node reports it, off when the last
    /// one stops. A node that did not answer keeps its last word.
    pub(in crate::notify::notifier) fn under_attack_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let answered: BTreeSet<&String> = reports
            .iter()
            .filter(|(_, report)| report.is_ok())
            .map(|(node, _)| node)
            .collect();
        let mut now_active: BTreeMap<String, AttackSeen> = BTreeMap::new();
        for (domain, seen) in &self.under_attack {
            for node in seen.nodes.iter().filter(|node| !answered.contains(node)) {
                now_active
                    .entry(domain.clone())
                    .or_insert_with(|| AttackSeen {
                        nodes: BTreeSet::new(),
                        source: seen.source,
                        incident: seen.incident.clone(),
                    })
                    .nodes
                    .insert(node.clone());
            }
        }
        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for active in &report.under_attack {
                now_active
                    .entry(active.domain.clone())
                    .or_insert_with(|| AttackSeen {
                        nodes: BTreeSet::new(),
                        source: active.source,
                        incident: active.incident.clone(),
                    })
                    .nodes
                    .insert(node.clone());
            }
        }

        let mut outgoing = Vec::new();
        let mut record = |domain: &str, on, seen: &AttackSeen| {
            if self.under_attack_history.len() >= HISTORY_KEPT {
                self.under_attack_history.pop_front();
            }
            let event = UnderAttackEvent {
                domain: domain.to_owned(),
                on,
                at: now,
                source: seen.source,
                incident: seen.incident.clone(),
                nodes: seen.nodes.iter().cloned().collect(),
            };
            let mut fields = serde_json::Map::new();
            if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(&event) {
                fields = map;
            }
            crate::export::emit(
                crate::config::ExportEventKind::UnderAttack,
                if on {
                    crate::config::ExportSeverity::Warning
                } else {
                    crate::config::ExportSeverity::Notice
                },
                Some(domain),
                format!(
                    "Under Attack mode {} on {domain}",
                    if on { "on" } else { "off" }
                ),
                fields,
            );
            self.under_attack_history.push_back(event);
        };
        for (domain, seen) in &now_active {
            if self.under_attack.contains_key(domain) {
                continue;
            }
            record(domain, true, seen);
            let name = escape_markdown(domain, 200);
            let source = seen.source;
            let incident = seen
                .incident
                .as_deref()
                .map(|incident| escape_markdown(incident, 80));
            let nodes = nodes_line(&seen.nodes.iter().cloned().collect::<Vec<_>>());
            outgoing.push(alert(
                NotificationEvent::UnderAttackOn,
                Some(domain.clone()),
                COLOR_WARNING,
                false,
                move |l| {
                    let trigger = match (source, &incident) {
                        (Source::Manual, _) => l.tr("switched on by hand").to_owned(),
                        (Source::Auto, Some(incident)) => {
                            l.trf("switched on by incident {incident}", &[("incident", incident)])
                        }
                        (Source::Auto, None) => l.tr("switched on automatically").to_owned(),
                    };
                    (
                        l.trf("Under Attack mode on: {domain}", &[("domain", &name)]),
                        l.trf(
                            "**{domain}** challenges every visitor without a clearance, {trigger}, on {nodes}.",
                            &[("domain", &name), ("trigger", &trigger), ("nodes", &nodes)],
                        ),
                    )
                },
            ));
        }
        for (domain, seen) in &self.under_attack {
            if !now_active.contains_key(domain) {
                record(domain, false, seen);
                let name = escape_markdown(domain, 200);
                outgoing.push(alert(
                    NotificationEvent::UnderAttackOff,
                    Some(domain.clone()),
                    COLOR_RESOLVED,
                    false,
                    move |l| {
                        (
                            l.trf("Under Attack mode off: {domain}", &[("domain", &name)]),
                            l.trf(
                                "**{domain}** is back to its usual protection on every node.",
                                &[("domain", &name)],
                            ),
                        )
                    },
                ));
            }
        }
        self.under_attack = now_active;
        outgoing
    }
}
