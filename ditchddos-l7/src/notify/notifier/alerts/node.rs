use crate::cluster::NodeStatus;
use crate::config::{DitchConfig, NotificationEvent};
use crate::notify::NodeReport;
use crate::notify::discord::{COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, escape_markdown};
use crate::notify::notifier::messages::duration;
use crate::notify::notifier::{Book, FAILING_POLLS, Outgoing, UNREACHABLE_POLLS, alert};

impl Book {
    pub(in crate::notify::notifier) fn node_alerts(
        &mut self,
        config: &DitchConfig,
        reports: &[(String, Result<NodeReport, String>)],
        statuses: &[NodeStatus],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut outgoing = Vec::new();

        self.nodes
            .retain(|node, _| reports.iter().any(|(reported, _)| reported == node));
        for (node, report) in reports {
            let health = self.nodes.entry(node.clone()).or_default();
            let name = escape_markdown(node, 200);
            match report {
                Err(error) => {
                    health.unreachable_polls += 1;
                    health.last_error.clone_from(error);
                    if health.unreachable_polls >= UNREACHABLE_POLLS && !health.down {
                        health.down = true;
                        let polls = u64::from(health.unreachable_polls);
                        let error = escape_markdown(error, 500);
                        outgoing.push(alert(
                            NotificationEvent::NodeDown,
                            None,
                            COLOR_ALERT,
                            true,
                            move |l| {
                                (
                                l.trf("Node unreachable: {node}", &[("node", &name)]),
                                l.trn(
                                    polls,
                                    "The panel has not reached this node for {n} poll: {error}",
                                    "The panel has not reached this node for {n} polls: {error}",
                                    &[("error", &error)],
                                ),
                            )
                            },
                        ));
                    }
                    continue;
                }
                Ok(report) => {
                    health.unreachable_polls = 0;
                    if std::mem::take(&mut health.down) {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::NodeDown,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf("Node reachable again: {node}", &[("node", &name)]),
                                    l.tr("The panel reaches this node again.").to_owned(),
                                )
                            },
                        ));
                    }

                    let unenforced = report.xdp_enforced == Some(false);
                    health.xdp_polls = if unenforced { health.xdp_polls + 1 } else { 0 };
                    if health.xdp_polls >= FAILING_POLLS && !health.xdp_alerted {
                        health.xdp_alerted = true;
                        let name = name.clone();
                        if report.xdp_uncovered.is_empty() {
                            outgoing.push(alert(NotificationEvent::XdpNotEnforced, None, COLOR_ALERT, true, move |l| {
                                (
                                    l.trf("XDP is not filtering on {node}", &[("node", &name)]),
                                    l.tr("No XDP program is attached, or it no longer reads the pinned maps. L7 rejects banned clients itself until it is attached again.").to_owned(),
                                )
                            }));
                        } else {
                            // XDP filters there, so this is no outage and mentions nobody.
                            let interfaces = report.xdp_uncovered.join(", ");
                            outgoing.push(alert(NotificationEvent::XdpNotEnforced, None, COLOR_WARNING, false, move |l| {
                                (
                                    l.trf("XDP does not cover every interface on {node}", &[("node", &name)]),
                                    l.trf("XDP filters, but {interfaces} has an address and no XDP program, so L7 also checks bans for traffic arriving there. Attach XDP to it, or list it under Internal interfaces on the XDP filtering page if no outside traffic arrives on it.", &[("interfaces", &interfaces)]),
                                )
                            }));
                        }
                    } else if report.xdp_enforced == Some(true)
                        && std::mem::take(&mut health.xdp_alerted)
                    {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::XdpNotEnforced,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf("XDP filters again on {node}", &[("node", &name)]),
                                    l.tr("The XDP program drops banned addresses again.")
                                        .to_owned(),
                                )
                            },
                        ));
                    }

                    health.telemetry_polls = if report.telemetry_failing {
                        health.telemetry_polls + 1
                    } else {
                        0
                    };
                    if health.telemetry_polls >= FAILING_POLLS && !health.telemetry_alerted {
                        health.telemetry_alerted = true;
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::TelemetryDown,
                            None,
                            COLOR_WARNING,
                            true,
                            move |l| {
                                (
                                    l.trf(
                                        "Telemetry database unreachable from {node}",
                                        &[("node", &name)],
                                    ),
                                    l.tr(
                                        "Statistics are not being written; traffic is unaffected.",
                                    )
                                    .to_owned(),
                                )
                            },
                        ));
                    } else if !report.telemetry_failing
                        && std::mem::take(&mut health.telemetry_alerted)
                    {
                        let name = name.clone();
                        outgoing.push(alert(
                            NotificationEvent::TelemetryDown,
                            None,
                            COLOR_RESOLVED,
                            false,
                            move |l| {
                                (
                                    l.trf(
                                        "Telemetry database reachable again from {node}",
                                        &[("node", &name)],
                                    ),
                                    l.tr("Statistics are being written again.").to_owned(),
                                )
                            },
                        ));
                    }
                }
            }
        }

        outgoing.extend(self.cluster_alerts(config, statuses));

        let grace = config.cluster.sync_interval_secs.max(1).saturating_mul(3) + 30;
        for status in statuses {
            let Some(health) = self.nodes.get_mut(&status.url) else {
                continue;
            };
            let name = escape_markdown(&status.url, 200);
            if status.in_sync {
                health.out_of_sync_since = None;
                if std::mem::take(&mut health.out_of_sync) {
                    outgoing.push(alert(
                        NotificationEvent::NodeDown,
                        None,
                        COLOR_RESOLVED,
                        false,
                        move |l| {
                            (
                                l.trf("Node in sync again: {node}", &[("node", &name)]),
                                l.tr("The node runs the panel's configuration again.")
                                    .to_owned(),
                            )
                        },
                    ));
                }
                continue;
            }
            let since = *health
                .out_of_sync_since
                .get_or_insert(status.last_success_unix_secs.unwrap_or(now));
            if !health.out_of_sync && !health.down && now.saturating_sub(since) >= grace {
                health.out_of_sync = true;
                let reason = status
                    .error
                    .clone()
                    .unwrap_or_else(|| status.warnings.join("; "));
                let lasted = duration(now.saturating_sub(since));
                let reason = escape_markdown(&reason, 500);
                outgoing.push(alert(NotificationEvent::NodeDown, None, COLOR_WARNING, true, move |l| {
                    (
                        l.trf("Node out of sync: {node}", &[("node", &name)]),
                        l.trf(
                            "The node has not taken the panel's configuration for {duration}: {reason}",
                            &[("duration", &lasted), ("reason", &reason)],
                        ),
                    )
                }));
            }
        }
        outgoing
    }

    /// What a node needs from its operator although it syncs: a held push, another release, a
    /// cluster certificate the panel cannot renew. Each is told once, and again once resolved.
    fn cluster_alerts(&mut self, config: &DitchConfig, statuses: &[NodeStatus]) -> Vec<Outgoing> {
        let ours = env!("CARGO_PKG_VERSION");
        let mut outgoing = Vec::new();
        for status in statuses.iter().filter(|status| status.reachable) {
            let Some(health) = self.nodes.get_mut(&status.url) else {
                continue;
            };
            let label = config
                .cluster
                .peers
                .get(&status.url)
                .and_then(|peer| peer.name.clone())
                .unwrap_or_else(|| status.url.clone());
            let name = escape_markdown(&label, 200);

            let held: Vec<String> = status
                .scopes
                .iter()
                .filter(|scope| scope.state == "held")
                .map(|scope| scope.scope.to_string())
                .collect();
            if !held.is_empty() && !health.held_alerted {
                health.held_alerted = true;
                let (name, scopes) = (name.clone(), held.join(", "));
                outgoing.push(alert(NotificationEvent::ClusterSync, None, COLOR_WARNING, true, move |l| {
                    (
                        l.trf("A push waits for review on {node}", &[("node", &name)]),
                        l.trf(
                            "Someone changed {scopes} on that node since the last push, so the new settings wait there. Take or discard them on its Clusters page.",
                            &[("scopes", &scopes)],
                        ),
                    )
                }));
            } else if held.is_empty() && std::mem::take(&mut health.held_alerted) {
                let name = name.clone();
                outgoing.push(alert(
                    NotificationEvent::ClusterSync,
                    None,
                    COLOR_RESOLVED,
                    false,
                    move |l| {
                        (
                            l.trf("No push waits on {node} any more", &[("node", &name)]),
                            l.tr("The node takes this panel's settings again.")
                                .to_owned(),
                        )
                    },
                ));
            }

            let theirs = status
                .version
                .clone()
                .unwrap_or_else(|| "0.0.4".to_string());
            if theirs != ours && health.version_alerted.as_deref() != Some(theirs.as_str()) {
                health.version_alerted = Some(theirs.clone());
                let name = name.clone();
                outgoing.push(alert(NotificationEvent::ClusterSync, None, COLOR_WARNING, false, move |l| {
                    (
                        l.trf("{node} runs another release", &[("node", &name)]),
                        l.trf(
                            "The node runs {theirs} and this panel {ours}. Update both to the same release.",
                            &[("theirs", &theirs), ("ours", &ours)],
                        ),
                    )
                }));
            } else if theirs == ours {
                health.version_alerted = None;
            }

            let tls = status
                .warnings
                .iter()
                .find(|warning| warning.starts_with("tls: "))
                .map(|warning| warning.trim_start_matches("tls: ").to_owned());
            match tls {
                Some(reason) if !health.tls_alerted => {
                    health.tls_alerted = true;
                    let (name, reason) = (name.clone(), escape_markdown(&reason, 500));
                    outgoing.push(alert(
                        NotificationEvent::ClusterSync,
                        None,
                        COLOR_ALERT,
                        true,
                        move |l| {
                            (
                                l.trf(
                                    "Cluster certificate of {node} ends soon",
                                    &[("node", &name)],
                                ),
                                reason.clone(),
                            )
                        },
                    ));
                }
                None => health.tls_alerted = false,
                Some(_) => {}
            }
        }
        outgoing
    }
}
