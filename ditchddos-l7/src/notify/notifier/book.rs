use super::{
    Book, ClusterIncident, HISTORY_KEPT, MIN_STALE_SECS, Member, Outgoing, REPORT_EVERY_SECS,
    Tracked,
};
use crate::config::{DitchConfig, NotificationsConfig};
use crate::i18n::Locale;
use crate::notify::detect::{
    IncidentKind, NETWORKS_LISTED, Rates, TOP_LISTED, TopLists, Totals, layer_of,
};
use crate::notify::discord::{Discord, Message, MessageSlot};
use crate::notify::reports::{AttackReport, Timeline, merge_clients};
use crate::notify::topk::{Hitter, merge};
use crate::notify::{Channels, NodeReport};
use std::collections::{BTreeSet, HashMap};

pub(super) fn export_incident(view: &ClusterIncident, started: bool) {
    let mut fields = serde_json::Map::new();
    fields.insert("id".into(), serde_json::Value::from(view.id));
    fields.insert(
        "layer".into(),
        serde_json::Value::String(view.layer.clone()),
    );
    fields.insert("nodes".into(), serde_json::json!(view.nodes));
    fields.insert("threshold".into(), serde_json::Value::from(view.threshold));
    if let Ok(peak) = serde_json::to_value(view.peak) {
        fields.insert("peak".into(), peak);
    }
    if let Ok(totals) = serde_json::to_value(view.totals) {
        fields.insert("totals".into(), totals);
    }
    let what = view.domain.as_deref().unwrap_or("the node");
    crate::export::emit(
        crate::config::ExportEventKind::Incident,
        if started {
            crate::config::ExportSeverity::Warning
        } else {
            crate::config::ExportSeverity::Notice
        },
        view.domain.as_deref(),
        if started {
            format!("Attack on {what} started")
        } else {
            format!("Attack on {what} ended")
        },
        fields,
    );
}

impl Tracked {
    pub(super) fn report(&self) -> AttackReport {
        let (resolution_secs, timeline) = self.timeline.render();
        AttackReport {
            id: self.report_id.clone(),
            incident: self.view.clone(),
            resolution_secs,
            timeline,
            clients: merge_clients(
                self.members
                    .values()
                    .map(|member| member.incident.clients.as_slice()),
            ),
            enriched: false,
            interrupted: false,
        }
    }

    pub(super) fn refresh(&mut self, now: u64, stale_after: u64) -> bool {
        let active: Vec<&Member> = self
            .members
            .values()
            .filter(|member| {
                member.incident.ended_at.is_none()
                    && now.saturating_sub(member.seen_at) <= stale_after
            })
            .collect();
        let view = &mut self.view;
        view.current = active.iter().fold(Rates::default(), |sum, member| {
            sum.sum(member.incident.current)
        });
        view.peak = self
            .members
            .values()
            .fold(view.peak.max(view.current), |peak, member| {
                peak.max(member.incident.peak)
            });
        view.totals = self
            .members
            .values()
            .fold(Totals::default(), |sum, member| {
                sum.sum(member.incident.totals)
            });
        view.threshold = self
            .members
            .values()
            .map(|member| member.incident.threshold)
            .max()
            .unwrap_or_default();
        view.started_at = self
            .members
            .values()
            .map(|member| member.incident.started_at)
            .min()
            .unwrap_or(view.started_at);
        view.strained |= self.members.values().any(|member| member.incident.strained);
        for network in self
            .members
            .values()
            .flat_map(|member| &member.incident.networks)
        {
            if view.networks.len() < NETWORKS_LISTED && !view.networks.contains(network) {
                view.networks.push(network.clone());
            }
        }
        let nodes: BTreeSet<&str> = self.members.keys().map(|(node, _)| node.as_str()).collect();
        view.nodes = nodes.into_iter().map(str::to_owned).collect();

        let pick = |list: fn(&TopLists) -> &Vec<Hitter>| {
            let lists: Vec<&[Hitter]> = self
                .members
                .values()
                .map(|member| list(&member.incident.top).as_slice())
                .collect();
            merge(&lists, TOP_LISTED)
        };
        view.top = TopLists {
            ips: pick(|top| &top.ips),
            countries: pick(|top| &top.countries),
            asns: pick(|top| &top.asns),
            rules: pick(|top| &top.rules),
            ja4: pick(|top| &top.ja4),
            paths: pick(|top| &top.paths),
            presets: pick(|top| &top.presets),
        };
        view.layer = match (view.kind, view.top.rules.first(), view.top.presets.first()) {
            (IncidentKind::L3, _, Some(preset)) => format!("XDP: {}", preset.key),
            (IncidentKind::L7, Some(rule), _)
                if (view.totals.blocked + view.totals.challenged).saturating_mul(10)
                    >= view.totals.requests =>
            {
                layer_of(&rule.key).to_string()
            }
            _ => self
                .members
                .values()
                .max_by_key(|member| member.incident.totals.requests)
                .map_or_else(String::new, |member| member.incident.layer.clone()),
        };

        for (key, member) in &self.members {
            self.timeline.add(key, &member.incident.timeline);
        }
        if !active.is_empty() {
            return false;
        }
        let view = &mut self.view;
        view.current = Rates::default();
        view.ended_at = Some(
            self.members
                .values()
                .map(|member| member.incident.ended_at.unwrap_or(member.seen_at))
                .max()
                .unwrap_or(now),
        );
        true
    }
}

pub(super) fn report_id(started_at: u64) -> String {
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    format!("{started_at}-{:08x}", u32::from_be_bytes(random))
}

impl Book {
    /// The reports of attacks that ended, and of open ones not written for a while.
    pub(super) fn due_reports(&mut self, now: u64) -> Vec<AttackReport> {
        let mut due = std::mem::take(&mut self.finished_reports);
        for tracked in &mut self.open {
            if now.saturating_sub(tracked.saved_at) >= REPORT_EVERY_SECS {
                tracked.saved_at = now;
                due.push(tracked.report());
            }
        }
        due
    }

    pub(super) fn track_incidents(
        &mut self,
        config: &DitchConfig,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
        channels: &Channels,
    ) -> Vec<Outgoing> {
        let detection = &config.notifications.attack_detection;
        let stale_after = u64::from(detection.end_after_secs).max(MIN_STALE_SECS);
        let mut started = Vec::new();

        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for incident in &report.incidents {
                let key = (node.clone(), incident.id.clone());
                if let Some(tracked) = self
                    .open
                    .iter_mut()
                    .find(|tracked| tracked.members.contains_key(&key))
                {
                    tracked.members.insert(
                        key,
                        Member {
                            incident: incident.clone(),
                            seen_at: now,
                        },
                    );
                    continue;
                }
                // One that began and ended unseen happened while this panel was down. One that
                // shows no requests yet is left until it does, so a node that has just restarted
                // cannot announce a flood of nothing.
                if incident.ended_at.is_some()
                    || (incident.kind == IncidentKind::L7 && incident.current.rps == 0)
                {
                    continue;
                }
                let member = Member {
                    incident: incident.clone(),
                    seen_at: now,
                };
                if let Some(tracked) = self.open.iter_mut().find(|tracked| {
                    tracked.view.kind == incident.kind && tracked.view.domain == incident.domain
                }) {
                    tracked.members.insert(key, member);
                    continue;
                }
                self.sequence += 1;
                started.push(self.open.len());
                self.open.push(Tracked {
                    view: ClusterIncident {
                        id: self.sequence,
                        kind: incident.kind,
                        domain: incident.domain.clone(),
                        nodes: Vec::new(),
                        layer: incident.layer.clone(),
                        started_at: incident.started_at,
                        ended_at: None,
                        threshold: incident.threshold,
                        trigger: incident.trigger,
                        stopped_pct: incident.stopped_pct,
                        strained: incident.strained,
                        networks: incident.networks.clone(),
                        current: Rates::default(),
                        peak: Rates::default(),
                        totals: Totals::default(),
                        top: TopLists::default(),
                    },
                    members: HashMap::from([(key, member)]),
                    messages: Vec::new(),
                    last_update: now,
                    report_id: report_id(incident.started_at),
                    timeline: Timeline::default(),
                    saved_at: 0,
                });
            }
        }

        let notifications = &config.notifications;
        let mut outgoing = Vec::new();
        let mut index = 0;
        while index < self.open.len() {
            let tracked = &mut self.open[index];
            let ended = tracked.refresh(now, stale_after);
            if started.contains(&index) {
                let event = tracked.view.event();
                let domain = tracked.view.domain.clone();
                for hook in notifications
                    .discord
                    .iter()
                    .filter(|hook| hook.wants(event, domain.as_deref()))
                {
                    let message = tracked
                        .view
                        .start_message(notifications.locale_of(hook.language.as_deref()));
                    if let Some(slot) = channels.discord.post(hook, &message) {
                        tracked.messages.push((hook.name.clone(), slot));
                    }
                }
                let view = &tracked.view;
                channels.send_unedited(notifications, event, domain.as_deref(), &|l| {
                    view.start_message(l)
                });
                export_incident(view, true);
            } else if ended {
                let view = &tracked.view;
                export_incident(view, false);
                edit_all(&channels.discord, notifications, &tracked.messages, &|l| {
                    view.ended_message(l)
                });
            } else if now.saturating_sub(tracked.last_update)
                >= u64::from(detection.update_every_secs)
            {
                tracked.last_update = now;
                let view = &tracked.view;
                edit_all(&channels.discord, notifications, &tracked.messages, &|l| {
                    view.update_message(now, l)
                });
            }

            if ended {
                let tracked = self.open.remove(index);
                self.finished_reports.push(tracked.report());
                started.retain(|other| *other != index);
                for other in &mut started {
                    if *other > index {
                        *other -= 1;
                    }
                }
                let view = tracked.view.clone();
                outgoing.push(Outgoing {
                    event: view.event(),
                    domain: view.domain.clone(),
                    message: Box::new(move |l| view.summary_message(l)),
                });
                self.history.push_back(tracked.view);
                while self.history.len() > HISTORY_KEPT {
                    self.history.pop_front();
                }
            } else {
                index += 1;
            }
        }
        outgoing
    }
}

pub(super) fn edit_all(
    discord: &Discord,
    notifications: &NotificationsConfig,
    messages: &[(String, MessageSlot)],
    message: &dyn Fn(&Locale) -> Message,
) {
    for (name, slot) in messages {
        if let Some(hook) = notifications.discord.iter().find(|hook| hook.name == *name) {
            discord.edit(
                hook,
                slot,
                &message(notifications.locale_of(hook.language.as_deref())),
            );
        }
    }
}
