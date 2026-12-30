use super::{ClusterIncident, MAX_KEY_CHARS};
use crate::config::NotificationEvent;
use crate::i18n::Locale;
use crate::notify::detect::{IncidentKind, Rates, TOP_LISTED, Trigger};
use crate::notify::discord::{
    COLOR_ALERT, COLOR_RESOLVED, MAX_FIELD_CHARS, Message, escape_markdown,
};
use crate::notify::topk::Hitter;
use std::fmt::Write as _;

pub(super) fn thousands(value: u64) -> String {
    crate::i18n::grouped(value)
}

pub(super) fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
    }
}

pub(super) fn hitters(list: &[Hitter]) -> String {
    let mut lines = String::new();
    for hitter in list.iter().take(TOP_LISTED) {
        let _ = writeln!(
            lines,
            "{} — {}",
            escape_markdown(&hitter.key, MAX_KEY_CHARS),
            thousands(hitter.count)
        );
    }
    lines.chars().take(MAX_FIELD_CHARS).collect()
}

pub(super) fn nodes_line(nodes: &[String]) -> String {
    nodes
        .iter()
        .map(|node| escape_markdown(node, 80))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The detector names a layer in English; the panel and alerts show it in their language.
pub(super) fn layer_name(l: &Locale, layer: &str) -> String {
    let known = match layer {
        "bans" => l.tr("bans"),
        "rate limiting" => l.tr("rate limiting"),
        "GeoIP rules" => l.tr("GeoIP rules"),
        "network lists" => l.tr("network lists"),
        "anti-bot" => l.tr("anti-bot"),
        "path rules" => l.tr("path rules"),
        "challenges" => l.tr("challenges"),
        "Under Attack" => l.tr("Under Attack"),
        "adaptive protection" => l.tr("adaptive protection"),
        "protocol checks" => l.tr("protocol checks"),
        "WAF rules" => l.tr("WAF rules"),
        "none: requests reached the backend" => l.tr("none: requests reached the backend"),
        "none: packets passed the filter" => l.tr("none: packets passed the filter"),
        other => other,
    };
    known.to_owned()
}

impl ClusterIncident {
    pub(super) fn event(&self) -> NotificationEvent {
        match self.kind {
            IncidentKind::L7 => NotificationEvent::AttackL7,
            IncidentKind::L3 => NotificationEvent::AttackL3,
        }
    }

    pub(super) fn subject(&self, l: &Locale) -> String {
        match (&self.kind, &self.domain) {
            (IncidentKind::L7, Some(domain)) => l.trf(
                "Attack on {domain}",
                &[("domain", &escape_markdown(domain, 200))],
            ),
            _ if !self.networks.is_empty() => l.tr("Attack spread over whole networks").to_owned(),
            _ if self.trigger == Trigger::Passed => l.tr("L3 flood passing XDP").to_owned(),
            _ => l.tr("L3 flood dropped by XDP").to_owned(),
        }
    }

    /// The measure that went over its threshold, as it stands now, and that threshold.
    pub(super) fn with_trigger(&self, message: Message, l: &Locale) -> Message {
        let message = if self.strained {
            message.field(
                l.tr("Backend"),
                l.tr("overloaded, taking fewer requests").to_owned(),
                false,
            )
        } else {
            message
        };
        if !self.networks.is_empty() {
            return message.field(l.tr("Networks"), self.networks.join(", "), false);
        }
        match self.trigger {
            Trigger::Stopped => {
                let stopped = self.current.blocked_rps + self.current.challenged_rps;
                let share = (stopped * 100).checked_div(self.current.rps).unwrap_or(0);
                message
                    .field(l.tr("Stopped share"), format!("{share}\u{202F}%"), true)
                    .field(
                        l.tr("Threshold"),
                        format!("{}\u{202F}%", self.stopped_pct),
                        true,
                    )
            }
            _ => message.field(l.tr("Threshold"), thousands(self.threshold), true),
        }
    }

    pub(super) fn layer(&self, l: &Locale) -> String {
        escape_markdown(&layer_name(l, &self.layer), 100)
    }

    pub(super) fn with_rates(
        &self,
        message: Message,
        rates: &Rates,
        peak: bool,
        l: &Locale,
    ) -> Message {
        match (self.kind, peak) {
            (IncidentKind::L7, false) => message
                .field(l.tr("requests/s"), thousands(rates.rps), true)
                .field(l.tr("blocked/s"), thousands(rates.blocked_rps), true)
                .field(l.tr("challenged/s"), thousands(rates.challenged_rps), true)
                .field(l.tr("bans/min"), thousands(rates.bans_per_min), true),
            (IncidentKind::L7, true) => message
                .field(l.tr("Peak requests/s"), thousands(rates.rps), true)
                .field(l.tr("Peak blocked/s"), thousands(rates.blocked_rps), true)
                .field(
                    l.tr("Peak challenged/s"),
                    thousands(rates.challenged_rps),
                    true,
                )
                .field(l.tr("Peak bans/min"), thousands(rates.bans_per_min), true),
            (IncidentKind::L3, false) if self.trigger == Trigger::Passed => message
                .field(l.tr("packets passed/s"), thousands(rates.passed_pps), true)
                .field(l.tr("packets dropped/s"), thousands(rates.pps), true),
            (IncidentKind::L3, false) => {
                message.field(l.tr("packets dropped/s"), thousands(rates.pps), true)
            }
            (IncidentKind::L3, true) if self.trigger == Trigger::Passed => message
                .field(
                    l.tr("Peak packets passed/s"),
                    thousands(rates.passed_pps),
                    true,
                )
                .field(l.tr("Peak packets dropped/s"), thousands(rates.pps), true),
            (IncidentKind::L3, true) => {
                message.field(l.tr("Peak packets dropped/s"), thousands(rates.pps), true)
            }
        }
    }

    pub(super) fn start_message(&self, l: &Locale) -> Message {
        let message = Message {
            title: self.subject(l),
            description: l.trf(
                "Started <t:{at}:R>, caught by **{layer}**.",
                &[("at", &self.started_at), ("layer", &self.layer(l))],
            ),
            color: COLOR_ALERT,
            mention: true,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = self.with_rates(message, &self.current, false, l);
        self.with_trigger(message, l)
    }

    pub(super) fn update_message(&self, now: u64, l: &Locale) -> Message {
        let message = Message {
            title: l.trf("{subject} (ongoing)", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Started <t:{at}:R>, caught by **{layer}**. Updated <t:{now}:R>.",
                &[
                    ("at", &self.started_at),
                    ("layer", &self.layer(l)),
                    ("now", &now),
                ],
            ),
            color: COLOR_ALERT,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = self.with_rates(message, &self.current, false, l);
        self.with_rates(message, &self.peak, true, l)
    }

    pub(super) fn ended_message(&self, l: &Locale) -> Message {
        let ended = self.ended_at.unwrap_or(self.started_at);
        let message = Message {
            title: l.trf("{subject} (ended)", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Lasted {duration}, from <t:{start}:f> to <t:{end}:t>. See the summary below.",
                &[
                    ("duration", &duration(ended.saturating_sub(self.started_at))),
                    ("start", &self.started_at),
                    ("end", &ended),
                ],
            ),
            color: COLOR_RESOLVED,
            ..Message::default()
        };
        self.with_rates(message, &self.peak, true, l)
    }

    pub(super) fn summary_message(&self, l: &Locale) -> Message {
        let ended = self.ended_at.unwrap_or(self.started_at);
        let message = Message {
            title: l.trf("Summary: {subject}", &[("subject", &self.subject(l))]),
            description: l.trf(
                "Lasted {duration} from <t:{start}:f>, caught by **{layer}**.",
                &[
                    ("duration", &duration(ended.saturating_sub(self.started_at))),
                    ("start", &self.started_at),
                    ("layer", &self.layer(l)),
                ],
            ),
            color: COLOR_RESOLVED,
            ..Message::default()
        }
        .field(l.tr("Nodes"), nodes_line(&self.nodes), false);
        let message = match self.kind {
            IncidentKind::L7 => message
                .field(l.tr("Peak requests/s"), thousands(self.peak.rps), true)
                .field(l.tr("Requests"), thousands(self.totals.requests), true)
                .field(l.tr("Blocked"), thousands(self.totals.blocked), true)
                .field(l.tr("Challenged"), thousands(self.totals.challenged), true)
                .field(l.tr("Bans issued"), thousands(self.totals.bans), true),
            IncidentKind::L3 => message
                .field(
                    l.tr("Peak packets dropped/s"),
                    thousands(self.peak.pps),
                    true,
                )
                .field(
                    l.tr("Packets dropped"),
                    thousands(self.totals.dropped_packets),
                    true,
                ),
        };
        message
            .field(l.tr("Top client IPs"), hitters(&self.top.ips), true)
            .field(l.tr("Top countries"), hitters(&self.top.countries), true)
            .field(l.tr("Top networks (AS)"), hitters(&self.top.asns), true)
            .field(l.tr("Top rules"), hitters(&self.top.rules), true)
            .field(l.tr("Top JA4 stacks"), hitters(&self.top.ja4), false)
            .field(l.tr("Top paths"), hitters(&self.top.paths), false)
            .field(l.tr("Top XDP presets"), hitters(&self.top.presets), true)
    }
}
