use crate::config::NotificationEvent;
use crate::notify::NodeReport;
use crate::notify::discord::{
    COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, Message, escape_markdown,
};
use crate::notify::notifier::messages::thousands;
use crate::notify::notifier::{Book, Outgoing, alert};

impl Book {
    /// Edges only: a feed that keeps failing, or keeps the same result held, is announced once.
    pub(in crate::notify::notifier) fn feed_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
    ) -> Vec<Outgoing> {
        let mut outgoing = Vec::new();
        let mut listed = std::collections::HashSet::new();
        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            let place = escape_markdown(node, 200);
            for feed in &report.feeds {
                listed.insert((node.clone(), feed.name.clone()));
                let seen = self
                    .feeds
                    .entry((node.clone(), feed.name.clone()))
                    .or_default();
                let name = escape_markdown(&feed.name, 100);
                if feed.failing && !seen.failing {
                    let failures = u64::from(feed.consecutive_failures);
                    let error = feed
                        .last_error
                        .as_deref()
                        .map(|error| escape_markdown(error, 500));
                    let (name, place) = (name.clone(), place.clone());
                    outgoing.push(Outgoing {
                        event: NotificationEvent::FeedUpdateFailed,
                        domain: None,
                        message: Box::new(move |l| {
                            let why = if failures >= 3 {
                                l.trn(
                                    failures,
                                    "failed {n} time in a row",
                                    "failed {n} times in a row",
                                    &[],
                                )
                            } else {
                                l.tr("has not updated for three of its intervals")
                                    .to_owned()
                            };
                            let message = Message {
                                title: l.trf("Feed not updating: {name}", &[("name", &name)]),
                                description: l.trf(
                                    "**{name}** on {place} {why}. The last good list stays in use.",
                                    &[("name", &name), ("place", &place), ("why", &why)],
                                ),
                                color: COLOR_ALERT,
                                mention: true,
                                ..Message::default()
                            };
                            match &error {
                                Some(error) => {
                                    message.field(l.tr("Last error"), error.clone(), false)
                                }
                                None => message,
                            }
                        }),
                    });
                } else if !feed.failing && seen.failing {
                    let (name, place) = (name.clone(), place.clone());
                    outgoing.push(alert(
                        NotificationEvent::FeedUpdateFailed,
                        None,
                        COLOR_RESOLVED,
                        false,
                        move |l| {
                            (
                                l.trf("Feed updating again: {name}", &[("name", &name)]),
                                l.trf(
                                    "**{name}** on {place} updated successfully.",
                                    &[("name", &name), ("place", &place)],
                                ),
                            )
                        },
                    ));
                }
                seen.failing = feed.failing;

                let held_at = feed.held.as_ref().map(|held| held.at);
                if let Some(held) = &feed.held
                    && held_at != seen.held_at
                {
                    let (name, place) = (name.clone(), place.clone());
                    let (entries, previous) =
                        (thousands(held.entries), thousands(held.previous_entries));
                    outgoing.push(alert(NotificationEvent::FeedHeld, None, COLOR_WARNING, false, move |l| {
                        (
                            l.trf("Feed update held: {name}", &[("name", &name)]),
                            l.trf(
                                "A download of **{name}** on {place} lists {entries} entries against {previous} before, so the previous list stays. Review it, then use Apply anyway in the panel if the source really shrank.",
                                &[("name", &name), ("place", &place), ("entries", &entries), ("previous", &previous)],
                            ),
                        )
                    }));
                }
                seen.held_at = held_at;
            }
        }
        self.feeds.retain(|(node, name), _| {
            listed.contains(&(node.clone(), name.clone()))
                || !reports
                    .iter()
                    .any(|(reported, report)| reported == node && report.is_ok())
        });
        outgoing
    }
}
