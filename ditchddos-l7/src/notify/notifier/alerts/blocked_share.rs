use crate::config::NotificationEvent;
use crate::notify::BlockedShare;
use crate::notify::discord::{COLOR_RESOLVED, COLOR_WARNING};
use crate::notify::notifier::{Book, Outgoing, alert};

impl Book {
    pub(in crate::notify::notifier) fn blocked_share_alert(
        &mut self,
        share: &BlockedShare,
    ) -> Option<Outgoing> {
        let BlockedShare {
            hours,
            percent,
            threshold_percent,
            blocked,
            total,
            ..
        } = *share;
        if share.exceeded && !self.blocked_share_alerted {
            self.blocked_share_alerted = true;
            return Some(alert(
                NotificationEvent::BlockedShare,
                None,
                COLOR_WARNING,
                true,
                move |l| {
                    (
                        l.trf(
                            "{percent}% of requests are being blocked",
                            &[("percent", &percent)],
                        ),
                        l.trn(
                            u64::from(hours),
                            "{blocked} of {total} requests in the last hour. This is either an attack or a rule that is too strict: the panel's Analytics & logs page shows which rule stopped them.",
                            "{blocked} of {total} requests in the last {n} hours. This is either an attack or a rule that is too strict: the panel's Analytics & logs page shows which rule stopped them.",
                            &[("blocked", &blocked), ("total", &total)],
                        ),
                    )
                },
            ));
        }
        if share.is_over() && std::mem::take(&mut self.blocked_share_alerted) {
            return Some(alert(
                NotificationEvent::BlockedShare,
                None,
                COLOR_RESOLVED,
                false,
                move |l| {
                    (
                        l.tr("Fewer requests are being blocked again").to_owned(),
                        l.trf(
                            "{percent}% now, below your threshold of {threshold}%.",
                            &[("percent", &percent), ("threshold", &threshold_percent)],
                        ),
                    )
                },
            ));
        }
        None
    }
}
