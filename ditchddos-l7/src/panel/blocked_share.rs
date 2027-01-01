use super::Panel;
use super::stats::Summary;
use crate::config::BlockedShareMode;
use crate::notify::BlockedShare;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const CHECK_EVERY: Duration = Duration::from_secs(60);

impl Panel {
    /// `None` while the notice is off or the statistics cannot be read. `known` holds totals the
    /// caller already read and the hours they cover.
    pub(super) async fn blocked_share(
        &self,
        known: Option<(u32, &Summary)>,
    ) -> Option<BlockedShare> {
        let settings = self.context.engine.load().notifications.blocked_share;
        if settings.mode == BlockedShareMode::Off {
            return None;
        }
        let summary = match known {
            Some((hours, summary)) if hours == settings.hours => *summary,
            _ => self.stats.totals(settings.hours).await.ok()?,
        };
        let count = |value: i64| u64::try_from(value).unwrap_or(0);
        Some(BlockedShare::new(
            settings,
            count(summary.drop) + count(summary.fulldrop),
            count(summary.total),
        ))
    }
}

pub(super) fn spawn_watch(
    panel: Arc<Panel>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(CHECK_EVERY) => {}
                _ = shutdown.changed() => return,
            }
            let mode = panel.context.engine.load().notifications.blocked_share.mode;
            if mode != BlockedShareMode::Notify {
                panel.notifier.forget_blocked_share();
            } else if let Some(share) = panel.blocked_share(None).await {
                panel.notifier.observe_blocked_share(&share);
            }
        }
    })
}
