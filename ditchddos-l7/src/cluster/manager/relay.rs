//! Carries the bans each node offers to every other node.

use super::ClusterManager;
use crate::challenge::unix_now;
use crate::config::DefenseMode;
use crate::defense::Defense;
use crate::defense::shared_bans::{MAX_BATCH, Outgoing, SharedBan};
use crate::xdp::BanBackend;
use futures_util::future::join_all;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::debug;

const EVERY: Duration = Duration::from_secs(2);
/// A node that is down, or older than this call, must not slow the others.
const SKIPPED_FOR: Duration = Duration::from_secs(30);
/// Bans waiting for a node that does not answer.
const WAITING: usize = 4096;

#[derive(Default)]
struct Node {
    epoch: u64,
    after: u64,
    waiting: VecDeque<SharedBan>,
    skipped_until: Option<Instant>,
}

impl Node {
    fn took(&mut self, outgoing: &Outgoing) {
        self.epoch = outgoing.epoch;
        self.after = outgoing.next;
    }

    fn enqueue(&mut self, bans: &[SharedBan]) {
        self.waiting.extend(bans.iter().cloned());
        let over = self.waiting.len().saturating_sub(WAITING);
        self.waiting.drain(..over);
    }
}

#[derive(Default)]
struct Relay {
    local: Node,
    workers: HashMap<String, Node>,
}

impl Relay {
    async fn round(&mut self, manager: &ClusterManager, local: Option<&(Defense, BanBackend)>) {
        let config = manager.inner.engine.snapshot();
        let urls = &config.cluster.worker_nodes;
        if config.defense.shared_bans.mode == DefenseMode::Off || urls.is_empty() {
            *self = Self::default();
            return;
        }
        self.workers.retain(|url, _| urls.contains(url));
        for url in urls {
            self.workers.entry(url.clone()).or_default();
        }
        let now = unix_now();

        // Where each batch came from, so that it does not go back there.
        let mut offered: Vec<(Option<String>, Vec<SharedBan>)> = Vec::new();
        if let Some((defense, _)) = local {
            let outgoing = defense
                .shared_bans()
                .outgoing(self.local.epoch, self.local.after, now);
            self.local.took(&outgoing);
            offered.push((None, outgoing.bans));
        }
        let ready = |node: &Node| {
            node.skipped_until
                .is_none_or(|until| until <= Instant::now())
        };
        let asked = self
            .workers
            .iter()
            .filter(|(_, node)| ready(node))
            .map(|(url, node)| async {
                let reply = manager.shared_bans(url, node.epoch, node.after).await;
                (url.clone(), reply)
            });
        for (url, reply) in join_all(asked).await {
            let Some(node) = self.workers.get_mut(&url) else {
                continue;
            };
            match reply {
                Ok(outgoing) => {
                    node.took(&outgoing);
                    offered.push((Some(url), outgoing.bans));
                }
                Err(err) => {
                    debug!(%url, %err, "The node offers no shared bans");
                    node.skipped_until = Some(Instant::now() + SKIPPED_FOR);
                }
            }
        }

        for (from, bans) in offered.iter().filter(|(_, bans)| !bans.is_empty()) {
            for (url, node) in &mut self.workers {
                if from.as_ref() != Some(url) {
                    node.enqueue(bans);
                }
            }
            if from.is_some()
                && let Some((defense, backend)) = local
            {
                let (defense, backend, bans) = (defense.clone(), backend.clone(), bans.clone());
                let _ = tokio::task::spawn_blocking(move || {
                    defense.shared_bans().accept(&bans, &backend, unix_now())
                })
                .await;
            }
        }

        let sent = self
            .workers
            .iter()
            .filter(|(_, node)| ready(node) && !node.waiting.is_empty())
            .map(|(url, node)| async {
                let batch: Vec<SharedBan> = node.waiting.iter().take(MAX_BATCH).cloned().collect();
                let reply = manager.share_bans(url, &batch).await;
                (url.clone(), batch.len(), reply)
            });
        for (url, count, reply) in join_all(sent).await {
            let Some(node) = self.workers.get_mut(&url) else {
                continue;
            };
            match reply {
                Ok(_) => {
                    node.waiting.drain(..count);
                }
                Err(err) => {
                    debug!(%url, %err, "The node took no shared bans");
                    node.skipped_until = Some(Instant::now() + SKIPPED_FOR);
                }
            }
        }
    }
}

impl ClusterManager {
    /// `local` is this node's own filter, where the panel runs beside one. Abort the task to stop.
    #[must_use]
    pub fn spawn_ban_relay(&self, local: Option<(Defense, BanBackend)>) -> JoinHandle<()> {
        let manager = self.clone();
        crate::supervise::spawn_critical("shared bans", async move {
            let mut relay = Relay::default();
            let mut clock = tokio::time::interval(EVERY);
            clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                clock.tick().await;
                relay.round(&manager, local.as_ref()).await;
            }
        })
    }
}
