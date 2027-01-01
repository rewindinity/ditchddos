//! Carries the bans each node offers to every other node.

use super::ClusterManager;
use crate::challenge::unix_now;
use crate::config::{ClusterConfig, DefenseMode, SyncScope};
use crate::defense::Defense;
use crate::defense::shared_bans::{MAX_BATCH, Outgoing, SharedBan};
use crate::xdp::BanBackend;
use futures_util::future::join_all;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::debug;

const EVERY: Duration = Duration::from_secs(2);
/// A node that is down, or older than this call, must not slow the others.
const SKIPPED_FOR: Duration = Duration::from_secs(30);
/// Bans waiting for a node that does not answer.
const WAITING: usize = 4096;
const MAX_NAME_CHARS: usize = 120;

#[derive(Default)]
struct Node {
    epoch: u64,
    after: u64,
    waiting: VecDeque<SharedBan>,
    skipped_until: Option<Instant>,
    /// What its bans are passed on as.
    name: Option<String>,
}

impl Node {
    fn took(&mut self, outgoing: &Outgoing) {
        self.epoch = outgoing.epoch;
        self.after = outgoing.next;
    }

    fn enqueue(&mut self, bans: &[SharedBan]) {
        self.waiting.extend(bans.iter().cloned());
        if self.waiting.len() <= WAITING {
            return;
        }
        // Whoever offers the most loses the most, the oldest first.
        let mut counts: HashMap<String, usize> = HashMap::new();
        for ban in &self.waiting {
            *counts.entry(ban.node.clone()).or_default() += 1;
        }
        let mut sizes: Vec<usize> = counts.values().copied().collect();
        sizes.sort_unstable();
        let (mut room, mut most) = (WAITING, usize::MAX);
        for (at, size) in sizes.iter().enumerate() {
            let share = room / (sizes.len() - at);
            if *size > share {
                most = share;
                break;
            }
            room -= size;
        }
        self.waiting.retain(|ban| {
            let left = counts.get_mut(&ban.node).expect("counted above");
            let drop = *left > most;
            *left -= usize::from(drop);
            !drop
        });
    }

    fn batch(&self) -> Vec<SharedBan> {
        self.waiting.iter().take(MAX_BATCH).cloned().collect()
    }

    /// The node saw the first `count`, and wants the `postponed` ones again.
    fn answered(&mut self, count: usize, postponed: &[IpAddr]) {
        let postponed: HashSet<&IpAddr> = postponed.iter().collect();
        let seen: Vec<SharedBan> = self.waiting.drain(..count).collect();
        self.waiting
            .extend(seen.into_iter().filter(|ban| postponed.contains(&ban.ip)));
    }

    /// Receivers divide their room by the name in each ban, which the node could change with every
    /// ban. The first one it gave stays, unless another node has it.
    fn sign(&mut self, url: &str, others: &HashSet<String>, bans: &mut Vec<SharedBan>) {
        bans.truncate(MAX_BATCH);
        let Some(first) = bans.first() else {
            return;
        };
        let name = self
            .name
            .get_or_insert_with(|| first.node.chars().take(MAX_NAME_CHARS).collect());
        if name.is_empty() || others.contains(name) {
            url.clone_into(name);
        }
        for ban in bans {
            ban.node.clone_from(name);
        }
    }
}

/// A node that is not given the bans gets none of these, and has no say in them either.
fn sharing_nodes(cluster: &ClusterConfig) -> Vec<&String> {
    cluster
        .worker_nodes
        .iter()
        .filter(|url| {
            cluster
                .peer_scopes
                .get(*url)
                .is_none_or(|scopes| scopes.contains(&SyncScope::Bans))
        })
        .collect()
}

#[derive(Default)]
struct Relay {
    local: Node,
    workers: HashMap<String, Node>,
}

impl Relay {
    async fn round(&mut self, manager: &ClusterManager, local: Option<&(Defense, BanBackend)>) {
        let config = manager.inner.engine.snapshot();
        let urls = sharing_nodes(&config.cluster);
        if config.defense.shared_bans.mode == DefenseMode::Off || urls.is_empty() {
            *self = Self::default();
            return;
        }
        self.workers.retain(|url, _| urls.contains(&url));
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
            let others: HashSet<String> = self
                .workers
                .iter()
                .filter(|(other, _)| **other != url)
                .filter_map(|(_, node)| node.name.clone())
                .chain([config.node_id.clone()])
                .collect();
            let Some(node) = self.workers.get_mut(&url) else {
                continue;
            };
            match reply {
                Ok(mut outgoing) => {
                    node.took(&outgoing);
                    node.sign(&url, &others, &mut outgoing.bans);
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
            if from.is_some() && local.is_some() {
                self.local.enqueue(bans);
            }
        }
        if let Some((defense, backend)) = local
            && !self.local.waiting.is_empty()
        {
            let (defense, backend, batch) = (defense.clone(), backend.clone(), self.local.batch());
            let count = batch.len();
            let accepted = tokio::task::spawn_blocking(move || {
                defense.shared_bans().accept(&batch, &backend, unix_now())
            })
            .await
            .unwrap_or_default();
            self.local.answered(count, &accepted.postponed);
        }

        let sent = self
            .workers
            .iter()
            .filter(|(_, node)| ready(node) && !node.waiting.is_empty())
            .map(|(url, node)| async {
                let batch = node.batch();
                let reply = manager.share_bans(url, &batch).await;
                (url.clone(), batch.len(), reply)
            });
        for (url, count, reply) in join_all(sent).await {
            let Some(node) = self.workers.get_mut(&url) else {
                continue;
            };
            match reply {
                Ok(accepted) => node.answered(count, &accepted.postponed),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_without_the_bans_scope_neither_gets_nor_gives_bans() {
        let nodes = ["https://a:9443", "https://b:9443", "https://c:9443"].map(String::from);
        let cluster = ClusterConfig {
            worker_nodes: nodes.to_vec(),
            peer_scopes: [
                (nodes[1].clone(), vec![SyncScope::Domains, SyncScope::Waf]),
                (nodes[2].clone(), vec![SyncScope::Waf, SyncScope::Bans]),
            ]
            .into(),
            ..ClusterConfig::default()
        };
        assert_eq!(sharing_nodes(&cluster), [&nodes[0], &nodes[2]]);
    }

    fn bans(node: &str, first: u32, count: u32) -> Vec<SharedBan> {
        (first..first + count)
            .map(|n| SharedBan {
                ip: IpAddr::from(n.to_be_bytes()),
                expires_at: 1,
                rule: String::new(),
                node: node.to_owned(),
            })
            .collect()
    }

    #[test]
    fn a_node_that_floods_the_queue_pushes_out_only_its_own_bans() {
        let mut queue = Node::default();
        queue.enqueue(&bans("quiet", 0, 5));
        for round in 0..20 {
            queue.enqueue(&bans("loud", 1000 * (round + 1), 1000));
        }
        assert_eq!(queue.waiting.len(), WAITING);
        let quiet = queue.waiting.iter().filter(|ban| ban.node == "quiet");
        assert_eq!(quiet.count(), 5);
    }

    #[test]
    fn a_node_passes_on_bans_under_one_name_only() {
        let others = HashSet::from(["edge-1".to_owned()]);
        let mut honest = Node::default();
        let mut offered = bans("edge-2", 0, 2);
        honest.sign("https://b", &others, &mut offered);
        assert_eq!(offered[1].node, "edge-2");
        let mut offered = [bans("edge-3", 0, 1), bans("edge-4", 0, 2000)].concat();
        honest.sign("https://b", &others, &mut offered);
        assert_eq!(offered.len(), MAX_BATCH);
        assert!(offered.iter().all(|ban| ban.node == "edge-2"));

        let mut offered = bans("edge-1", 0, 1);
        Node::default().sign("https://c", &others, &mut offered);
        assert_eq!(offered[0].node, "https://c");
    }

    #[test]
    fn postponed_bans_are_sent_again() {
        let mut queue = Node::default();
        queue.enqueue(&bans("edge", 0, 3));
        queue.answered(2, &[IpAddr::from(1u32.to_be_bytes())]);
        let left: Vec<IpAddr> = queue.waiting.iter().map(|ban| ban.ip).collect();
        assert_eq!(left, [2u32, 1].map(|n| IpAddr::from(n.to_be_bytes())));
    }
}
