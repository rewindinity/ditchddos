use super::Panel;
use super::activity::ActivityKind;
use crate::config::{FeedCategory, FeedFormat, FetchOn};
use crate::feeds::{FeedsReport, PRESETS, RunRecord, RunSummary, resolved_sources};
use crate::server::admin::Refusal;
use http::{StatusCode, Uri};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct PresetView {
    name: &'static str,
    url: &'static str,
    category: FeedCategory,
    format: FeedFormat,
    every: &'static str,
    min_entries: u64,
}

#[derive(Debug, Serialize)]
struct NodeFeeds {
    node: String,
    local: bool,
    report: Option<FeedsReport>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct FeedsView {
    fetch_on: FetchOn,
    presets: Vec<PresetView>,
    nodes: Vec<NodeFeeds>,
}

#[derive(Debug, Serialize)]
pub(super) struct NodeRuns<T> {
    node: String,
    result: Option<T>,
    error: Option<String>,
}

impl Panel {
    /// The nodes that fetch: this one, plus every worker when each node fetches for itself.
    fn fans_out(&self) -> bool {
        self.context.engine.load().feeds.fetch_on == FetchOn::EachNode
    }

    fn known_feed(&self, name: &str) -> Result<(), Refusal> {
        let config = self.context.engine.load();
        if resolved_sources(&config.feeds)
            .iter()
            .any(|source| source.name == name)
        {
            Ok(())
        } else {
            Err(Refusal::not_found(format!("no feed named {name}")))
        }
    }

    pub(super) async fn feeds_view(&self) -> FeedsView {
        let config = self.context.engine.snapshot();
        let mut nodes = Vec::new();
        if let Some(feeds) = &self.context.feeds {
            nodes.push(NodeFeeds {
                node: config.node_id.clone(),
                local: true,
                report: Some(feeds.report()),
                error: None,
            });
        }
        if self.fans_out() {
            for reply in self.context.manager.feeds().await {
                let (report, error) = match reply.result {
                    Ok(report) => (Some(report), None),
                    Err(error) => (None, Some(error)),
                };
                nodes.push(NodeFeeds {
                    node: reply.url,
                    local: false,
                    report,
                    error,
                });
            }
        }
        FeedsView {
            fetch_on: config.feeds.fetch_on,
            presets: PRESETS
                .iter()
                .map(|preset| PresetView {
                    name: preset.name,
                    url: preset.url,
                    category: preset.category,
                    format: preset.format,
                    every: preset.every,
                    min_entries: preset.min_entries,
                })
                .collect(),
            nodes,
        }
    }

    pub(super) async fn update_feed(
        &self,
        name: &str,
    ) -> Result<Vec<NodeRuns<Vec<RunSummary>>>, Refusal> {
        self.known_feed(name)?;
        let node_id = self.context.engine.load().node_id.clone();
        let mut nodes = Vec::new();
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
        {
            let (result, error) = match feeds.update_now(Some(name)).await {
                Ok(runs) => (Some(runs), None),
                Err(error) => (None, Some(error)),
            };
            nodes.push(NodeRuns {
                node: node_id,
                result,
                error,
            });
        }
        if self.fans_out() {
            for reply in self.context.manager.update_feed(name).await {
                nodes.push(split_reply(reply.url, reply.result));
            }
        }
        if nodes.is_empty() {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "no node here fetches feeds",
            ));
        }
        self.activity.record(
            ActivityKind::Feed,
            format!("Updated feed {name} now"),
            Vec::new(),
        );
        Ok(nodes)
    }

    pub(super) async fn apply_held_feed(
        &self,
        name: &str,
    ) -> Result<Vec<NodeRuns<RunRecord>>, Refusal> {
        self.known_feed(name)?;
        let node_id = self.context.engine.load().node_id.clone();
        let mut nodes = Vec::new();
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
        {
            nodes.push(split_reply(node_id, feeds.apply_held(name).await));
        }
        if self.fans_out() {
            for reply in self.context.manager.apply_held_feed(name).await {
                nodes.push(split_reply(reply.url, reply.result));
            }
        }
        if !nodes.iter().any(|node| node.result.is_some()) {
            let reasons: Vec<String> = nodes.into_iter().filter_map(|node| node.error).collect();
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                if reasons.is_empty() {
                    "no node here fetches feeds".to_string()
                } else {
                    reasons.join("; ")
                },
            ));
        }
        self.activity.record(
            ActivityKind::Feed,
            format!("Applied the held update of feed {name} anyway"),
            Vec::new(),
        );
        Ok(nodes)
    }

    /// `node` names a worker URL; this node by default.
    pub(super) async fn feed_history(
        &self,
        name: &str,
        uri: &Uri,
    ) -> Result<Vec<RunRecord>, Refusal> {
        self.known_feed(name)?;
        let node = super::api::query_param(uri, "node");
        let local_id = self.context.engine.load().node_id.clone();
        match node.filter(|node| *node != local_id) {
            Some(url) => match self.context.manager.feed_history(&url, name).await {
                None => Err(Refusal::not_found(format!("no node named {url}"))),
                Some(Ok(history)) => Ok(history),
                Some(Err(error)) => Err(Refusal::new(StatusCode::BAD_GATEWAY, error)),
            },
            None => Ok(self
                .context
                .feeds
                .as_ref()
                .and_then(|feeds| feeds.history(name))
                .unwrap_or_default()),
        }
    }
}

fn split_reply<T, E: ToString>(node: String, result: Result<T, E>) -> NodeRuns<T> {
    match result {
        Ok(value) => NodeRuns {
            node,
            result: Some(value),
            error: None,
        },
        Err(error) => NodeRuns {
            node,
            result: None,
            error: Some(error.to_string()),
        },
    }
}
