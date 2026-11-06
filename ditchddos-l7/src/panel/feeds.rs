use super::Panel;
use super::activity::ActivityKind;
use crate::config::{CsvLayout, CsvOptions, FeedCategory, FeedFormat, FetchOn};
use crate::feeds::{
    CountriesReport, FeedsReport, ImportReport, ImportRequest, PRESETS, RunRecord, RunSummary,
    country_code, resolved_sources,
};
use crate::server::admin::Refusal;
use http::{StatusCode, Uri};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

#[derive(Debug, Serialize)]
struct NodeCountries {
    node: String,
    local: bool,
    report: Option<CountriesReport>,
    error: Option<String>,
}

#[derive(Debug, Default, Serialize)]
struct CountryUse {
    /// Named by a domain's `geoip_rules`.
    rules: bool,
    xdp: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct CountriesView {
    nodes: Vec<NodeCountries>,
    used: BTreeMap<String, CountryUse>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CountriesUpdate {
    #[serde(default)]
    codes: Vec<String>,
}

impl Panel {
    pub(super) async fn countries_view(&self) -> CountriesView {
        let config = self.context.engine.snapshot();
        let mut nodes = Vec::new();
        if let Some(feeds) = &self.context.feeds {
            nodes.push(NodeCountries {
                node: config.node_id.clone(),
                local: true,
                report: Some(feeds.countries_report()),
                error: None,
            });
        }
        if self.fans_out() {
            for reply in self.context.manager.countries().await {
                let (report, error) = match reply.result {
                    Ok(report) => (Some(report), None),
                    Err(error) => (None, Some(error)),
                };
                nodes.push(NodeCountries {
                    node: reply.url,
                    local: false,
                    report,
                    error,
                });
            }
        }
        let mut used: BTreeMap<String, CountryUse> = BTreeMap::new();
        for domain in &config.domains {
            for iso in domain
                .waf
                .geoip_rules
                .keys()
                .filter_map(|raw| country_code(raw))
            {
                used.entry(iso).or_default().rules = true;
            }
        }
        for iso in config
            .xdp
            .xdp_geoblock_sets
            .iter()
            .filter_map(|raw| country_code(crate::ipset::strip_cidr_suffix(raw)))
        {
            used.entry(iso).or_default().xdp = true;
        }
        CountriesView { nodes, used }
    }

    /// Starts the RIPEstat job and returns at once; the view shows its progress per country.
    pub(super) async fn update_countries(
        &self,
        update: CountriesUpdate,
    ) -> Result<CountriesView, Refusal> {
        let codes = (!update.codes.is_empty()).then_some(update.codes.clone());
        let mut started = false;
        let mut reasons = Vec::new();
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
        {
            match feeds.start_countries(codes) {
                Ok(()) => started = true,
                Err(error) => reasons.push(error),
            }
        }
        if self.fans_out() {
            for reply in self.context.manager.update_countries(&update.codes).await {
                match reply.result {
                    Ok(_) => started = true,
                    Err(error) => reasons.push(format!("{}: {error}", reply.url)),
                }
            }
        }
        if !started {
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
            if update.codes.is_empty() {
                "Updated every RIPEstat country now".to_string()
            } else {
                format!("Updated countries {} now", update.codes.join(", "))
            },
            Vec::new(),
        );
        Ok(self.countries_view().await)
    }

    pub(super) async fn apply_held_country(
        &self,
        iso: &str,
    ) -> Result<Vec<NodeRuns<RunRecord>>, Refusal> {
        let node_id = self.context.engine.load().node_id.clone();
        let mut nodes = Vec::new();
        if let Some(feeds) = &self.context.feeds {
            nodes.push(split_reply(node_id, feeds.apply_held_country(iso).await));
        }
        if self.fans_out() {
            for reply in self.context.manager.apply_held_country(iso).await {
                nodes.push(split_reply(reply.url, reply.result));
            }
        }
        if !nodes.iter().any(|node| node.result.is_some()) {
            let reasons: Vec<String> = nodes.into_iter().filter_map(|node| node.error).collect();
            return Err(Refusal::new(StatusCode::CONFLICT, reasons.join("; ")));
        }
        self.activity.record(
            ActivityKind::Feed,
            format!(
                "Applied the held update of country {} anyway",
                iso.to_ascii_uppercase()
            ),
            Vec::new(),
        );
        Ok(nodes)
    }

    pub(super) fn country_history(&self, iso: &str) -> Result<Vec<RunRecord>, Refusal> {
        self.context
            .feeds
            .as_ref()
            .and_then(|feeds| feeds.country_history(iso))
            .ok_or_else(|| Refusal::not_found(format!("no history for {iso}")))
    }

    /// The operator's own database, written here and sent to the workers like any set file.
    pub(super) async fn import_countries(
        &self,
        uri: &Uri,
        body: Vec<u8>,
    ) -> Result<ImportReport, Refusal> {
        let feeds =
            self.context.feeds.as_ref().ok_or_else(|| {
                Refusal::new(StatusCode::CONFLICT, "this node keeps no country sets")
            })?;
        let request = import_request(uri)?;
        let dry_run = request.dry_run;
        let report = feeds
            .import_countries(body, request)
            .await
            .map_err(Refusal::unprocessable)?;
        if !dry_run {
            let written: Vec<&str> = report
                .countries
                .iter()
                .filter(|country| country.outcome == crate::feeds::Outcome::Updated)
                .map(|country| country.iso.as_str())
                .collect();
            self.activity.record(
                ActivityKind::Import,
                format!(
                    "Imported country sets: {}",
                    if written.is_empty() {
                        "none changed".to_string()
                    } else {
                        written.join(", ")
                    }
                ),
                Vec::new(),
            );
        }
        Ok(report)
    }
}

/// From the query, since the body is the file: `format`, `layout`, the columns of a custom
/// layout, `header`, `only` (comma-separated codes) and `dry_run`.
fn import_request(uri: &Uri) -> Result<ImportRequest, Refusal> {
    let param = |name| super::api::query_param(uri, name);
    let format = match param("format").as_deref() {
        Some("csv") | None => FeedFormat::Csv,
        Some("archive") => FeedFormat::Archive,
        Some(other) => {
            return Err(Refusal::unprocessable(format!(
                "format is csv or archive, not {other}"
            )));
        }
    };
    let layout = match param("layout").as_deref() {
        Some("dbip_country_lite") | None => CsvLayout::DbipCountryLite,
        Some("maxmind_geolite2") => CsvLayout::MaxmindGeolite2,
        Some("custom") => CsvLayout::Custom,
        Some(other) => {
            return Err(Refusal::unprocessable(format!(
                "layout is dbip_country_lite, maxmind_geolite2 or custom, not {other}"
            )));
        }
    };
    let column = |name| -> Result<Option<u8>, Refusal> {
        param(name)
            .map(|raw| {
                raw.parse::<u8>()
                    .map_err(|_| Refusal::unprocessable(format!("{name} is a column number")))
            })
            .transpose()
    };
    let flag = |name| matches!(param(name).as_deref(), Some("true" | "1"));
    let csv = CsvOptions {
        layout,
        network: column("network")?,
        start: column("start")?,
        end: column("end")?,
        country: column("country")?,
        header: flag("header"),
    };
    Ok(ImportRequest {
        format,
        csv: if format == FeedFormat::Csv {
            csv
        } else {
            CsvOptions::default()
        },
        only: param("only").map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|code| !code.is_empty())
                .map(str::to_owned)
                .collect()
        }),
        dry_run: flag("dry_run"),
    })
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
