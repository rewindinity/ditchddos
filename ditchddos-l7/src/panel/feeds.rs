use super::Panel;
use super::activity::ActivityKind;
use super::api::{MAX_JSON_BYTES, json_body};
use super::tokens::TokenGrant;
use crate::config::{
    AsnsConfig, CountriesConfig, CsvLayout, CsvOptions, FeedCategory, FeedFormat, FeedSourceConfig,
    FetchOn,
};
use crate::feeds::{
    AsnsReport, CountriesReport, FeedsReport, ImportReport, ImportRequest, NetworkLookup, PRESETS,
    RunRecord, RunSummary, country_code, resolved_sources,
};
use crate::ipset::{asn_group_name, asn_number, asn_set_name};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, read_body, reply};
use http::{Method, Request};
use http::{StatusCode, Uri};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;

#[derive(Debug, Serialize)]
struct PresetView {
    name: &'static str,
    url: &'static str,
    category: FeedCategory,
    format: FeedFormat,
    every: &'static str,
    min_entries: u64,
    caution: Option<&'static str>,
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
    sources: Vec<FeedSourceConfig>,
    presets: Vec<PresetView>,
    nodes: Vec<NodeFeeds>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FeedsSave {
    #[serde(default)]
    fetch_on: Option<FetchOn>,
    sources: Vec<FeedSourceConfig>,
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
            || !self.context.manager.feed_fetching_nodes().is_empty()
    }

    fn known_feed(&self, name: &str) -> Result<(), Refusal> {
        let config = self.context.engine.load();
        let agent_source = crate::feeds::resolved_agent_sources(&config.agents)
            .iter()
            .any(|source| source.name == name);
        if agent_source
            || resolved_sources(&config.feeds)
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
            sources: config
                .feeds
                .sources
                .iter()
                .cloned()
                .map(|mut source| {
                    if holds_licence_key(&source) {
                        source.url = Some(super::secrets::REDACTED.to_owned());
                    }
                    source
                })
                .collect(),
            presets: PRESETS
                .iter()
                .map(|preset| PresetView {
                    name: preset.name,
                    url: preset.url,
                    category: preset.category,
                    format: preset.format,
                    every: preset.every,
                    min_entries: preset.min_entries,
                    caution: preset.caution,
                })
                .collect(),
            nodes,
        }
    }

    pub(super) async fn save_feeds(&self, save: FeedsSave) -> Result<FeedsView, Refusal> {
        self.edit_config(move |config| {
            if let Some(fetch_on) = save.fetch_on {
                config.feeds.fetch_on = fetch_on;
            }
            let mut sources = save.sources;
            for source in &mut sources {
                if source.url.as_deref() != Some(super::secrets::REDACTED) {
                    continue;
                }
                let stored = config
                    .feeds
                    .sources
                    .iter()
                    .find(|stored| stored.name.eq_ignore_ascii_case(&source.name))
                    .and_then(|stored| stored.url.clone());
                let Some(stored) = stored else {
                    return Err(Refusal::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("feed {} needs its URL", source.name),
                    ));
                };
                source.url = Some(stored);
                // The marker only ever stands for a licence URL, which another format would show.
                if crate::feeds::resolve(source).is_ok_and(|resolved| !resolved.secret_url()) {
                    return Err(Refusal::unprocessable(format!(
                        "feed {} needs its URL",
                        source.name
                    )));
                }
            }
            config.feeds.sources = sources;
            Ok(())
        })
        .await?;
        Ok(self.feeds_view().await)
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
    settings: Option<CountriesConfig>,
    nodes: Vec<NodeCountries>,
    used: BTreeMap<String, CountryUse>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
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
        CountriesView {
            settings: config.feeds.countries.clone(),
            nodes,
            used,
        }
    }

    pub(super) async fn save_countries(
        &self,
        settings: Option<CountriesConfig>,
    ) -> Result<CountriesView, Refusal> {
        self.edit_config(move |config| {
            config.feeds.countries = settings;
            Ok(())
        })
        .await?;
        Ok(self.countries_view().await)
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

#[derive(Debug, Serialize)]
struct NodeAsns {
    node: String,
    local: bool,
    report: Option<AsnsReport>,
    error: Option<String>,
}

#[derive(Debug, Default, Serialize)]
struct AsnUse {
    /// Named by a domain's `asn_rules`.
    rules: bool,
    xdp: bool,
    xdp_pass: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct AsnsView {
    settings: Option<AsnsConfig>,
    nodes: Vec<NodeAsns>,
    /// By set name, `AS<n>` or `group-<name>`.
    used: BTreeMap<String, AsnUse>,
    lists: Vec<crate::feeds::AsnList>,
    max_asns: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AsnsUpdate {
    #[serde(default)]
    numbers: Vec<String>,
}

/// "Add this AS": to `feeds.asns.numbers`, or to a group, which is created when missing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AsnAdd {
    number: String,
    #[serde(default)]
    group: Option<String>,
}

impl Panel {
    pub(super) async fn asns_view(&self) -> AsnsView {
        let config = self.context.engine.snapshot();
        let mut nodes = Vec::new();
        if let Some(feeds) = &self.context.feeds {
            nodes.push(NodeAsns {
                node: config.node_id.clone(),
                local: true,
                report: Some(feeds.asns_report()),
                error: None,
            });
        }
        if self.fans_out() {
            for reply in self.context.manager.asns().await {
                let (report, error) = match reply.result {
                    Ok(report) => (Some(report), None),
                    Err(error) => (None, Some(error)),
                };
                nodes.push(NodeAsns {
                    node: reply.url,
                    local: false,
                    report,
                    error,
                });
            }
        }
        let mut used: BTreeMap<String, AsnUse> = BTreeMap::new();
        for name in config
            .domains
            .iter()
            .flat_map(|domain| domain.waf.asn_rules.keys())
            .filter_map(|key| asn_set_name(key))
        {
            used.entry(name).or_default().rules = true;
        }
        for name in config
            .xdp
            .xdp_asn_sets
            .iter()
            .filter_map(|raw| asn_set_name(raw))
        {
            used.entry(name).or_default().xdp = true;
        }
        for name in config
            .xdp
            .xdp_asn_pass_sets
            .iter()
            .filter_map(|raw| asn_set_name(raw))
        {
            used.entry(name).or_default().xdp_pass = true;
        }
        AsnsView {
            settings: config.feeds.asns.clone(),
            nodes,
            used,
            lists: crate::feeds::asn_lists(),
            max_asns: crate::feeds::MAX_ASNS,
        }
    }

    pub(super) async fn save_asns(
        &self,
        settings: Option<AsnsConfig>,
    ) -> Result<AsnsView, Refusal> {
        self.edit_config(move |config| {
            config.feeds.asns = settings;
            Ok(())
        })
        .await?;
        Ok(self.asns_view().await)
    }

    /// Starts the RIPEstat ASN job and returns at once; the view shows its progress.
    pub(super) async fn update_asns(&self, update: AsnsUpdate) -> Result<AsnsView, Refusal> {
        let numbers = (!update.numbers.is_empty()).then_some(update.numbers.clone());
        let mut started = false;
        let mut reasons = Vec::new();
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
        {
            match feeds.start_asns(numbers) {
                Ok(()) => started = true,
                Err(error) => reasons.push(error),
            }
        }
        if self.fans_out() {
            for reply in self.context.manager.update_asns(&update.numbers).await {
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
            if update.numbers.is_empty() {
                "Updated every ASN set now".to_string()
            } else {
                format!("Updated ASN sets {} now", update.numbers.join(", "))
            },
            Vec::new(),
        );
        Ok(self.asns_view().await)
    }

    pub(super) async fn apply_held_asn(
        &self,
        name: &str,
    ) -> Result<Vec<NodeRuns<RunRecord>>, Refusal> {
        let node_id = self.context.engine.load().node_id.clone();
        let mut nodes = Vec::new();
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
        {
            nodes.push(split_reply(node_id, feeds.apply_held_asn(name).await));
        }
        if self.fans_out() {
            for reply in self.context.manager.apply_held_asn(name).await {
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
                "Applied the held update of ASN set {} anyway",
                asn_set_name(name).unwrap_or_else(|| name.to_owned())
            ),
            Vec::new(),
        );
        Ok(nodes)
    }

    pub(super) fn asn_history(&self, name: &str) -> Result<Vec<RunRecord>, Refusal> {
        self.context
            .feeds
            .as_ref()
            .and_then(|feeds| feeds.asn_history(name))
            .ok_or_else(|| Refusal::not_found(format!("no history for {name}")))
    }

    pub(super) async fn asn_lookup(&self, uri: &Uri) -> Result<NetworkLookup, Refusal> {
        let feeds = self
            .context
            .feeds
            .as_ref()
            .ok_or_else(|| Refusal::new(StatusCode::CONFLICT, "this node keeps no ASN sets"))?;
        let ip: std::net::IpAddr = super::api::query_param(uri, "ip")
            .and_then(|raw| raw.trim().parse().ok())
            .ok_or_else(|| Refusal::unprocessable("ip is one IPv4 or IPv6 address"))?;
        feeds
            .lookup_network(ip)
            .await
            .map_err(|err| Refusal::new(StatusCode::BAD_GATEWAY, err))
    }

    pub(super) async fn add_asn(&self, add: AsnAdd) -> Result<AsnsView, Refusal> {
        let number = asn_number(&add.number)
            .ok_or_else(|| Refusal::unprocessable(format!("`{}` is no AS number", add.number)))?;
        let group = add
            .group
            .as_deref()
            .map(str::trim)
            .filter(|group| !group.is_empty())
            .map(|raw| {
                asn_group_name(raw.strip_prefix("group:").unwrap_or(raw))
                    .ok_or_else(|| Refusal::unprocessable(format!("`{raw}` is no group name")))
            })
            .transpose()?;
        let name = format!("AS{number}");
        let note = match &group {
            Some(group) => format!("Added {name} to the ASN group {group}"),
            None => format!("Added {name} to the ASN sets"),
        };
        let wanted = group.clone();
        self.edit_config_noted(Some(note), move |config| {
            let asns = config.feeds.asns.get_or_insert_with(Default::default);
            let has = |list: &[String]| list.iter().any(|raw| asn_number(raw) == Some(number));
            match wanted {
                Some(group) => {
                    let key = asns
                        .groups
                        .keys()
                        .find(|key| key.eq_ignore_ascii_case(&group))
                        .cloned()
                        .unwrap_or(group);
                    let members = asns.groups.entry(key).or_default();
                    if !has(members) {
                        members.push(name.clone());
                    }
                }
                None if !has(&asns.numbers) => asns.numbers.push(name.clone()),
                None => {}
            }
            Ok(())
        })
        .await?;
        if let Some(feeds) = self
            .context
            .feeds
            .as_ref()
            .filter(|feeds| feeds.fetches_here())
            && let Err(err) = feeds.start_asns(Some(vec![format!("AS{number}")]))
        {
            tracing::warn!(%err, "The new AS was saved but not fetched yet");
        }
        Ok(self.asns_view().await)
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

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScheduleOf {
    #[default]
    Feed,
    /// The countries and ASN jobs, which RIPEstat allows less often.
    Ripestat,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SchedulePreview {
    schedule: crate::config::FeedSchedule,
    #[serde(default)]
    of: ScheduleOf,
}

const PREVIEW_RUNS: usize = 5;

pub(super) fn schedule_preview(preview: &SchedulePreview) -> Result<serde_json::Value, Refusal> {
    let now = crate::challenge::unix_now() as i64;
    let min_secs = match preview.of {
        ScheduleOf::Feed => crate::feeds::MIN_INTERVAL_SECS,
        ScheduleOf::Ripestat => crate::feeds::MIN_RIPE_INTERVAL_SECS,
    };
    crate::feeds::preview_schedule(&preview.schedule, now, min_secs, PREVIEW_RUNS)
        .map(|runs| serde_json::json!({ "runs": runs }))
        .map_err(Refusal::unprocessable)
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

/// A country database's download URL carries the vendor's licence key, which a token that may only
/// read datasets must not see.
fn holds_licence_key(source: &crate::config::FeedSourceConfig) -> bool {
    source.url.is_some()
        && crate::feeds::resolve(source).is_ok_and(|resolved| resolved.secret_url())
}

impl Panel {
    pub(super) async fn feeds_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["feeds"]) => reply(Ok::<_, Refusal>(self.feeds_view().await)),
            (&Method::PUT, ["feeds"]) => match json_body(req).await {
                Ok(save) => reply(self.save_feeds(save).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["feeds", "schedule-preview"]) => match json_body(req).await {
                Ok(preview) => reply(super::feeds::schedule_preview(&preview)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["feeds", name, "update"]) => reply(self.update_feed(name).await),
            (&Method::POST, ["feeds", name, "apply-held"]) => {
                reply(self.apply_held_feed(name).await)
            }
            (&Method::GET, ["feeds", name, "history"]) => {
                reply(self.feed_history(name, req.uri()).await)
            }
            (&Method::GET, ["countries"]) => reply(Ok::<_, Refusal>(self.countries_view().await)),
            (&Method::PUT, ["countries"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_countries(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["countries", "update"]) => {
                let body = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                let update = if body.is_empty() {
                    Ok(super::feeds::CountriesUpdate::default())
                } else {
                    serde_json::from_slice(&body).map_err(Refusal::bad_request)
                };
                match update {
                    Ok(update) => reply(self.update_countries(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["countries", "import"]) => {
                let uri = req.uri().clone();
                match read_body(req.into_body(), super::backup::MAX_IMPORT_BYTES).await {
                    Ok(body) => reply(self.import_countries(&uri, body.to_vec()).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["countries", iso, "apply-held"]) => {
                reply(self.apply_held_country(iso).await)
            }
            (&Method::GET, ["countries", iso, "history"]) => reply(self.country_history(iso)),
            (&Method::GET, ["asns"]) => reply(Ok::<_, Refusal>(self.asns_view().await)),
            (&Method::PUT, ["asns"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_asns(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["asns"]) => match json_body(req).await {
                Ok(add) => reply(self.add_asn(add).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["asns", "update"]) => {
                let body = match read_body(req.into_body(), MAX_JSON_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                let update = if body.is_empty() {
                    Ok(super::feeds::AsnsUpdate::default())
                } else {
                    serde_json::from_slice(&body).map_err(Refusal::bad_request)
                };
                match update {
                    Ok(update) => reply(self.update_asns(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["asns", "lookup"]) => reply(self.asn_lookup(req.uri()).await),
            (&Method::POST, ["asns", name, "apply-held"]) => reply(self.apply_held_asn(name).await),
            (&Method::GET, ["asns", name, "history"]) => reply(self.asn_history(name)),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}
