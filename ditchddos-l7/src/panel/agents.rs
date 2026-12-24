use super::Panel;
use super::activity::ActivityKind;
use super::api::json_body;
use super::api::query_param;
use super::tokens::TokenGrant;
use crate::agents::{
    AgentFormat, AgentSyntax, BUILTIN, KeepWhere, MAX_CATEGORIES, NormalizeOptions, check_category,
    normalize,
};
use crate::cluster::FileKind;
use crate::config::{AGENT_CATEGORIES_WITH_FIELDS, AgentsConfig, Condition, ExprField};
use crate::server::admin::{ApiResponse, reply};
use crate::server::admin::{Refusal, read_body};
use http::Method;
use http::{Request, StatusCode, Uri};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// Lines of the normalized result a preview shows.
const PREVIEW_LINES: usize = 20;
const MAX_TEST_AGENT_BYTES: usize = 2048;
const MAX_NAME_CHARS: usize = 64;

#[derive(Serialize)]
pub(super) struct AgentSetView {
    name: String,
    /// `<category>/<name>.txt`, or empty for a built-in set.
    file: String,
    builtin: bool,
    patterns: usize,
    invalid: usize,
    browser_matches: usize,
    /// The source that writes it.
    source: Option<String>,
}

#[derive(Serialize)]
pub(super) struct AgentCategoryView {
    name: String,
    builtin: bool,
    /// Has a field of its own on the anti-bot rules rather than an `agent_rules` entry.
    own_field: bool,
    patterns: usize,
    sets: Vec<AgentSetView>,
    /// Domains whose rules name it.
    used_by: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct AgentPresetView {
    name: &'static str,
    url: &'static str,
    category: &'static str,
    format: AgentFormat,
    every: &'static str,
}

#[derive(Serialize)]
pub(super) struct AgentsView {
    categories: Vec<AgentCategoryView>,
    settings: AgentsConfig,
    sources: Vec<crate::feeds::AgentFeedView>,
    presets: Vec<AgentPresetView>,
    fetches_here: bool,
}

#[derive(Serialize)]
pub(super) struct UploadPreview {
    #[serde(flatten)]
    report: crate::agents::Normalized,
    format: AgentFormat,
    sample: Vec<String>,
    browser_matches: usize,
    /// The first few of them.
    browser_patterns: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentTest {
    user_agent: String,
}

fn options_from(uri: &Uri, file: &str, bytes: &[u8]) -> Result<NormalizeOptions, Refusal> {
    let parse = |name: &str| -> Result<Option<serde_json::Value>, Refusal> {
        Ok(query_param(uri, name)
            .filter(|value| !value.is_empty() && value != "auto")
            .map(serde_json::Value::String))
    };
    let format = match parse("format")? {
        Some(value) => serde_json::from_value(value)
            .map_err(|_| Refusal::unprocessable("format is txt, csv or json"))?,
        None => AgentFormat::guess(file, bytes),
    };
    let syntax: AgentSyntax = match parse("syntax")? {
        Some(value) => serde_json::from_value(value).map_err(|_| {
            Refusal::unprocessable("syntax is auto, glob, regex, contains or exact")
        })?,
        None => AgentSyntax::Auto,
    };
    let column = query_param(uri, "column").filter(|column| !column.trim().is_empty());
    let keep = match (
        query_param(uri, "keep_column"),
        query_param(uri, "keep_values"),
    ) {
        (Some(column), Some(values)) if !column.trim().is_empty() => Some(KeepWhere {
            column: column.trim().to_owned(),
            values: values
                .split(',')
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .collect(),
        }),
        _ => None,
    };
    Ok(NormalizeOptions {
        format,
        syntax,
        column,
        keep,
    })
}

/// The categories each domain's rules name, basic and advanced.
fn categories_in_use(config: &crate::config::DitchConfig) -> BTreeMap<String, BTreeSet<String>> {
    fn walk(condition: &Condition, found: &mut BTreeSet<String>) {
        match condition {
            Condition::All { of } | Condition::Any { of } => {
                of.iter().for_each(|part| walk(part, found));
            }
            Condition::Not { of } => walk(of, found),
            Condition::Match(predicate) if predicate.field == ExprField::AgentSet => {
                found.extend(
                    predicate
                        .values
                        .iter()
                        .chain(std::iter::once(&predicate.value))
                        .flat_map(|raw| raw.split(','))
                        .map(|name| name.trim().to_ascii_lowercase())
                        .filter(|name| !name.is_empty()),
                );
            }
            Condition::Match(_) => {}
        }
    }
    let mut used: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for domain in &config.domains {
        let mut names: BTreeSet<String> = domain.waf.anti_bot.agent_rules.keys().cloned().collect();
        for rule in &domain.waf.expression_rules {
            walk(&rule.when, &mut names);
        }
        for name in names {
            used.entry(name).or_default().insert(domain.domain.clone());
        }
    }
    used
}

fn split_file(category: &str, file: &str) -> Result<(String, String), Refusal> {
    check_category(category).map_err(Refusal::unprocessable)?;
    let stem = file
        .strip_suffix(".txt")
        .or_else(|| file.rsplit_once('.').map(|(stem, _)| stem))
        .unwrap_or(file);
    if stem.is_empty()
        || stem.chars().count() > MAX_NAME_CHARS
        || stem.starts_with('.')
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(Refusal::unprocessable(
            "a set name is letters, digits, dashes and underscores",
        ));
    }
    let name = format!("{category}/{stem}.txt");
    if !FileKind::Agents.accepts_name(&name) {
        return Err(Refusal::unprocessable("that is no valid set name"));
    }
    Ok((stem.to_owned(), name))
}

impl Panel {
    pub(super) fn agents_view(&self) -> AgentsView {
        let config = self.context.engine.snapshot();
        let snapshot = self.context.ip_sets.snapshot();
        let agents = snapshot.agents();
        let used = categories_in_use(&config);
        let mut categories: Vec<AgentCategoryView> = agents
            .categories()
            .iter()
            .map(|name| {
                let sets: Vec<AgentSetView> = agents
                    .sets()
                    .iter()
                    .filter(|set| set.category == *name)
                    .map(|set| {
                        let file = if set.builtin {
                            String::new()
                        } else {
                            format!("{}/{}.txt", set.category, set.name)
                        };
                        AgentSetView {
                            source: (!set.builtin)
                                .then(|| crate::feeds::agent_owner_of(&config.agents, &file))
                                .flatten(),
                            name: set.name.clone(),
                            file,
                            builtin: set.builtin,
                            patterns: set.patterns,
                            invalid: set.invalid,
                            browser_matches: set.browser_matches,
                        }
                    })
                    .collect();
                AgentCategoryView {
                    builtin: BUILTIN.contains(&name.as_str()),
                    own_field: AGENT_CATEGORIES_WITH_FIELDS.contains(&name.as_str()),
                    patterns: sets.iter().map(|set| set.patterns).sum(),
                    used_by: used
                        .get(name)
                        .map(|domains| domains.iter().cloned().collect())
                        .unwrap_or_default(),
                    name: name.clone(),
                    sets,
                }
            })
            .collect();
        // A category named only by rules, whose sets are not loaded yet.
        for (name, domains) in used {
            if !categories.iter().any(|category| category.name == name) {
                categories.push(AgentCategoryView {
                    builtin: false,
                    own_field: false,
                    patterns: 0,
                    sets: Vec::new(),
                    used_by: domains.into_iter().collect(),
                    name,
                });
            }
        }
        let (sources, fetches_here) = match &self.context.feeds {
            Some(feeds) => (feeds.agent_report(), feeds.fetches_here()),
            None => (Vec::new(), false),
        };
        AgentsView {
            categories,
            settings: config.agents.clone(),
            sources,
            presets: crate::feeds::AGENT_PRESETS
                .iter()
                .map(|preset| AgentPresetView {
                    name: preset.name,
                    url: preset.url,
                    category: preset.category,
                    format: preset.format,
                    every: preset.every,
                })
                .collect(),
            fetches_here,
        }
    }

    /// The loader leaves out the sets of categories past the limit, so new ones are refused here.
    fn check_category_count<'a>(
        &self,
        wanted: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Refusal> {
        let sets = self.context.ip_sets.load();
        let held = sets.agents().categories();
        let new: BTreeSet<&str> = wanted
            .into_iter()
            .filter(|category| !held.iter().any(|name| name == category))
            .collect();
        if !new.is_empty() && held.len() + new.len() > MAX_CATEGORIES {
            return Err(Refusal::unprocessable(format!(
                "a node holds at most {MAX_CATEGORIES} User-Agent categories"
            )));
        }
        Ok(())
    }

    /// With `dry_run=true`, only says what the file would become.
    pub(super) async fn upload_agent_set(
        &self,
        category: &str,
        file: &str,
        req: Request<Incoming>,
    ) -> Result<serde_json::Value, Refusal> {
        let (stem, name) = split_file(category, file)?;
        if let Some(source) =
            crate::feeds::agent_owner_of(&self.context.engine.load().agents, &name)
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{name} is written by the source {source}; remove the source first"),
            ));
        }
        self.check_category_count([category])?;
        let dry_run = query_param(req.uri(), "dry_run").as_deref() == Some("true");
        let uri = req.uri().clone();
        let bytes = read_body(req.into_body(), FileKind::Agents.max_bytes()).await?;
        let options = options_from(&uri, file, &bytes)?;
        let format = options.format;
        let normalized = tokio::task::spawn_blocking(move || normalize(&bytes, &options))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::unprocessable)?;
        if dry_run {
            let browser_patterns: Vec<String> =
                crate::agents::browser_matching_patterns(&normalized.patterns)
                    .into_iter()
                    .map(crate::agents::Pattern::line)
                    .collect();
            let sample = normalized
                .patterns
                .iter()
                .take(PREVIEW_LINES)
                .map(crate::agents::Pattern::line)
                .collect();
            return serde_json::to_value(UploadPreview {
                report: normalized,
                format,
                sample,
                browser_matches: browser_patterns.len(),
                browser_patterns: browser_patterns.into_iter().take(PREVIEW_LINES).collect(),
            })
            .map_err(Refusal::internal);
        }
        if normalized.entries == 0 {
            return Err(Refusal::unprocessable(match &normalized.first_invalid {
                Some(sample) => {
                    format!("no usable pattern; the first entry that failed is {sample}")
                }
                None => "the file holds no pattern".to_string(),
            }));
        }
        let text = normalized.render(&[
            format!("User-Agent set `{stem}` in `{category}`, uploaded in the panel."),
            format!("patterns: {}", normalized.entries),
        ]);
        let target = name.clone();
        let previous = self
            .on_files(move |files| {
                let previous = files.read(FileKind::Agents, &target).ok();
                files
                    .write(FileKind::Agents, &target, text.as_bytes())
                    .map(|()| previous)
            })
            .await?;
        if let Err(refusal) = self.reload_ip_sets().await {
            // A file the node cannot load would fail every later reload and the next start too.
            let target = name.clone();
            let _ = self
                .on_files(move |files| match previous {
                    Some(previous) => files.write(FileKind::Agents, &target, &previous),
                    None => files.remove(FileKind::Agents, &target).map(drop),
                })
                .await;
            return Err(refusal);
        }
        self.activity.record(
            ActivityKind::Config,
            format!(
                "Uploaded the User-Agent set {name} ({} patterns)",
                normalized.entries
            ),
            Vec::new(),
        );
        serde_json::to_value(self.agents_view()).map_err(Refusal::internal)
    }

    pub(super) async fn delete_agent_set(
        &self,
        category: &str,
        file: &str,
    ) -> Result<AgentsView, Refusal> {
        let (_, name) = split_file(category, file)?;
        if let Some(source) =
            crate::feeds::agent_owner_of(&self.context.engine.load().agents, &name)
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{name} is written by the source {source}; remove the source first"),
            ));
        }
        let target = name.clone();
        let removed = self
            .on_files(move |files| files.remove(FileKind::Agents, &target))
            .await?;
        if !removed {
            return Err(Refusal::not_found(format!("no set named {name}")));
        }
        self.reload_ip_sets().await?;
        self.activity.record(
            ActivityKind::Config,
            format!("Deleted the User-Agent set {name}"),
            Vec::new(),
        );
        Ok(self.agents_view())
    }

    pub(super) fn test_agent(&self, test: &AgentTest) -> Result<serde_json::Value, Refusal> {
        if test.user_agent.len() > MAX_TEST_AGENT_BYTES {
            return Err(Refusal::unprocessable("that User-Agent is too long"));
        }
        let snapshot = self.context.ip_sets.snapshot();
        let explained = snapshot.agents().explain(test.user_agent.trim().as_bytes());
        Ok(serde_json::json!({ "categories": explained }))
    }

    pub(super) async fn save_agent_sources(
        &self,
        settings: AgentsConfig,
    ) -> Result<AgentsView, Refusal> {
        let sources = crate::feeds::resolved_agent_sources(&settings);
        self.check_category_count(sources.iter().map(|source| source.category.as_str()))?;
        self.edit_config(move |config| {
            config.agents = settings;
            Ok(())
        })
        .await?;
        Ok(self.agents_view())
    }
}

impl Panel {
    pub(super) async fn agents_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["agents"]) => reply(Ok(self.agents_view())),
            (&Method::PUT, ["agents", "sources"]) => match json_body(req).await {
                Ok(settings) => reply(self.save_agent_sources(settings).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["agents", "test"]) => match json_body(req).await {
                Ok(test) => reply(self.test_agent(&test)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["agents", category, file]) => {
                reply(self.upload_agent_set(category, file, req).await)
            }
            (&Method::DELETE, ["agents", category, file]) => {
                reply(self.delete_agent_set(category, file).await)
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_names_keep_to_their_category_directory() {
        assert_eq!(
            split_file("partners", "acme.csv").ok(),
            Some(("acme".to_string(), "partners/acme.txt".to_string()))
        );
        assert_eq!(
            split_file("tool", "mine.txt")
                .ok()
                .map(|(_, name)| name)
                .as_deref(),
            Some("tool/mine.txt")
        );
        for (category, file) in [
            ("Partners", "a.txt"),
            ("partners", "../a.txt"),
            ("partners", ".a.txt"),
            ("partners", "a b.txt"),
            ("..", "a.txt"),
        ] {
            assert!(split_file(category, file).is_err(), "{category}/{file}");
        }
    }
}
