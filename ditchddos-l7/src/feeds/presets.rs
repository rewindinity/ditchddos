use super::schedule::{MIN_INTERVAL_SECS, Schedule};
use crate::cluster::FileKind;
use crate::config::{
    CsvLayout, CsvOptions, FeedCategory, FeedFormat, FeedLayer, FeedSchedule, FeedSourceConfig,
    FeedsConfig,
};
use std::collections::HashSet;

const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_MIN_PREFIX_V4: u8 = 8;
const DEFAULT_MIN_PREFIX_V6: u8 = 16;
const DEFAULT_SHRINK_MILLI: u32 = 500;
const MAX_SOURCES: usize = 64;
const MAX_URL_BYTES: usize = 2048;

pub struct Preset {
    pub name: &'static str,
    pub url: &'static str,
    pub category: FeedCategory,
    pub format: FeedFormat,
    pub every: &'static str,
    pub min_entries: u64,
    pub max_shrink_milli: u32,
    pub max_bytes: u64,
    /// Names the warning the panel shows where a list is known to be inexact: `vpn` or
    /// `datacenter`, both built from what networks a company holds, which misses some and lists
    /// addresses that changed hands.
    pub caution: Option<&'static str>,
}

/// Monitor lists matter most for the shrink guard: a truncated one would let a geoblock or a bad
/// network list drop the monitors, and the site would look down to the people watching it.
pub const PRESETS: [Preset; 12] = [
    // 103 lines of `wkN-M.hetrixtools.com <IPv4>` on 2026-11-05, with ETag and Last-Modified.
    Preset {
        name: "hetrixtools",
        url: "https://hetrixtools.com/resources/uptime-monitor-ips.txt",
        category: FeedCategory::Uptime,
        format: FeedFormat::Columns,
        every: "12h",
        min_entries: 50,
        max_shrink_milli: 500,
        max_bytes: 1024 * 1024,
        caution: None,
    },
    // 206 addresses, both families, with ETag, on 2026-11-05. `uptimerobot.com/inc/files/ips/`
    // is the older path to the same list.
    Preset {
        name: "uptimerobot",
        url: "https://cdn.uptimerobot.com/api/IPv4andIPv6.txt",
        category: FeedCategory::Uptime,
        format: FeedFormat::Plain,
        every: "12h",
        min_entries: 50,
        max_shrink_milli: 500,
        max_bytes: 1024 * 1024,
        caution: None,
    },
    // Exactly 50 addresses and no validators on 2026-11-05, so a floor of 50 would refuse the
    // list the first time a monitor is retired; the shrink guard still catches a truncated one.
    Preset {
        name: "betterstack",
        url: "https://incidents.betterstack.com/ips.txt",
        category: FeedCategory::Uptime,
        format: FeedFormat::Plain,
        every: "12h",
        min_entries: 25,
        max_shrink_milli: 500,
        max_bytes: 1024 * 1024,
        caution: None,
    },
    // 67.1 MB, 4,666,927 lines, 2,956 of them IPv6, with an ETag, on 2026-11-06. Already
    // aggregated: the guards leave about as many prefixes as it lists.
    Preset {
        name: "bitwire_inbound",
        url: "https://raw.githubusercontent.com/bitwire-it/ipblocklist/refs/heads/main/inbound.txt",
        category: FeedCategory::Malicious,
        format: FeedFormat::Plain,
        every: "6h",
        min_entries: 100_000,
        max_shrink_milli: 500,
        max_bytes: 128 * 1024 * 1024,
        caution: None,
    },
    // 317 prefixes, both families, 21.8 kB with Last-Modified, on 2026-11-10. The older
    // `search/apis/ipranges/googlebot.json` path redirects here.
    Preset {
        name: "googlebot",
        url: "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
        category: FeedCategory::Bots,
        format: FeedFormat::Json,
        every: "24h",
        min_entries: 150,
        max_shrink_milli: 500,
        max_bytes: 1024 * 1024,
        caution: None,
    },
    // 29 IPv4 prefixes with ETag on 2026-11-10.
    Preset {
        name: "bingbot",
        url: "https://www.bing.com/toolbox/bingbot.json",
        category: FeedCategory::Bots,
        format: FeedFormat::Json,
        every: "24h",
        min_entries: 15,
        max_shrink_milli: 500,
        max_bytes: 1024 * 1024,
        caution: None,
    },
    // From mthcht/awesome-lists (MIT), CSV with a `dest_ip` header. Bad networks only in the sense
    // that a domain may want to treat them apart: until a domain's `malicious_rules` names one, the
    // default action for listed networks applies. Tor exit relays: 7,906 rows,
    // 2,174 distinct addresses of both families, 139 kB with an ETag, on 2026-11-15.
    Preset {
        name: "tor_exit",
        url: "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/TOR/only_tor_exit_nodes_IP_list.csv",
        category: FeedCategory::Malicious,
        format: FeedFormat::Columns,
        every: "6h",
        min_entries: 1000,
        max_shrink_milli: 500,
        max_bytes: 8 * 1024 * 1024,
        caution: None,
    },
    // Open HTTP and SOCKS proxies gathered from public lists: 19,038 rows, 13,849 distinct
    // addresses, 1.17 MB with an ETag, on 2026-11-15. They come and go by the hour, so the shrink
    // guard is looser than for other lists.
    Preset {
        name: "open_proxies",
        url: "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/PROXY/ALL_PROXY_Lists.csv",
        category: FeedCategory::Malicious,
        format: FeedFormat::Columns,
        every: "12h",
        min_entries: 3000,
        max_shrink_milli: 250,
        max_bytes: 16 * 1024 * 1024,
        caution: None,
    },
    // NordVPN servers: 7,131 rows, 7,031 distinct addresses, 782 kB with an ETag, on 2026-11-15.
    Preset {
        name: "nordvpn",
        url: "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/VPN/NordVPN/nordvpn_ips_list.csv",
        category: FeedCategory::Malicious,
        format: FeedFormat::Columns,
        every: "24h",
        min_entries: 3000,
        max_shrink_milli: 500,
        max_bytes: 8 * 1024 * 1024,
        caution: None,
    },
    // X4BNet/lists_vpn, which states no licence, so it is fetched by each node and never bundled.
    // VPN providers: 11,309 IPv4 prefixes, 186 kB with an ETag, on 2026-12-07.
    Preset {
        name: "x4b_vpn_v4",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
        category: FeedCategory::Malicious,
        format: FeedFormat::Plain,
        every: "24h",
        min_entries: 5000,
        max_shrink_milli: 500,
        max_bytes: 8 * 1024 * 1024,
        caution: Some("vpn"),
    },
    // 732 IPv6 prefixes, 13 kB, on 2026-12-07.
    Preset {
        name: "x4b_vpn_v6",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
        category: FeedCategory::Malicious,
        format: FeedFormat::Plain,
        every: "24h",
        min_entries: 300,
        max_shrink_milli: 500,
        max_bytes: 4 * 1024 * 1024,
        caution: Some("vpn"),
    },
    // Hosting and cloud networks, VPN ones included: 45,924 IPv4 prefixes, 720 kB, on 2026-12-07.
    Preset {
        name: "x4b_datacenter_v4",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
        category: FeedCategory::Malicious,
        format: FeedFormat::Plain,
        every: "24h",
        min_entries: 20000,
        max_shrink_milli: 500,
        max_bytes: 16 * 1024 * 1024,
        caution: Some("datacenter"),
    },
];

#[must_use]
pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|preset| preset.name == name)
}

/// A source with its preset applied and every field checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSource {
    pub name: String,
    pub preset: Option<&'static str>,
    pub category: FeedCategory,
    pub url: String,
    pub format: FeedFormat,
    pub schedule: Schedule,
    /// As written, or the preset's default.
    pub schedule_config: FeedSchedule,
    pub allow_insecure: bool,
    pub max_bytes: u64,
    pub min_prefix_v4: u8,
    pub min_prefix_v6: u8,
    pub min_entries: u64,
    pub max_shrink_milli: u32,
    pub xdp_only: bool,
    pub csv: CsvOptions,
}

impl ResolvedSource {
    /// A vendor download URL carries its licence key, so it is never shown, logged or written.
    #[must_use]
    pub const fn secret_url(&self) -> bool {
        self.format.is_country_database()
    }

    #[must_use]
    pub fn shown_url(&self) -> String {
        if self.secret_url() {
            redacted_url(&self.url)
        } else {
            self.url.clone()
        }
    }

    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.cidr", self.name)
    }

    #[must_use]
    pub const fn file_kind(&self) -> FileKind {
        file_kind(self.category)
    }
}

#[must_use]
pub const fn file_kind(category: FeedCategory) -> FileKind {
    match category {
        FeedCategory::Uptime => FileKind::Uptime,
        FeedCategory::Malicious => FileKind::Malicious,
        FeedCategory::Geoip => FileKind::Geoip,
        FeedCategory::Proxies => FileKind::Proxies,
        FeedCategory::Bots => FileKind::Bots,
    }
}

pub fn resolve(source: &FeedSourceConfig) -> Result<ResolvedSource, String> {
    let name = &source.name;
    let context = |error: String| format!("feeds.sources `{name}`: {error}");
    if !FileKind::Malicious.accepts_name(&format!("{name}.cidr")) || name.contains('.') {
        return Err(context(
            "a name is letters, digits, dashes and underscores".to_string(),
        ));
    }
    let preset = match &source.preset {
        Some(wanted) => Some(preset(wanted).ok_or_else(|| {
            let known: Vec<&str> = PRESETS.iter().map(|preset| preset.name).collect();
            context(format!(
                "unknown preset `{wanted}`; known presets are {}",
                known.join(", ")
            ))
        })?),
        None => None,
    };

    let url = source
        .url
        .clone()
        .or_else(|| preset.map(|preset| preset.url.to_string()))
        .ok_or_else(|| context("needs a `url` or a `preset`".to_string()))?;
    super::fetch::FeedUrl::parse(&url).map_err(context)?;
    if url.len() > MAX_URL_BYTES {
        return Err(context("the URL is too long".to_string()));
    }
    if !url.starts_with("https://") && !source.allow_insecure {
        return Err(context(
            "only HTTPS is fetched unless `allow_insecure` is true".to_string(),
        ));
    }
    let category = source
        .category
        .or_else(|| preset.map(|preset| preset.category))
        .ok_or_else(|| context("needs a `category`".to_string()))?;
    let format = source
        .format
        .or_else(|| preset.map(|preset| preset.format))
        .unwrap_or(FeedFormat::Plain);
    let schedule = match (&source.schedule, preset) {
        (Some(schedule), _) => schedule.clone(),
        (None, Some(preset)) => FeedSchedule::Every(preset.every.to_string()),
        (None, None) => FeedSchedule::Manual,
    };
    let schedule_config = schedule;
    let schedule = check_schedule(
        &schedule_config,
        crate::challenge::unix_now() as i64,
        MIN_INTERVAL_SECS,
    )
    .map_err(context)?;

    let max_bytes = source
        .max_bytes
        .or_else(|| preset.map(|preset| preset.max_bytes))
        .unwrap_or(DEFAULT_MAX_BYTES);
    if max_bytes == 0 || max_bytes > MAX_MAX_BYTES {
        return Err(context(format!(
            "`max_bytes` must be between 1 and {MAX_MAX_BYTES}"
        )));
    }
    let min_prefix_v4 = source.min_prefix_v4.unwrap_or(DEFAULT_MIN_PREFIX_V4);
    let min_prefix_v6 = source.min_prefix_v6.unwrap_or(DEFAULT_MIN_PREFIX_V6);
    if min_prefix_v4 > 32 || min_prefix_v6 > 128 {
        return Err(context(
            "`min_prefix_v4` is at most 32 and `min_prefix_v6` at most 128".to_string(),
        ));
    }
    let max_shrink_milli = source
        .max_shrink_ratio
        .map(|ratio| ratio.milli())
        .or_else(|| preset.map(|preset| preset.max_shrink_milli))
        .unwrap_or(DEFAULT_SHRINK_MILLI);
    if max_shrink_milli > 1000 {
        return Err(context("`max_shrink_ratio` is at most 1".to_string()));
    }

    if let Some(layers) = &source.layers {
        if !layers.contains(&FeedLayer::Xdp) {
            return Err(context(
                "`layers` must include \"xdp\"; leave it out to load the list everywhere"
                    .to_string(),
            ));
        }
        if !category.drops() && !layers.contains(&FeedLayer::L7) {
            return Err(context(
                "only malicious and geoip lists can be XDP-only".to_string(),
            ));
        }
    }
    if format.is_country_database() && category != FeedCategory::Geoip {
        return Err(context(format!(
            "the {} format fills country sets, so its category is geoip",
            if format == FeedFormat::Csv {
                "csv"
            } else {
                "archive"
            }
        )));
    }
    if format.is_country_database() && source.xdp_only() {
        return Err(context("a country database cannot be XDP-only".to_string()));
    }
    let csv = source.csv.unwrap_or_default();
    if source.csv.is_some() && format != FeedFormat::Csv {
        return Err(context("`csv` applies to the csv format only".to_string()));
    }
    if format == FeedFormat::Csv {
        check_csv(&csv).map_err(context)?;
    }

    Ok(ResolvedSource {
        name: name.clone(),
        preset: preset.map(|preset| preset.name),
        category,
        url,
        format,
        schedule,
        schedule_config,
        allow_insecure: source.allow_insecure,
        max_bytes,
        min_prefix_v4,
        min_prefix_v6,
        min_entries: source
            .min_entries
            .or_else(|| preset.map(|preset| preset.min_entries))
            .unwrap_or(1)
            .max(1),
        max_shrink_milli,
        xdp_only: source.xdp_only(),
        csv,
    })
}

pub fn check_csv(csv: &CsvOptions) -> Result<(), String> {
    let columns = [csv.network, csv.start, csv.end, csv.country];
    if csv.layout != CsvLayout::Custom {
        return match columns.iter().any(Option::is_some) || csv.header {
            true => Err("columns and `header` apply to the custom layout only".to_string()),
            false => Ok(()),
        };
    }
    if columns.iter().flatten().any(|column| *column == 0) {
        return Err("CSV columns count from 1".to_string());
    }
    match (csv.network, csv.start, csv.end, csv.country) {
        (_, _, _, None) => Err("a custom CSV layout needs a `country` column".to_string()),
        (Some(_), None, None, Some(_)) | (None, Some(_), Some(_), Some(_)) => Ok(()),
        _ => Err("a custom CSV layout names `network`, or `start` and `end`".to_string()),
    }
}

/// Scheme and host only.
#[must_use]
pub fn redacted_url(url: &str) -> String {
    match super::fetch::FeedUrl::parse(url) {
        Ok(parsed) => format!(
            "{}://{}/…",
            if parsed.https { "https" } else { "http" },
            parsed.host
        ),
        Err(_) => "<redacted>".to_string(),
    }
}

/// Every source resolves, and no two write the same file.
/// What a schedule must satisfy: it parses, runs at all, and never more often than `min_secs`,
/// which is [`MIN_INTERVAL_SECS`] for a feed and longer for the RIPEstat jobs.
pub fn check_schedule(
    schedule: &FeedSchedule,
    now: i64,
    min_secs: u64,
) -> Result<Schedule, String> {
    let parsed = Schedule::parse(schedule)?;
    if parsed != Schedule::Manual {
        match parsed.shortest_gap(now) {
            None => return Err("it never runs".to_string()),
            Some(gap) if gap < min_secs => {
                return Err(format!(
                    "it runs {} apart, and the minimum is {}",
                    span(gap),
                    span(min_secs)
                ));
            }
            Some(_) => {}
        }
    }
    Ok(parsed)
}

fn span(secs: u64) -> String {
    let (count, unit) = if secs >= 3600 && secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else {
        (secs / 60, "minute")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

pub fn preview_schedule(
    schedule: &FeedSchedule,
    now: i64,
    min_secs: u64,
    count: usize,
) -> Result<Vec<i64>, String> {
    let parsed = check_schedule(schedule, now, min_secs)?;
    let mut runs = Vec::with_capacity(count);
    let mut after = now;
    while runs.len() < count
        && let Some(next) = parsed.next_after(after)
    {
        runs.push(next);
        after = next;
    }
    Ok(runs)
}

pub fn validate_feeds(config: &FeedsConfig) -> Result<(), String> {
    if config.sources.len() > MAX_SOURCES {
        return Err(format!("feeds.sources holds at most {MAX_SOURCES} sources"));
    }
    let mut names = HashSet::new();
    for source in &config.sources {
        resolve(source)?;
        if source.name.eq_ignore_ascii_case(super::countries::JOB)
            || source.name.eq_ignore_ascii_case(super::asn::JOB)
        {
            return Err(format!(
                "feeds.sources: `{}` names a RIPEstat job; choose another name",
                source.name
            ));
        }
        if !names.insert(source.name.to_ascii_lowercase()) {
            return Err(format!(
                "feeds.sources names `{}` twice; names ignore case",
                source.name
            ));
        }
    }
    super::countries::resolve_countries(config)?;
    super::asn::resolve_asns(config).map(drop)
}

/// The sources that resolve, in configuration order. A configuration that passed
/// `validate_config` resolves whole.
#[must_use]
pub fn resolved_sources(config: &FeedsConfig) -> Vec<ResolvedSource> {
    config
        .sources
        .iter()
        .filter_map(|source| resolve(source).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ratio;

    fn source(name: &str) -> FeedSourceConfig {
        FeedSourceConfig {
            url: Some("https://lists.example/monitors.txt".into()),
            category: Some(FeedCategory::Uptime),
            ..FeedSourceConfig::from_preset(name, "x")
        }
    }

    #[test]
    fn a_preset_fills_every_field_and_overrides_win() {
        let resolved =
            resolve(&FeedSourceConfig::from_preset("hetrixtools", "hetrixtools")).expect("preset");
        assert_eq!(resolved.category, FeedCategory::Uptime);
        assert_eq!(resolved.format, FeedFormat::Columns);
        assert_eq!(resolved.schedule, Schedule::Every(12 * 3600));
        assert_eq!((resolved.min_entries, resolved.max_shrink_milli), (50, 500));
        assert_eq!(resolved.file_name(), "hetrixtools.cidr");

        let mut custom = FeedSourceConfig::from_preset("monitors", "uptimerobot");
        custom.schedule = Some(FeedSchedule::Manual);
        custom.min_entries = Some(10);
        custom.max_shrink_ratio = Some(Ratio::from_milli(800));
        let resolved = resolve(&custom).expect("overridden");
        assert_eq!(resolved.schedule, Schedule::Manual);
        assert_eq!((resolved.min_entries, resolved.max_shrink_milli), (10, 800));
        assert!(resolved.url.contains("uptimerobot"));
    }

    #[test]
    fn a_source_without_a_preset_needs_url_and_category() {
        let mut plain = source("own");
        plain.preset = None;
        let resolved = resolve(&plain).expect("own list");
        assert_eq!(resolved.schedule, Schedule::Manual);
        assert_eq!(resolved.format, FeedFormat::Plain);
        assert_eq!((resolved.min_prefix_v4, resolved.min_prefix_v6), (8, 16));
        assert_eq!(resolved.max_bytes, DEFAULT_MAX_BYTES);

        plain.category = None;
        assert!(resolve(&plain).expect_err("category").contains("category"));
        plain.url = None;
        assert!(resolve(&plain).expect_err("url").contains("url"));
    }

    #[test]
    fn unsafe_or_malformed_sources_are_refused() {
        type Change = fn(&mut FeedSourceConfig);
        let cases: [(Change, &str); 9] = [
            (|s| s.preset = Some("nope".into()), "unknown preset"),
            (|s| s.name = "../x".into(), "name"),
            (|s| s.name = "a.b".into(), "name"),
            (|s| s.url = Some("http://lists.example/x".into()), "HTTPS"),
            (|s| s.url = Some("ftp://lists.example/x".into()), "http"),
            (
                |s| s.schedule = Some(FeedSchedule::Every("5m".into())),
                "minimum",
            ),
            (
                |s| {
                    s.schedule = Some(FeedSchedule::Cron {
                        expression: "*/5 * * * *".into(),
                        zone: crate::config::CronZone::Utc,
                    });
                },
                "minimum",
            ),
            (|s| s.min_prefix_v4 = Some(33), "min_prefix_v4"),
            (|s| s.max_bytes = Some(0), "max_bytes"),
        ];
        for (change, needle) in cases {
            let mut candidate = source("own");
            candidate.preset = None;
            change(&mut candidate);
            let err = resolve(&candidate).expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }

        let mut insecure = source("own");
        insecure.preset = None;
        insecure.url = Some("http://127.0.0.1:8080/x".into());
        insecure.allow_insecure = true;
        resolve(&insecure).expect("allowed in plain text");
    }

    #[test]
    fn names_must_differ_without_case() {
        let mut first = source("Monitors");
        first.preset = None;
        let mut second = first.clone();
        second.name = "monitors".into();
        let config = FeedsConfig {
            sources: vec![first, second],
            ..FeedsConfig::default()
        };
        assert!(
            validate_feeds(&config)
                .expect_err("twice")
                .contains("twice")
        );
    }
}
