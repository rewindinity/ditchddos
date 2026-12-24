use super::Panel;
use super::api::{non_empty, query_param};
use super::tokens::TokenGrant;
use crate::cluster::NodeStatus;
use crate::config::ConfigEngine;
use crate::ipset::parse_cidr_entry;
use crate::postgres_tls::{PostgresConnectError, PostgresUrl};
use crate::server::admin::{ApiResponse, Refusal, reply};
use crate::telemetry::ensure_schema;
use http::{Method, Request, StatusCode, Uri};
use hyper::body::Incoming;
use serde::Serialize;
use serde_json::json;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};
use tokio_postgres::Client;

const QUERY_TIMEOUT: Duration = Duration::from_secs(6);
/// One flush interval, which is the resolution the data has.
pub(super) const BUCKET_SECS: u64 = 10;
const LIVE_WINDOW_SECS: u64 = 15 * 60;
pub(super) const MAX_LOG_ROWS: i64 = 200;

#[derive(Debug, Error)]
pub(super) enum StatsError {
    #[error("no telemetry database is configured")]
    NoDatabase,

    #[error("the telemetry database did not answer in time")]
    Timeout,

    #[error("telemetry database error: {0}")]
    Database(#[from] tokio_postgres::Error),

    #[error(transparent)]
    Connect(#[from] PostgresConnectError),
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(super) struct Summary {
    pub(super) total: i64,
    pub(super) pass: i64,
    pub(super) drop: i64,
    pub(super) fulldrop: i64,
    pub(super) challenge: i64,
    pub(super) bytes: i64,
    /// Requests over TLS or QUIC, post-quantum ones included.
    pub(super) tls: i64,
    /// Requests whose connection used a post-quantum key exchange.
    pub(super) pq: i64,
}

/// The sums every query over the totals reads, in [`Summary`] order.
const SUMS: &str = "coalesce(sum(total_requests), 0)::BIGINT,
                    coalesce(sum(pass_count), 0)::BIGINT,
                    coalesce(sum(drop_count), 0)::BIGINT,
                    coalesce(sum(fulldrop_count), 0)::BIGINT,
                    coalesce(sum(challenge_count), 0)::BIGINT,
                    coalesce(sum(bytes_transferred), 0)::BIGINT,
                    coalesce(sum(tls_requests), 0)::BIGINT,
                    coalesce(sum(pq_requests), 0)::BIGINT";

impl Summary {
    fn from_row(row: &tokio_postgres::Row, first: usize) -> Self {
        Self {
            total: row.get(first),
            pass: row.get(first + 1),
            drop: row.get(first + 2),
            fulldrop: row.get(first + 3),
            challenge: row.get(first + 4),
            bytes: row.get(first + 5),
            tls: row.get(first + 6),
            pq: row.get(first + 7),
        }
    }
}

/// Where a range is read from: the 10-second windows while they are kept, the hourly totals
/// beyond that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Windows,
    Hourly,
}

impl Source {
    /// The windows answer every range they still hold; `0` keeps them forever.
    pub(super) const fn for_range(hours: u32, windows_kept_hours: u32) -> Self {
        if windows_kept_hours == 0 || hours <= windows_kept_hours {
            Self::Windows
        } else {
            Self::Hourly
        }
    }

    const fn table(self) -> &'static str {
        match self {
            Self::Windows => "stats_overall",
            Self::Hourly => "stats_hourly",
        }
    }

    /// The moment a row counts at.
    const fn time(self) -> &'static str {
        match self {
            Self::Windows => "window_end",
            Self::Hourly => "hour",
        }
    }

    /// `{table}` and `{time}` filled in; both are fixed names, never input.
    fn sql(self, template: &str) -> String {
        template
            .replace("{table}", self.table())
            .replace("{time}", self.time())
            .replace("{sums}", SUMS)
    }
}

/// Longer ranges than the panel ever needed before v0.0.5, up to a year and its comparison.
pub(super) fn stats_hours(uri: &Uri) -> u32 {
    query_param(uri, "hours")
        .and_then(|hours| hours.parse::<u32>().ok())
        .unwrap_or(24)
        .clamp(1, MAX_STATS_HOURS)
}

pub(super) const MAX_STATS_HOURS: u32 = 24 * 400;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub(super) struct Point {
    pub(super) t: u64,
    pub(super) allowed: f64,
    pub(super) blocked: f64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DomainSeries {
    pub(super) domain: String,
    pub(super) series: Vec<Point>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(super) struct AnalyticsPoint {
    t: u64,
    allowed: i64,
    blocked: i64,
    challenged: i64,
    bytes: i64,
    tls: i64,
    pq: i64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DomainTotals {
    domain: String,
    total: i64,
    blocked: i64,
    challenged: i64,
    bytes: i64,
    tls: i64,
    pq: i64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct NodeTotals {
    node_id: String,
    #[serde(flatten)]
    totals: Summary,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TopEntry {
    key: String,
    count: i64,
    /// Requests the WAF did not pass.
    stopped: i64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Analytics {
    bucket_secs: u64,
    source: Source,
    series: Vec<AnalyticsPoint>,
    /// This range and the one of the same length before it.
    summary: Summary,
    previous: Summary,
    domains: Vec<DomainTotals>,
    nodes: Vec<NodeTotals>,
    top: std::collections::BTreeMap<&'static str, Vec<TopEntry>>,
    /// Requests from addresses no country set held when they were recorded.
    unlocated: Unlocated,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub(super) struct Unlocated {
    count: i64,
    stopped: i64,
}

const TOP_NAMES: [&str; 8] = [
    "countries",
    "asns",
    "clients",
    "paths",
    "rules",
    "statuses",
    "actions",
    "key_exchanges",
];

/// Every top list in one scan of the logs. `GROUPING()` has one bit per column, set for the columns
/// a row is not grouped by, so each row's list is the one bit left clear. The countries, list 127,
/// come whole: the panel draws them on a map. Theirs is also the only list to keep its null key, the
/// requests without a country.
const TOP_QUERY: &str = r#"
    SELECT list, key, total, stopped FROM (
        SELECT list, key, total, stopped,
               row_number() OVER (PARTITION BY list ORDER BY stopped DESC, total DESC) AS rank
        FROM (
            SELECT GROUPING(country_code, asn, client, url_path, matched_rule_id, status,
                            action_taken, key_exchange) AS list,
                   coalesce(country_code, asn, client, url_path, matched_rule_id, status,
                            action_taken, key_exchange) AS key,
                   count(*)::BIGINT AS total,
                   count(*) FILTER (WHERE action_taken <> 'pass')::BIGINT AS stopped
            FROM (
                SELECT country_code, asn, host(client_ip) AS client, url_path, matched_rule_id,
                       status_code::TEXT AS status, action_taken, key_exchange
                FROM stats_full_logs
                WHERE "timestamp" >= now() - make_interval(hours => $1)
                  AND ($2::TEXT IS NULL OR domain = $2)
            ) AS scoped
            GROUP BY GROUPING SETS ((country_code), (asn), (client), (url_path),
                                    (matched_rule_id), (status), (action_taken), (key_exchange))
        ) AS grouped
        WHERE key IS NOT NULL OR list = 127
    ) AS ranked
    WHERE rank <= CASE list WHEN 127 THEN 250 ELSE 10 END
    ORDER BY list, rank
"#;

fn top_entries(
    rows: &[tokio_postgres::Row],
) -> (
    std::collections::BTreeMap<&'static str, Vec<TopEntry>>,
    Unlocated,
) {
    let mut unlocated = Unlocated::default();
    let mut top: std::collections::BTreeMap<&'static str, Vec<TopEntry>> =
        TOP_NAMES.iter().map(|name| (*name, Vec::new())).collect();
    for row in rows {
        let list: i32 = row.get(0);
        let grouped = !list & 0xff;
        if grouped.count_ones() != 1 {
            continue;
        }
        let Some(key) = row.get(1) else {
            unlocated = Unlocated {
                count: row.get(2),
                stopped: row.get(3),
            };
            continue;
        };
        let index = TOP_NAMES.len() - 1 - grouped.trailing_zeros() as usize;
        if let Some(entries) = top.get_mut(TOP_NAMES[index]) {
            entries.push(TopEntry {
                key,
                count: row.get(2),
                stopped: row.get(3),
            });
        }
    }
    (top, unlocated)
}

/// About 100 to 300 points whatever the window, on steps a person reads easily.
pub(super) fn analytics_bucket(hours: u32) -> i32 {
    match hours {
        0..=1 => 60,
        2..=6 => 120,
        7..=24 => 600,
        25..=72 => 1800,
        73..=336 => 3600,
        337..=2160 => 6 * 3600,
        _ => 24 * 3600,
    }
}

#[derive(Debug, Default)]
pub(super) struct LogFilter {
    pub(super) domain: Option<String>,
    pub(super) client: Option<String>,
    pub(super) path: Option<String>,
    pub(super) country: Option<String>,
    pub(super) asn: Option<String>,
    pub(super) action: Option<String>,
    pub(super) rule: Option<String>,
    /// Only the last hours, which bounds the search when few rows match.
    pub(super) hours: Option<i32>,
    pub(super) before_id: Option<i64>,
    pub(super) limit: i64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct LogRow {
    id: i64,
    timestamp: u64,
    node_id: String,
    domain: String,
    client_ip: String,
    country_code: Option<String>,
    asn: Option<String>,
    method: String,
    url_path: String,
    user_agent: Option<String>,
    ja4_hash: Option<String>,
    action_taken: String,
    matched_rule_id: Option<String>,
    status_code: i16,
    proxy_ip: Option<String>,
    key_exchange: Option<String>,
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Lays rows on a fixed grid of finished buckets: a quiet moment has to read as zero and not as a
/// line drawn straight across it, and the newest bucket is left out because it is still filling.
pub(super) fn fill_series(rows: &[(u64, i64, i64)], now: u64) -> Vec<Point> {
    let end = now - now % BUCKET_SECS;
    let start = end.saturating_sub(LIVE_WINDOW_SECS);
    let rate = |count: i64| count as f64 / BUCKET_SECS as f64;

    (start..end)
        .step_by(BUCKET_SECS as usize)
        .map(|t| {
            let (allowed, blocked) = rows
                .iter()
                .filter(|row| row.0 == t)
                .fold((0, 0), |sum, row| (sum.0 + row.1, sum.1 + row.2));
            Point {
                t,
                allowed: rate(allowed),
                blocked: rate(blocked),
            }
        })
        .collect()
}

/// The telemetry writer and the configuration table share the server's connections with these.
const MAX_CONNECTIONS: usize = 4;

/// Reads what the telemetry pipeline stored. One connection is kept for the next query; others are
/// opened only while several queries run at once.
pub(super) struct Stats {
    engine: ConfigEngine,
    connection: Mutex<Option<(String, Client)>>,
    open: Semaphore,
}

struct Held<'a> {
    client: Client,
    url: String,
    _open: SemaphorePermit<'a>,
}

impl std::ops::Deref for Held<'_> {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.client
    }
}

impl Stats {
    pub(super) fn new(engine: ConfigEngine) -> Self {
        Self {
            engine,
            connection: Mutex::new(None),
            open: Semaphore::new(MAX_CONNECTIONS),
        }
    }

    async fn connect(url: &str) -> Result<Client, StatsError> {
        let client = PostgresUrl::parse(url)
            .map_err(PostgresConnectError::from)?
            .connect_spawned("panel statistics")
            .await?;

        // A database that has never received telemetry should read as empty, not as broken.
        ensure_schema(&client, url).await?;
        client.batch_execute("SET statement_timeout = 5000").await?;
        Ok(client)
    }

    /// The connection stays out of its slot until a query succeeds, so that one left in an unknown
    /// state by a timeout is never reused.
    async fn take_client(&self) -> Result<Held<'_>, StatsError> {
        let open = tokio::time::timeout(QUERY_TIMEOUT, self.open.acquire())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(StatsError::Timeout)?;
        let url = self
            .engine
            .load()
            .telemetry_postgres_url()
            .map(str::to_owned)
            .ok_or(StatsError::NoDatabase)?;

        let kept = self.connection.lock().await.take();
        let client = match kept {
            Some((known, client)) if known == url && !client.is_closed() => client,
            _ => tokio::time::timeout(QUERY_TIMEOUT, Self::connect(&url))
                .await
                .map_err(|_| StatsError::Timeout)??,
        };
        Ok(Held {
            client,
            url,
            _open: open,
        })
    }

    async fn keep_client(&self, held: Held<'_>) {
        *self.connection.lock().await = Some((held.url, held.client));
    }

    pub(super) fn source(&self, hours: u32) -> Source {
        Source::for_range(hours, self.engine.load().telemetry.overall_retention_hours)
    }

    pub(super) async fn overview(
        &self,
        hours: u32,
        domain: Option<&str>,
    ) -> Result<(Summary, Vec<Point>), StatsError> {
        let totals_sql = self.source(hours).sql(
            "SELECT {sums} FROM {table}
             WHERE {time} >= now() - make_interval(hours => $1)
               AND ($2::TEXT IS NULL OR domain = $2)",
        );
        let hours = i32::try_from(hours).unwrap_or(i32::MAX);
        let client = self.take_client().await?;
        let queries = async {
            let totals = client.query_one(&totals_sql, &[&hours, &domain]).await?;
            let bucket_secs = BUCKET_SECS as i32;
            let span_secs = (LIVE_WINDOW_SECS + BUCKET_SECS) as f64;
            let buckets = client
                .query(
                    "SELECT (floor(extract(epoch FROM window_end) / $1::INT) * $1::INT)::BIGINT,
                            sum(pass_count)::BIGINT,
                            sum(drop_count + fulldrop_count + challenge_count)::BIGINT
                     FROM stats_overall
                     WHERE window_end >= now() - make_interval(secs => $2)
                       AND ($3::TEXT IS NULL OR domain = $3)
                     GROUP BY 1",
                    &[&bucket_secs, &span_secs, &domain],
                )
                .await?;
            Ok::<_, tokio_postgres::Error>((totals, buckets))
        };

        let (totals, buckets) = tokio::time::timeout(QUERY_TIMEOUT, queries)
            .await
            .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;

        let summary = Summary::from_row(&totals, 0);
        let rows: Vec<(u64, i64, i64)> = buckets
            .iter()
            .map(|row| {
                let bucket: i64 = row.get(0);
                (u64::try_from(bucket).unwrap_or(0), row.get(1), row.get(2))
            })
            .collect();
        Ok((summary, fill_series(&rows, unix_secs(SystemTime::now()))))
    }

    /// Every domain's totals over the last `hours`.
    pub(super) async fn totals(&self, hours: u32) -> Result<Summary, StatsError> {
        let sql = self
            .source(hours)
            .sql("SELECT {sums} FROM {table} WHERE {time} >= now() - make_interval(hours => $1)");
        let hours = i32::try_from(hours).unwrap_or(i32::MAX);
        let client = self.take_client().await?;
        let row = tokio::time::timeout(QUERY_TIMEOUT, client.query_one(&sql, &[&hours]))
            .await
            .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;
        Ok(Summary::from_row(&row, 0))
    }

    /// The live window of every domain at once, for the small charts beside each one.
    pub(super) async fn domain_series(&self) -> Result<Vec<DomainSeries>, StatsError> {
        let client = self.take_client().await?;
        let bucket_secs = BUCKET_SECS as i32;
        let span_secs = (LIVE_WINDOW_SECS + BUCKET_SECS) as f64;
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&bucket_secs, &span_secs];
        let query = client.query(
            "SELECT domain,
                    (floor(extract(epoch FROM window_end) / $1::INT) * $1::INT)::BIGINT,
                    sum(pass_count)::BIGINT,
                    sum(drop_count + fulldrop_count + challenge_count)::BIGINT
             FROM stats_overall
             WHERE window_end >= now() - make_interval(secs => $2)
             GROUP BY 1, 2",
            &params,
        );
        let rows = tokio::time::timeout(QUERY_TIMEOUT, query)
            .await
            .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;

        let mut by_domain: std::collections::BTreeMap<String, Vec<(u64, i64, i64)>> =
            std::collections::BTreeMap::new();
        for row in &rows {
            let bucket: i64 = row.get(1);
            by_domain.entry(row.get(0)).or_default().push((
                u64::try_from(bucket).unwrap_or(0),
                row.get(2),
                row.get(3),
            ));
        }
        let now = unix_secs(SystemTime::now());
        Ok(by_domain
            .into_iter()
            .map(|(domain, rows)| DomainSeries {
                domain,
                series: fill_series(&rows, now),
            })
            .collect())
    }

    /// Deeper than the overview: a coarser series over the whole window, the same totals for the
    /// range before it, totals per domain and per node, and what the request logs say about who
    /// was stopped, which only `full` telemetry records.
    pub(super) async fn analytics(
        &self,
        hours: u32,
        domain: Option<&str>,
    ) -> Result<Analytics, StatsError> {
        let source = self.source(hours);
        let earlier = self.source(hours.saturating_mul(2));
        // The hourly totals have nothing finer than an hour to lay out.
        let bucket_secs = match source {
            Source::Windows => analytics_bucket(hours),
            Source::Hourly => analytics_bucket(hours).max(3600),
        };
        let series_sql = source.sql(
            "SELECT (floor(extract(epoch FROM {time}) / $1::INT) * $1::INT)::BIGINT,
                    sum(pass_count)::BIGINT,
                    sum(drop_count + fulldrop_count)::BIGINT,
                    sum(challenge_count)::BIGINT,
                    sum(bytes_transferred)::BIGINT,
                    sum(tls_requests)::BIGINT,
                    sum(pq_requests)::BIGINT
             FROM {table}
             WHERE {time} >= now() - make_interval(hours => $2)
               AND ($3::TEXT IS NULL OR domain = $3)
             GROUP BY 1 ORDER BY 1",
        );
        let totals_sql = source.sql(
            "SELECT {sums} FROM {table}
             WHERE {time} >= now() - make_interval(hours => $1)
               AND ($2::TEXT IS NULL OR domain = $2)",
        );
        let previous_sql = earlier.sql(
            "SELECT {sums} FROM {table}
             WHERE {time} >= now() - make_interval(hours => $1 * 2)
               AND {time} < now() - make_interval(hours => $1)
               AND ($2::TEXT IS NULL OR domain = $2)",
        );
        let domains_sql = source.sql(
            "SELECT domain,
                    sum(total_requests)::BIGINT,
                    sum(drop_count + fulldrop_count)::BIGINT,
                    sum(challenge_count)::BIGINT,
                    sum(bytes_transferred)::BIGINT,
                    sum(tls_requests)::BIGINT,
                    sum(pq_requests)::BIGINT
             FROM {table}
             WHERE {time} >= now() - make_interval(hours => $1)
               AND ($2::TEXT IS NULL OR domain = $2)
             GROUP BY 1 ORDER BY 2 DESC LIMIT 200",
        );
        let nodes_sql = source.sql(
            "SELECT node_id, {sums} FROM {table}
             WHERE {time} >= now() - make_interval(hours => $1)
               AND ($2::TEXT IS NULL OR domain = $2)
             GROUP BY 1 ORDER BY 2 DESC LIMIT 100",
        );
        let hours = i32::try_from(hours).unwrap_or(i32::MAX);
        let client = self.take_client().await?;
        let queries = async {
            let series = client
                .query(&series_sql, &[&bucket_secs, &hours, &domain])
                .await?;
            let totals = client.query_one(&totals_sql, &[&hours, &domain]).await?;
            let previous = client.query_one(&previous_sql, &[&hours, &domain]).await?;
            let domains = client.query(&domains_sql, &[&hours, &domain]).await?;
            let nodes = client.query(&nodes_sql, &[&hours, &domain]).await?;
            let top = client.query(TOP_QUERY, &[&hours, &domain]).await?;
            Ok::<_, tokio_postgres::Error>((series, totals, previous, domains, nodes, top))
        };
        let (series, totals, previous, domains, nodes, top) =
            tokio::time::timeout(QUERY_TIMEOUT * 2, queries)
                .await
                .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;
        let (top, unlocated) = top_entries(&top);

        Ok(Analytics {
            bucket_secs: u64::try_from(bucket_secs).unwrap_or(0),
            source,
            series: series
                .iter()
                .map(|row| {
                    let bucket: i64 = row.get(0);
                    AnalyticsPoint {
                        t: u64::try_from(bucket).unwrap_or(0),
                        allowed: row.get(1),
                        blocked: row.get(2),
                        challenged: row.get(3),
                        bytes: row.get(4),
                        tls: row.get(5),
                        pq: row.get(6),
                    }
                })
                .collect(),
            summary: Summary::from_row(&totals, 0),
            previous: Summary::from_row(&previous, 0),
            domains: domains
                .iter()
                .map(|row| DomainTotals {
                    domain: row.get(0),
                    total: row.get(1),
                    blocked: row.get(2),
                    challenged: row.get(3),
                    bytes: row.get(4),
                    tls: row.get(5),
                    pq: row.get(6),
                })
                .collect(),
            nodes: nodes
                .iter()
                .map(|row| NodeTotals {
                    node_id: row.get(0),
                    totals: Summary::from_row(row, 1),
                })
                .collect(),
            top,
            unlocated,
        })
    }

    pub(super) async fn logs(&self, filter: &LogFilter) -> Result<Vec<LogRow>, StatsError> {
        let client = self.take_client().await?;
        // A `LIKE` pattern, which a trigram index on `lower(url_path)` can answer.
        let path = filter.path.as_deref().map(|path| {
            let mut pattern = String::with_capacity(path.len() + 2);
            pattern.push('%');
            for c in path.chars() {
                if matches!(c, '%' | '_' | '\\') {
                    pattern.push('\\');
                }
                pattern.push(c);
            }
            pattern.push('%');
            pattern
        });
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 10] = [
            &filter.domain,
            &filter.client,
            &path,
            &filter.country,
            &filter.action,
            &filter.rule,
            &filter.before_id,
            &filter.limit,
            &filter.asn,
            &filter.hours,
        ];
        let query = client.query(
            r#"SELECT id, "timestamp", node_id, domain, host(client_ip), country_code, method,
                      url_path, user_agent, ja4_hash, action_taken, matched_rule_id, status_code,
                      host(proxy_ip), asn, key_exchange
               FROM stats_full_logs
               WHERE ($1::TEXT IS NULL OR domain = $1)
                 AND ($2::TEXT IS NULL OR client_ip <<= $2::TEXT::INET)
                 AND ($3::TEXT IS NULL OR lower(url_path) LIKE lower($3))
                 AND ($4::TEXT IS NULL OR country_code = $4)
                 AND ($5::TEXT IS NULL OR action_taken = $5
                      OR ($5 = 'stopped' AND action_taken <> 'pass'))
                 AND ($6::TEXT IS NULL OR matched_rule_id = $6)
                 AND ($7::BIGINT IS NULL OR id < $7)
                 AND ($9::TEXT IS NULL OR asn = $9)
                 AND ($10::INT IS NULL OR "timestamp" >= now() - make_interval(hours => $10))
               ORDER BY id DESC
               LIMIT $8"#,
            &params,
        );

        let rows = tokio::time::timeout(QUERY_TIMEOUT, query)
            .await
            .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;

        Ok(rows
            .iter()
            .map(|row| LogRow {
                id: row.get(0),
                timestamp: unix_secs(row.get(1)),
                node_id: row.get(2),
                domain: row.get(3),
                client_ip: row.get(4),
                country_code: row.get(5),
                method: row.get(6),
                url_path: row.get(7),
                user_agent: row.get(8),
                ja4_hash: row.get(9),
                action_taken: row.get(10),
                matched_rule_id: row.get(11),
                status_code: row.get(12),
                proxy_ip: row.get(13),
                asn: row.get(14),
                key_exchange: row.get(15),
            })
            .collect())
    }
}

const DEFAULT_LOG_ROWS: i64 = 100;

impl Panel {
    pub(super) async fn stats_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["metrics", "guide"]) => reply(Ok::<_, Refusal>(self.metrics_guide())),
            (&Method::GET, ["overview"]) => reply(Ok(self.overview(req.uri()).await)),
            (&Method::GET, ["logs"]) => reply(self.logs(req.uri()).await),
            (&Method::GET, ["analytics"]) => {
                let node_wide = grant.is_none_or(|grant| !grant.is_limited());
                reply(Ok::<_, Refusal>(self.analytics(req.uri(), node_wide).await))
            }
            (&Method::GET, ["traffic", "domains"]) => {
                reply(Ok::<_, Refusal>(self.traffic_by_domain().await))
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn node_statuses(&self) -> Vec<NodeStatus> {
        self.context.manager.statuses()
    }

    async fn overview(&self, uri: &Uri) -> serde_json::Value {
        let hours = stats_hours(uri);

        let bans = self.bans_listed(0).await;
        let lists = || bans.iter().filter_map(|node| node.list.as_ref());
        let dropped_packets: u64 = lists().map(|list| list.dropped_total).sum();

        let (mode, database_configured) = {
            let config = self.context.engine.load();
            (
                config.telemetry.mode,
                config.telemetry_postgres_url().is_some(),
            )
        };
        let handshakes = crate::metrics::metrics().tls_handshakes();
        let domain = non_empty(query_param(uri, "domain"));
        let (summary, series, store) = match self.stats.overview(hours, domain.as_deref()).await {
            Ok((summary, series)) => (Some(summary), series, json!({ "state": "connected" })),
            Err(StatsError::NoDatabase) => (None, Vec::new(), json!({ "state": "none" })),
            Err(err) => (
                None,
                Vec::new(),
                json!({ "state": "unreachable", "error": err.to_string() }),
            ),
        };

        let blocked_share = match (&summary, domain) {
            (Some(summary), None) => self.blocked_share(Some((hours, summary))).await,
            _ => None,
        };

        json!({
            "hours": hours,
            "bucket_secs": super::stats::BUCKET_SECS,
            "blocked_share": blocked_share,
            "telemetry": { "mode": mode, "database_configured": database_configured, "store": store },
            "summary": summary,
            "source": self.stats.source(hours),
            "series": series,
            "tls_handshakes": {
                "post_quantum_active": crate::tls::post_quantum_active(),
                "post_quantum": handshakes.0,
                "total": handshakes.1,
            },
            "xdp": {
                "enforced": lists().any(|list| list.enforced),
                "active": self.context.local.as_ref().map(|local| local.xdp_active),
                "interfaces": lists().flat_map(|list| list.interfaces.iter()).collect::<std::collections::BTreeSet<_>>(),
                "uncovered": lists().flat_map(|list| list.uncovered.iter()).collect::<std::collections::BTreeSet<_>>(),
                "stale_maps": lists().any(|list| list.stale_maps),
                "banned": lists().map(|list| list.total).sum::<u64>(),
                "dropped_packets": dropped_packets,
                "drops": self.drop_series(hours),
            },
            "nodes": self.node_statuses(),
            "local_node": self.context.local.is_some().then(|| self.context.engine.load().node_id.clone()),
        })
    }

    fn store_state(err: &StatsError) -> serde_json::Value {
        match err {
            StatsError::NoDatabase => json!({ "state": "none" }),
            err => json!({ "state": "unreachable", "error": err.to_string() }),
        }
    }

    /// `drops` counts XDP on the whole node, so a domain-limited token is not shown it.
    async fn analytics(&self, uri: &Uri, node_wide: bool) -> serde_json::Value {
        let hours = stats_hours(uri);
        let domain = non_empty(query_param(uri, "domain"));
        let mode = self.context.engine.load().telemetry.mode;
        let (analytics, store) = match self.stats.analytics(hours, domain.as_deref()).await {
            Ok(analytics) => (Some(analytics), json!({ "state": "connected" })),
            Err(err) => (None, Self::store_state(&err)),
        };
        json!({
            "hours": hours,
            "domain": domain,
            "telemetry": { "mode": mode, "store": store },
            "analytics": analytics,
            "drops": node_wide.then(|| self.drop_series(hours)),
        })
    }

    async fn traffic_by_domain(&self) -> serde_json::Value {
        match self.stats.domain_series().await {
            Ok(domains) => json!({
                "bucket_secs": super::stats::BUCKET_SECS,
                "store": { "state": "connected" },
                "domains": domains,
            }),
            Err(err) => json!({
                "bucket_secs": super::stats::BUCKET_SECS,
                "store": Self::store_state(&err),
                "domains": [],
            }),
        }
    }

    async fn logs(&self, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let client = non_empty(query_param(uri, "ip"));
        if let Some(client) = &client
            && parse_cidr_entry(client).is_none()
        {
            return Err(Refusal::unprocessable(
                "enter an IP address or a subnet such as 192.0.2.0/24",
            ));
        }
        let action = non_empty(query_param(uri, "action"));

        let filter = LogFilter {
            domain: non_empty(query_param(uri, "domain")),
            client,
            path: non_empty(query_param(uri, "path")),
            country: non_empty(query_param(uri, "country")).map(|code| code.to_ascii_uppercase()),
            asn: non_empty(query_param(uri, "asn")).map(|raw| {
                crate::ipset::asn_number(&raw).map_or(raw, |number| format!("AS{number}"))
            }),
            action,
            rule: non_empty(query_param(uri, "rule")),
            hours: query_param(uri, "hours")
                .and_then(|hours| hours.parse::<i32>().ok())
                .map(|hours| hours.clamp(1, 8760)),
            before_id: query_param(uri, "before").and_then(|id| id.parse().ok()),
            limit: query_param(uri, "limit")
                .and_then(|limit| limit.parse().ok())
                .unwrap_or(DEFAULT_LOG_ROWS)
                .clamp(1, MAX_LOG_ROWS),
        };

        match self.stats.logs(&filter).await {
            Ok(rows) => Ok(json!({ "rows": rows })),
            Err(StatsError::NoDatabase) => Err(Refusal::new(
                StatusCode::CONFLICT,
                "no statistics database is configured",
            )),
            Err(err) => Err(Refusal::new(StatusCode::BAD_GATEWAY, err.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_beyond_the_kept_windows_reads_the_hourly_totals() {
        assert_eq!(Source::for_range(24, 24), Source::Windows);
        assert_eq!(Source::for_range(25, 24), Source::Hourly);
        assert_eq!(
            Source::for_range(24 * 365, 0),
            Source::Windows,
            "0 keeps windows"
        );
        assert_eq!(analytics_bucket(24 * 90), 6 * 3600);
        assert_eq!(analytics_bucket(24 * 365), 24 * 3600);
    }

    #[test]
    fn the_grid_covers_the_live_window_in_finished_buckets() {
        let series = fill_series(&[], 1_000_005);

        assert_eq!(series.len(), (LIVE_WINDOW_SECS / BUCKET_SECS) as usize);
        assert_eq!(series.first().map(|point| point.t), Some(999_100));
        assert_eq!(series.last().map(|point| point.t), Some(999_990));
    }

    #[test]
    fn quiet_buckets_read_as_zero_and_rates_are_per_second() {
        let series = fill_series(&[(999_990, 100, 50)], 1_000_005);

        let last = series.last().expect("last");
        assert!((last.allowed - 10.0).abs() < f64::EPSILON);
        assert!((last.blocked - 5.0).abs() < f64::EPSILON);
        assert!(
            series
                .iter()
                .rev()
                .skip(1)
                .all(|point| point.allowed == 0.0)
        );
    }

    #[test]
    fn nodes_reporting_into_one_bucket_add_up() {
        let series = fill_series(&[(999_990, 10, 0), (999_990, 20, 10)], 1_000_005);

        let last = series.last().expect("last");
        assert!((last.allowed - 3.0).abs() < f64::EPSILON);
        assert!((last.blocked - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn the_bucket_still_filling_is_left_out() {
        let series = fill_series(&[(1_000_000, 100, 0)], 1_000_005);

        assert!(series.iter().all(|point| point.allowed == 0.0));
    }
}
