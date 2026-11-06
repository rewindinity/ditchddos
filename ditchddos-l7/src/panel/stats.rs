use crate::config::ConfigEngine;
use crate::postgres_tls::{PostgresConnectError, PostgresUrl};
use crate::telemetry::SCHEMA;
use serde::Serialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;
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
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub(super) struct Point {
    pub(super) t: u64,
    pub(super) allowed: f64,
    pub(super) blocked: f64,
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

/// Reads what the telemetry pipeline stored. One connection is enough for one operator, and the
/// mutex keeps a slow query from opening a second.
pub(super) struct Stats {
    engine: ConfigEngine,
    connection: Mutex<Option<(String, Client)>>,
}

impl Stats {
    pub(super) fn new(engine: ConfigEngine) -> Self {
        Self {
            engine,
            connection: Mutex::new(None),
        }
    }

    async fn connect(url: &str) -> Result<Client, StatsError> {
        let client = PostgresUrl::parse(url)
            .map_err(PostgresConnectError::from)?
            .connect_spawned("panel statistics")
            .await?;

        // A database that has never received telemetry should read as empty, not as broken.
        client.batch_execute(SCHEMA).await?;
        client.batch_execute("SET statement_timeout = 5000").await?;
        Ok(client)
    }

    /// The connection stays out of its slot until a query succeeds, so that one left in an unknown
    /// state by a timeout is never reused.
    async fn take_client(&self) -> Result<Client, StatsError> {
        let url = self
            .engine
            .load()
            .telemetry_postgres_url()
            .map(str::to_owned)
            .ok_or(StatsError::NoDatabase)?;

        match self.connection.lock().await.take() {
            Some((known, client)) if known == url && !client.is_closed() => Ok(client),
            _ => tokio::time::timeout(QUERY_TIMEOUT, Self::connect(&url))
                .await
                .map_err(|_| StatsError::Timeout)?,
        }
    }

    async fn keep_client(&self, client: Client) {
        if let Some(url) = self.engine.load().telemetry_postgres_url() {
            *self.connection.lock().await = Some((url.to_owned(), client));
        }
    }

    pub(super) async fn overview(&self, hours: u32) -> Result<(Summary, Vec<Point>), StatsError> {
        let hours = i32::try_from(hours).unwrap_or(i32::MAX);
        let client = self.take_client().await?;
        let queries = async {
            let totals = client
                .query_one(
                    "SELECT coalesce(sum(total_requests), 0)::BIGINT,
                            coalesce(sum(pass_count), 0)::BIGINT,
                            coalesce(sum(drop_count), 0)::BIGINT,
                            coalesce(sum(fulldrop_count), 0)::BIGINT,
                            coalesce(sum(challenge_count), 0)::BIGINT,
                            coalesce(sum(bytes_transferred), 0)::BIGINT
                     FROM stats_overall
                     WHERE window_end >= now() - make_interval(hours => $1)",
                    &[&hours],
                )
                .await?;
            let bucket_secs = BUCKET_SECS as i32;
            let span_secs = (LIVE_WINDOW_SECS + BUCKET_SECS) as f64;
            let buckets = client
                .query(
                    "SELECT (floor(extract(epoch FROM window_end) / $1::INT) * $1::INT)::BIGINT,
                            sum(pass_count)::BIGINT,
                            sum(drop_count + fulldrop_count + challenge_count)::BIGINT
                     FROM stats_overall
                     WHERE window_end >= now() - make_interval(secs => $2)
                     GROUP BY 1",
                    &[&bucket_secs, &span_secs],
                )
                .await?;
            Ok::<_, tokio_postgres::Error>((totals, buckets))
        };

        let (totals, buckets) = tokio::time::timeout(QUERY_TIMEOUT, queries)
            .await
            .map_err(|_| StatsError::Timeout)??;
        self.keep_client(client).await;

        let summary = Summary {
            total: totals.get(0),
            pass: totals.get(1),
            drop: totals.get(2),
            fulldrop: totals.get(3),
            challenge: totals.get(4),
            bytes: totals.get(5),
        };
        let rows: Vec<(u64, i64, i64)> = buckets
            .iter()
            .map(|row| {
                let bucket: i64 = row.get(0);
                (u64::try_from(bucket).unwrap_or(0), row.get(1), row.get(2))
            })
            .collect();
        Ok((summary, fill_series(&rows, unix_secs(SystemTime::now()))))
    }

    pub(super) async fn logs(&self, filter: &LogFilter) -> Result<Vec<LogRow>, StatsError> {
        let client = self.take_client().await?;
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 9] = [
            &filter.domain,
            &filter.client,
            &filter.path,
            &filter.country,
            &filter.action,
            &filter.rule,
            &filter.before_id,
            &filter.limit,
            &filter.asn,
        ];
        let query = client.query(
            r#"SELECT id, "timestamp", node_id, domain, host(client_ip), country_code, method,
                      url_path, user_agent, ja4_hash, action_taken, matched_rule_id, status_code,
                      host(proxy_ip), asn
               FROM stats_full_logs
               WHERE ($1::TEXT IS NULL OR domain = $1)
                 AND ($2::TEXT IS NULL OR client_ip <<= $2::TEXT::INET)
                 AND ($3::TEXT IS NULL OR position(lower($3) IN lower(url_path)) > 0)
                 AND ($4::TEXT IS NULL OR country_code = $4)
                 AND ($5::TEXT IS NULL OR action_taken = $5)
                 AND ($6::TEXT IS NULL OR matched_rule_id = $6)
                 AND ($7::BIGINT IS NULL OR id < $7)
                 AND ($9::TEXT IS NULL OR asn = $9)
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
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
