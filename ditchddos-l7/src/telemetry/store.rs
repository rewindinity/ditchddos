use super::aggregate::{LogRecord, OverallRow};
use crate::postgres_tls::{PostgresConnectError, PostgresUrl, PostgresUrlError};
use futures_util::future::BoxFuture;
use std::pin::pin;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio_postgres::Client;
use tokio_postgres::binary_copy::BinaryCopyInWriter;
use tokio_postgres::types::Type;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Small enough to finish well inside the writer's timeout on a busy table. One huge `DELETE` would
/// time out and roll back on every attempt, and the table would then grow without limit.
const RETENTION_CHUNK_ROWS: i64 = 50_000;

pub(crate) const SCHEMA: &str = r#"
    CREATE TABLE IF NOT EXISTS stats_overall (
        node_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        window_start TIMESTAMPTZ NOT NULL,
        window_end TIMESTAMPTZ NOT NULL,
        total_requests BIGINT NOT NULL,
        pass_count BIGINT NOT NULL,
        drop_count BIGINT NOT NULL,
        fulldrop_count BIGINT NOT NULL,
        challenge_count BIGINT NOT NULL,
        bytes_transferred BIGINT NOT NULL,
        PRIMARY KEY (node_id, domain, window_start)
    );
    CREATE INDEX IF NOT EXISTS stats_overall_window_end_idx ON stats_overall (window_end);

    CREATE TABLE IF NOT EXISTS stats_full_logs (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        "timestamp" TIMESTAMPTZ NOT NULL,
        node_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        client_ip INET NOT NULL,
        country_code TEXT,
        method TEXT NOT NULL,
        url_path TEXT NOT NULL,
        user_agent TEXT,
        ja4_hash TEXT,
        action_taken TEXT NOT NULL,
        matched_rule_id TEXT,
        status_code SMALLINT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS stats_full_logs_timestamp_idx ON stats_full_logs ("timestamp");
    ALTER TABLE stats_full_logs ADD COLUMN IF NOT EXISTS proxy_ip INET;
    ALTER TABLE stats_full_logs ADD COLUMN IF NOT EXISTS asn TEXT;
"#;

const UPSERT_OVERALL: &str = r"
    INSERT INTO stats_overall (
        node_id, domain, window_start, window_end, total_requests, pass_count, drop_count,
        fulldrop_count, challenge_count, bytes_transferred
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
    ON CONFLICT (node_id, domain, window_start) DO UPDATE
    SET window_end = EXCLUDED.window_end,
        total_requests = EXCLUDED.total_requests,
        pass_count = EXCLUDED.pass_count,
        drop_count = EXCLUDED.drop_count,
        fulldrop_count = EXCLUDED.fulldrop_count,
        challenge_count = EXCLUDED.challenge_count,
        bytes_transferred = EXCLUDED.bytes_transferred
";

const COPY_LOGS: &str = r#"
    COPY stats_full_logs (
        "timestamp", node_id, domain, client_ip, country_code, method, url_path, user_agent,
        ja4_hash, action_taken, matched_rule_id, status_code, proxy_ip, asn
    )
    FROM STDIN BINARY
"#;

const LOG_COLUMNS: [Type; 14] = [
    Type::TIMESTAMPTZ,
    Type::TEXT,
    Type::TEXT,
    Type::INET,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::INT2,
    Type::INET,
    Type::TEXT,
];

const DELETE_OVERALL_CHUNK: &str = r"
    DELETE FROM stats_overall WHERE ctid = ANY(ARRAY(
        SELECT ctid FROM stats_overall WHERE window_end < $1 LIMIT $2
    ))
";

const DELETE_LOGS_CHUNK: &str = r#"
    DELETE FROM stats_full_logs WHERE ctid = ANY(ARRAY(
        SELECT ctid FROM stats_full_logs WHERE "timestamp" < $1 LIMIT $2
    ))
"#;

#[derive(Debug, Error)]
pub enum TelemetryStoreError {
    #[error("invalid telemetry PostgreSQL URL: {0}")]
    InvalidUrl(#[source] PostgresUrlError),

    #[error(transparent)]
    Connect(#[from] PostgresConnectError),

    #[error("telemetry PostgreSQL error: {0}")]
    Database(#[from] tokio_postgres::Error),

    #[error("telemetry store unavailable: {0}")]
    Unavailable(String),
}

/// `None` keeps that table's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionCutoffs {
    pub overall_before: Option<SystemTime>,
    pub logs_before: Option<SystemTime>,
}

pub trait TelemetryStore: Send + 'static {
    /// A row with a `window_start` already stored replaces that row.
    fn save_overall<'a>(
        &'a mut self,
        rows: &'a [OverallRow],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>>;

    fn save_logs<'a>(
        &'a mut self,
        rows: &'a [LogRecord],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>>;

    /// Deletes a bounded amount and returns whether more may remain.
    fn delete_expired(
        &mut self,
        cutoffs: RetentionCutoffs,
    ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>>;
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub struct PostgresTelemetryStore {
    url: PostgresUrl,
    node_id: String,
    client: Option<Client>,
}

impl PostgresTelemetryStore {
    pub fn open(url: &str, node_id: &str) -> Result<Self, TelemetryStoreError> {
        let mut url = PostgresUrl::parse(url).map_err(TelemetryStoreError::InvalidUrl)?;
        let config = url.config_mut();
        if config.get_connect_timeout().is_none() {
            config.connect_timeout(CONNECT_TIMEOUT);
        }

        Ok(Self {
            url,
            node_id: node_id.to_owned(),
            client: None,
        })
    }

    /// The client stays out of `self` until an operation succeeds, so that one left in an unknown
    /// state by an error, or by a timeout cancelling the operation, is never reused.
    async fn take_client(&mut self) -> Result<Client, TelemetryStoreError> {
        match self.client.take() {
            Some(client) if !client.is_closed() => Ok(client),
            _ => self.connect().await,
        }
    }

    async fn connect(&self) -> Result<Client, TelemetryStoreError> {
        let client = self.url.connect_spawned("telemetry").await?;

        client.batch_execute(SCHEMA).await?;
        Ok(client)
    }

    async fn upsert_overall(&mut self, rows: &[OverallRow]) -> Result<(), TelemetryStoreError> {
        let mut client = self.take_client().await?;

        let transaction = client.transaction().await?;
        let upsert = transaction.prepare(UPSERT_OVERALL).await?;
        for row in rows {
            let counters = &row.counters;
            transaction
                .execute(
                    &upsert,
                    &[
                        &self.node_id,
                        &row.domain,
                        &row.window_start,
                        &row.window_end,
                        &to_i64(counters.total_requests),
                        &to_i64(counters.pass_count),
                        &to_i64(counters.drop_count),
                        &to_i64(counters.fulldrop_count),
                        &to_i64(counters.challenge_count),
                        &to_i64(counters.bytes_transferred),
                    ],
                )
                .await?;
        }
        transaction.commit().await?;

        self.client = Some(client);
        Ok(())
    }

    async fn copy_logs(&mut self, rows: &[LogRecord]) -> Result<(), TelemetryStoreError> {
        let client = self.take_client().await?;

        let sink = client.copy_in(COPY_LOGS).await?;
        let mut writer = pin!(BinaryCopyInWriter::new(sink, &LOG_COLUMNS));
        for row in rows {
            writer
                .as_mut()
                .write(&[
                    &row.timestamp,
                    &self.node_id,
                    &row.domain,
                    &row.client_ip,
                    &row.country_code,
                    &row.method,
                    &row.url_path,
                    &row.user_agent,
                    &row.ja4_hash,
                    &row.action_taken.as_str(),
                    &row.matched_rule_id,
                    &i16::try_from(row.status_code).unwrap_or(i16::MAX),
                    &row.proxy_ip,
                    &row.asn,
                ])
                .await?;
        }
        writer.finish().await?;

        self.client = Some(client);
        Ok(())
    }

    async fn delete_chunks(
        &mut self,
        cutoffs: RetentionCutoffs,
    ) -> Result<bool, TelemetryStoreError> {
        let client = self.take_client().await?;

        let mut more = false;
        for (statement, cutoff) in [
            (DELETE_OVERALL_CHUNK, cutoffs.overall_before),
            (DELETE_LOGS_CHUNK, cutoffs.logs_before),
        ] {
            if let Some(cutoff) = cutoff {
                let deleted = client
                    .execute(statement, &[&cutoff, &RETENTION_CHUNK_ROWS])
                    .await?;
                more |= deleted >= RETENTION_CHUNK_ROWS.unsigned_abs();
            }
        }

        self.client = Some(client);
        Ok(more)
    }
}

impl TelemetryStore for PostgresTelemetryStore {
    fn save_overall<'a>(
        &'a mut self,
        rows: &'a [OverallRow],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(self.upsert_overall(rows))
    }

    fn save_logs<'a>(
        &'a mut self,
        rows: &'a [LogRecord],
    ) -> BoxFuture<'a, Result<(), TelemetryStoreError>> {
        Box::pin(self.copy_logs(rows))
    }

    fn delete_expired(
        &mut self,
        cutoffs: RetentionCutoffs,
    ) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(self.delete_chunks(cutoffs))
    }
}
