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

const SCHEMA: &str = r#"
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
    DO $$
    BEGIN
        IF to_regclass('stats_overall_window_end_idx') IS NULL THEN
            CREATE INDEX IF NOT EXISTS stats_overall_window_end_idx ON stats_overall (window_end);
        END IF;
        -- Checked first: ALTER TABLE takes its lock even when the column is already there.
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = current_schema() AND table_name = 'stats_overall'
                         AND column_name = 'pq_requests') THEN
            ALTER TABLE stats_overall
                ADD COLUMN IF NOT EXISTS tls_requests BIGINT NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS pq_requests BIGINT NOT NULL DEFAULT 0;
        END IF;
    END $$;
    CREATE TABLE IF NOT EXISTS stats_hourly (
        node_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        hour TIMESTAMPTZ NOT NULL,
        total_requests BIGINT NOT NULL,
        pass_count BIGINT NOT NULL,
        drop_count BIGINT NOT NULL,
        fulldrop_count BIGINT NOT NULL,
        challenge_count BIGINT NOT NULL,
        bytes_transferred BIGINT NOT NULL,
        tls_requests BIGINT NOT NULL,
        pq_requests BIGINT NOT NULL,
        PRIMARY KEY (node_id, domain, hour)
    );
    CREATE INDEX IF NOT EXISTS stats_hourly_hour_idx ON stats_hourly (hour);
    CREATE TABLE IF NOT EXISTS stats_rollup (
        id SMALLINT PRIMARY KEY,
        since TIMESTAMPTZ NOT NULL,
        after_hour TIMESTAMPTZ,
        pending_since TIMESTAMPTZ
    );
"#;

/// A table from before partitioning is renamed out of the way, with its indexes, and its rows
/// move into the partitioned one as [`PostgresTelemetryStore::maintain`] runs.
const SET_ASIDE_LEGACY_LOGS: &str = r#"
    DO $$
    BEGIN
        IF (SELECT relkind FROM pg_class WHERE oid = to_regclass('stats_full_logs')) = 'r' THEN
            ALTER TABLE stats_full_logs ADD COLUMN IF NOT EXISTS proxy_ip INET;
            ALTER TABLE stats_full_logs ADD COLUMN IF NOT EXISTS asn TEXT;
            ALTER TABLE stats_full_logs RENAME TO stats_full_logs_legacy;
            ALTER INDEX IF EXISTS stats_full_logs_pkey RENAME TO stats_full_logs_legacy_pkey;
            ALTER INDEX IF EXISTS stats_full_logs_timestamp_idx
                RENAME TO stats_full_logs_legacy_timestamp_idx;
            ALTER INDEX IF EXISTS stats_full_logs_domain_id_idx
                RENAME TO stats_full_logs_legacy_domain_id_idx;
            ALTER INDEX IF EXISTS stats_full_logs_client_ip_idx
                RENAME TO stats_full_logs_legacy_client_ip_idx;
        END IF;
    END $$;
"#;

/// One partition per UTC day, so retention drops whole days and a search scans only the days it
/// asks for. The default partition takes rows from a clock far off the window kept ahead.
const LOGS_TABLE: &str = r#"
    CREATE SEQUENCE IF NOT EXISTS stats_full_logs_row_id_seq;
    CREATE TABLE IF NOT EXISTS stats_full_logs (
        id BIGINT NOT NULL DEFAULT nextval('stats_full_logs_row_id_seq'),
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
        status_code SMALLINT NOT NULL,
        proxy_ip INET,
        asn TEXT,
        PRIMARY KEY (id, "timestamp")
    ) PARTITION BY RANGE ("timestamp");
    CREATE TABLE IF NOT EXISTS stats_full_logs_default PARTITION OF stats_full_logs DEFAULT;
    CREATE INDEX IF NOT EXISTS stats_full_logs_timestamp_idx ON stats_full_logs ("timestamp");
    CREATE INDEX IF NOT EXISTS stats_full_logs_domain_id_idx ON stats_full_logs (domain, id);
    CREATE INDEX IF NOT EXISTS stats_full_logs_client_ip_idx ON stats_full_logs (client_ip);
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = current_schema() AND table_name = 'stats_full_logs'
                         AND column_name = 'key_exchange') THEN
            ALTER TABLE stats_full_logs ADD COLUMN IF NOT EXISTS key_exchange TEXT;
        END IF;
        IF to_regclass('stats_full_logs_legacy') IS NOT NULL THEN
            PERFORM setval('stats_full_logs_row_id_seq', greatest(
                (SELECT coalesce(max(id), 1) FROM stats_full_logs_legacy),
                (SELECT last_value FROM stats_full_logs_row_id_seq)));
        END IF;
    END $$;
"#;

/// Yesterday to three days ahead. A day whose rows already sit in the default partition, or whose
/// lock is busy, is left for the next run.
const ENSURE_PARTITIONS: &str = r#"
    DO $$
    DECLARE
        day date;
    BEGIN
        FOR day IN SELECT generate_series(
            (now() AT TIME ZONE 'UTC')::date - 1,
            (now() AT TIME ZONE 'UTC')::date + 3,
            interval '1 day')::date
        LOOP
            IF to_regclass('stats_full_logs_p' || to_char(day, 'YYYYMMDD')) IS NULL THEN
                BEGIN
                    EXECUTE format(
                        'CREATE TABLE IF NOT EXISTS %I PARTITION OF stats_full_logs '
                        'FOR VALUES FROM (%L) TO (%L)',
                        'stats_full_logs_p' || to_char(day, 'YYYYMMDD'),
                        day::timestamp AT TIME ZONE 'UTC',
                        (day + 1)::timestamp AT TIME ZONE 'UTC');
                EXCEPTION WHEN others THEN
                    RAISE NOTICE 'stats_full_logs partition for %: %', day, SQLERRM;
                END;
            END IF;
        END LOOP;
    END $$;
"#;

const EXPIRED_PARTITIONS: &str = r"
    SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
    WHERE i.inhparent = 'stats_full_logs'::regclass
      AND c.relname ~ '^stats_full_logs_p[0-9]{8}$'
      AND to_date(substr(c.relname, 18), 'YYYYMMDD') + 1 <= ($1::timestamptz AT TIME ZONE 'UTC')::date
";

const MOVE_LEGACY_CHUNK: &str = r#"
    WITH moved AS (
        DELETE FROM stats_full_logs_legacy WHERE id IN (
            SELECT id FROM stats_full_logs_legacy ORDER BY id LIMIT $1
        )
        RETURNING id, "timestamp", node_id, domain, client_ip, country_code, method, url_path,
            user_agent, ja4_hash, action_taken, matched_rule_id, status_code, proxy_ip, asn
    )
    INSERT INTO stats_full_logs (id, "timestamp", node_id, domain, client_ip, country_code,
        method, url_path, user_agent, ja4_hash, action_taken, matched_rule_id, status_code,
        proxy_ip, asn)
    SELECT * FROM moved
"#;

/// A `CREATE TABLE` for each day that holds legacy rows and has no partition yet, found with one
/// index probe per day. A row moved without its day's partition would land in the default one,
/// which every later partition creation then scans under a lock on the parent.
const MISSING_LEGACY_PARTITIONS: &str = r#"
    WITH RECURSIVE days(day) AS (
        SELECT (min("timestamp") AT TIME ZONE 'UTC')::date FROM stats_full_logs_legacy
        UNION ALL
        SELECT (SELECT (min("timestamp") AT TIME ZONE 'UTC')::date FROM stats_full_logs_legacy
                WHERE "timestamp" >= (day + 1)::timestamp AT TIME ZONE 'UTC')
        FROM days WHERE day IS NOT NULL
    )
    SELECT format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF stats_full_logs FOR VALUES FROM (%L) TO (%L)',
        'stats_full_logs_p' || to_char(day, 'YYYYMMDD'),
        day::timestamp AT TIME ZONE 'UTC',
        (day + 1)::timestamp AT TIME ZONE 'UTC')
    FROM days
    WHERE day IS NOT NULL
      AND to_regclass('stats_full_logs_p' || to_char(day, 'YYYYMMDD')) IS NULL
"#;

/// A legacy table this small moves in one statement when the schema is applied.
const MOVE_LEGACY_AT_ONCE_BYTES: i64 = 64 * 1024 * 1024;

/// URLs whose schema this process already applied. DDL waits for, and then holds, locks that stall
/// every node's writes, so it runs once per process and gives up quickly when the tables are busy.
static SCHEMA_APPLIED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(crate) async fn ensure_schema(client: &Client, url: &str) -> Result<(), tokio_postgres::Error> {
    let applied = || {
        SCHEMA_APPLIED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if applied().iter().any(|known| known == url) {
        return Ok(());
    }
    client.batch_execute("SET lock_timeout = '1s'").await?;
    let result = apply_schema(client).await;
    client.batch_execute("RESET lock_timeout").await?;
    result?;
    applied().push(url.to_owned());
    if let Err(err) = trigram_index(client).await {
        tracing::debug!(%err, "Request log path search runs without a trigram index");
    }
    Ok(())
}

async fn apply_schema(client: &Client) -> Result<(), tokio_postgres::Error> {
    client.batch_execute(SCHEMA).await?;
    // One transaction, so a node that fails halfway leaves neither table renamed nor half made.
    if let Err(err) = client
        .batch_execute(&format!(
            "BEGIN; {SET_ASIDE_LEGACY_LOGS} {LOGS_TABLE} COMMIT;"
        ))
        .await
    {
        let _ = client.batch_execute("ROLLBACK").await;
        return Err(err);
    }
    client.batch_execute(ENSURE_PARTITIONS).await?;
    if !partition_legacy_days(client).await? {
        return Ok(());
    }
    let small_legacy: bool = client
        .query_one(
            "SELECT to_regclass('stats_full_logs_legacy') IS NOT NULL \
             AND coalesce(pg_total_relation_size(to_regclass('stats_full_logs_legacy')), 0) < $1",
            &[&MOVE_LEGACY_AT_ONCE_BYTES],
        )
        .await?
        .get(0);
    if small_legacy {
        client.execute(MOVE_LEGACY_CHUNK, &[&i64::MAX]).await?;
        client
            .batch_execute("DROP TABLE IF EXISTS stats_full_logs_legacy")
            .await?;
    }
    Ok(())
}

/// Whether every day of the legacy table has its partition, so its rows may move. The caller
/// holds a short `lock_timeout`; a day whose lock is busy is left for the next run.
async fn partition_legacy_days(client: &Client) -> Result<bool, tokio_postgres::Error> {
    if client
        .query_opt("SELECT to_regclass('stats_full_logs_legacy')::TEXT", &[])
        .await?
        .and_then(|row| row.get::<_, Option<String>>(0))
        .is_none()
    {
        return Ok(true);
    }
    let mut complete = true;
    for row in client.query(MISSING_LEGACY_PARTITIONS, &[]).await? {
        let statement: String = row.get(0);
        if let Err(err) = client.batch_execute(&statement).await {
            tracing::debug!(%err, "Left a legacy log day for the next maintenance run");
            complete = false;
        }
    }
    Ok(complete)
}

/// `pg_trgm` lets the panel's path search use an index; a database that may not have it searches
/// without one. Built only while the table is small, since building it holds up inserts.
async fn trigram_index(client: &Client) -> Result<(), tokio_postgres::Error> {
    if client
        .query_opt(
            "SELECT 1 FROM pg_class WHERE oid = to_regclass('stats_full_logs_url_path_trgm_idx')",
            &[],
        )
        .await?
        .is_some()
    {
        return Ok(());
    }
    let size: i64 = client
        .query_one(
            "SELECT coalesce(sum(pg_relation_size(relid)), 0)::BIGINT \
             FROM pg_partition_tree('stats_full_logs')",
            &[],
        )
        .await?
        .get(0);
    if size > MOVE_LEGACY_AT_ONCE_BYTES {
        return Ok(());
    }
    let _ = client
        .batch_execute("CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public")
        .await;
    let Some(schema) = client
        .query_opt(
            "SELECT n.nspname::TEXT FROM pg_extension e \
             JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pg_trgm'",
            &[],
        )
        .await?
        .map(|row| row.get::<_, String>(0))
    else {
        return Ok(());
    };
    client
        .batch_execute(&format!(
            "SET lock_timeout = '1s'; \
             CREATE INDEX IF NOT EXISTS stats_full_logs_url_path_trgm_idx ON stats_full_logs \
             USING gin (lower(url_path) \"{}\".gin_trgm_ops); RESET lock_timeout;",
            schema.replace('"', "\"\"")
        ))
        .await
}

const UPSERT_OVERALL: &str = r"
    INSERT INTO stats_overall (
        node_id, domain, window_start, window_end, total_requests, pass_count, drop_count,
        fulldrop_count, challenge_count, bytes_transferred, tls_requests, pq_requests
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
    ON CONFLICT (node_id, domain, window_start) DO UPDATE
    SET window_end = EXCLUDED.window_end,
        total_requests = EXCLUDED.total_requests,
        pass_count = EXCLUDED.pass_count,
        drop_count = EXCLUDED.drop_count,
        fulldrop_count = EXCLUDED.fulldrop_count,
        challenge_count = EXCLUDED.challenge_count,
        bytes_transferred = EXCLUDED.bytes_transferred,
        tls_requests = EXCLUDED.tls_requests,
        pq_requests = EXCLUDED.pq_requests
";

/// Hours are UTC hours whatever the session's time zone: some zones are half an hour off.
const HOUR_OF_START: &str = "to_timestamp(floor(extract(epoch FROM window_start) / 3600) * 3600)";

/// The hours that rows saved since `$1` fall into, after `$2`, oldest first.
const TOUCHED_HOURS: &str = "
    SELECT DISTINCT {hour} AS hour FROM stats_overall
    WHERE window_end >= $1 AND ($2::TIMESTAMPTZ IS NULL OR {hour} > $2)
    ORDER BY 1 LIMIT $3
";

/// Sums whole hours again, for every node, so a run that repeats one changes nothing. An hour that
/// starts before the oldest row left is partly deleted already and keeps the sums it has.
const ROLL_UP_HOURS: &str = "
    INSERT INTO stats_hourly (node_id, domain, hour, total_requests, pass_count, drop_count,
        fulldrop_count, challenge_count, bytes_transferred, tls_requests, pq_requests)
    SELECT node_id, domain, {hour}, sum(total_requests), sum(pass_count), sum(drop_count),
        sum(fulldrop_count), sum(challenge_count), sum(bytes_transferred), sum(tls_requests),
        sum(pq_requests)
    FROM stats_overall
    WHERE window_end >= $2 AND {hour} = ANY($1)
      AND {hour} >= (SELECT min(window_start) FROM stats_overall)
    GROUP BY 1, 2, 3
    ON CONFLICT (node_id, domain, hour) DO UPDATE
    SET total_requests = EXCLUDED.total_requests,
        pass_count = EXCLUDED.pass_count,
        drop_count = EXCLUDED.drop_count,
        fulldrop_count = EXCLUDED.fulldrop_count,
        challenge_count = EXCLUDED.challenge_count,
        bytes_transferred = EXCLUDED.bytes_transferred,
        tls_requests = EXCLUDED.tls_requests,
        pq_requests = EXCLUDED.pq_requests
";

/// Hours one maintenance run sums at most; a first run over a long retention takes several.
const ROLLUP_HOURS_PER_RUN: i64 = 48;

/// Rows still being saved may carry a `window_end` a little before the moment a run starts.
const ROLLUP_OVERLAP: Duration = Duration::from_secs(15 * 60);

const DELETE_HOURLY_CHUNK: &str = r"
    DELETE FROM stats_hourly WHERE ctid = ANY(ARRAY(
        SELECT ctid FROM stats_hourly WHERE hour < $1 LIMIT $2
    ))
";

const COPY_LOGS: &str = r#"
    COPY stats_full_logs (
        "timestamp", node_id, domain, client_ip, country_code, method, url_path, user_agent,
        ja4_hash, action_taken, matched_rule_id, status_code, proxy_ip, asn, key_exchange
    )
    FROM STDIN BINARY
"#;

const LOG_COLUMNS: [Type; 15] = [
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
    Type::TEXT,
];

const DELETE_OVERALL_CHUNK: &str = r"
    DELETE FROM stats_overall WHERE ctid = ANY(ARRAY(
        SELECT ctid FROM stats_overall WHERE window_end < $1 LIMIT $2
    ))
";

/// By key, since a `ctid` names a row only within one partition.
const DELETE_LOGS_CHUNK: &str = r#"
    DELETE FROM stats_full_logs WHERE (id, "timestamp") IN (
        SELECT id, "timestamp" FROM stats_full_logs WHERE "timestamp" < $1 LIMIT $2
    )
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
    pub hourly_before: Option<SystemTime>,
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

    /// Keeps partitions ahead of the clock and moves a bounded amount of rows from an older table
    /// layout. Returns whether more remains to move.
    fn maintain(&mut self) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(async { Ok(false) })
    }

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
    raw_url: String,
    node_id: String,
    client: Option<Client>,
}

impl PostgresTelemetryStore {
    pub fn open(raw_url: &str, node_id: &str) -> Result<Self, TelemetryStoreError> {
        let mut url = PostgresUrl::parse(raw_url).map_err(TelemetryStoreError::InvalidUrl)?;
        let config = url.config_mut();
        if config.get_connect_timeout().is_none() {
            config.connect_timeout(CONNECT_TIMEOUT);
        }

        Ok(Self {
            url,
            raw_url: raw_url.to_owned(),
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

        ensure_schema(&client, &self.raw_url).await?;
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
                        &to_i64(counters.tls_requests),
                        &to_i64(counters.pq_requests),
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
                    &row.key_exchange,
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

        if let Some(cutoff) = cutoffs.logs_before {
            let expired = client.query(EXPIRED_PARTITIONS, &[&cutoff]).await?;
            for row in expired {
                let name: String = row.get(0);
                // The name matched `^stats_full_logs_p[0-9]{8}$` in the catalog.
                let dropped = client
                    .batch_execute(&format!(
                        "SET lock_timeout = '1s'; DROP TABLE IF EXISTS \"{name}\"; RESET lock_timeout;"
                    ))
                    .await;
                if let Err(err) = dropped {
                    let _ = client.batch_execute("RESET lock_timeout").await;
                    tracing::debug!(%err, partition = name, "Kept an expired log partition for now");
                }
            }
        }

        let mut more = false;
        for (statement, cutoff) in [
            (DELETE_OVERALL_CHUNK, cutoffs.overall_before),
            (DELETE_LOGS_CHUNK, cutoffs.logs_before),
            (DELETE_HOURLY_CHUNK, cutoffs.hourly_before),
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

    async fn maintain_now(&mut self) -> Result<bool, TelemetryStoreError> {
        let client = self.take_client().await?;
        client.batch_execute("SET lock_timeout = '1s'").await?;
        let partitions = client.batch_execute(ENSURE_PARTITIONS).await;
        let legacy_ready = match partitions {
            Ok(()) => partition_legacy_days(&client).await,
            Err(err) => Err(err),
        };
        client.batch_execute("RESET lock_timeout").await?;
        let legacy_ready = legacy_ready?;
        let mut more = roll_up(&client).await?;
        if legacy_ready
            && client
                .query_opt("SELECT to_regclass('stats_full_logs_legacy')::TEXT", &[])
                .await?
                .and_then(|row| row.get::<_, Option<String>>(0))
                .is_some()
        {
            let moved = client
                .execute(MOVE_LEGACY_CHUNK, &[&RETENTION_CHUNK_ROWS])
                .await?;
            if moved < RETENTION_CHUNK_ROWS.unsigned_abs() {
                client
                    .batch_execute("DROP TABLE IF EXISTS stats_full_logs_legacy")
                    .await?;
            } else {
                more = true;
            }
        }
        self.client = Some(client);
        Ok(more)
    }
}

/// Adds the hours saved since the last run to `stats_hourly`, which keeps the long view after
/// `stats_overall` expires. One node at a time does it, under an advisory lock, and the watermark
/// lives in the database, so nodes sharing it never sum the same rows twice. Returns whether more
/// hours wait.
async fn roll_up(client: &Client) -> Result<bool, tokio_postgres::Error> {
    let touched_sql = TOUCHED_HOURS.replace("{hour}", HOUR_OF_START);
    let roll_up_sql = ROLL_UP_HOURS.replace("{hour}", HOUR_OF_START);
    client.batch_execute("BEGIN").await?;
    let result = async {
        let locked: bool = client
            .query_one(
                "SELECT pg_try_advisory_xact_lock(hashtext('ditchddos.stats_hourly'))",
                &[],
            )
            .await?
            .get(0);
        if !locked {
            return Ok(false);
        }
        let now: SystemTime = client.query_one("SELECT now()", &[]).await?.get(0);
        let state = client
            .query_opt(
                "SELECT since, after_hour, pending_since FROM stats_rollup WHERE id = 1",
                &[],
            )
            .await?;
        let (since, after, pending): (Option<SystemTime>, Option<SystemTime>, Option<SystemTime>) =
            state.map_or((None, None, None), |row| (Some(row.get(0)), row.get(1), row.get(2)));
        let since = since.unwrap_or(SystemTime::UNIX_EPOCH);
        let pending = pending.unwrap_or(now);
        let hours: Vec<SystemTime> = client
            .query(&touched_sql, &[&since, &after, &ROLLUP_HOURS_PER_RUN])
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        if let Some(first) = hours.first() {
            client.execute(&roll_up_sql, &[&hours, first]).await?;
        }
        let more = i64::try_from(hours.len()).unwrap_or(i64::MAX) >= ROLLUP_HOURS_PER_RUN;
        let (since, after, pending) = if more {
            (since, hours.last().copied(), Some(pending))
        } else {
            (
                pending.checked_sub(ROLLUP_OVERLAP).unwrap_or(pending),
                None,
                None,
            )
        };
        client
            .execute(
                "INSERT INTO stats_rollup (id, since, after_hour, pending_since) VALUES (1, $1, $2, $3)
                 ON CONFLICT (id) DO UPDATE
                 SET since = EXCLUDED.since, after_hour = EXCLUDED.after_hour,
                     pending_since = EXCLUDED.pending_since",
                &[&since, &after, &pending],
            )
            .await?;
        Ok(more)
    }
    .await;
    match result {
        Ok(more) => {
            client.batch_execute("COMMIT").await?;
            Ok(more)
        }
        Err(err) => {
            let _ = client.batch_execute("ROLLBACK").await;
            Err(err)
        }
    }
}

impl TelemetryStore for PostgresTelemetryStore {
    fn maintain(&mut self) -> BoxFuture<'_, Result<bool, TelemetryStoreError>> {
        Box::pin(self.maintain_now())
    }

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
