use crate::config::model::DitchConfig;
use crate::postgres_tls::{PostgresConnectError, PostgresUrl};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio_postgres::Client;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum PostgresConfigError {
    #[error("PostgreSQL connection or query error: {0}")]
    Database(#[from] tokio_postgres::Error),

    #[error(transparent)]
    Connect(#[from] PostgresConnectError),

    #[error("failed to serialize or deserialize DitchConfig JSON in `ditch_configs`: {0}")]
    Json(#[from] serde_json::Error),

    #[error("PostgreSQL did not answer within {} s", QUERY_TIMEOUT.as_secs())]
    Timeout,
}

/// Bounds each connect and query. The client is reused, so a connection a firewall dropped
/// silently would otherwise hold every later poll and save until TCP gives up, many minutes on.
const QUERY_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 });

const SCHEMA: &str = r#"
    CREATE TABLE IF NOT EXISTS ditch_configs (
        node_id VARCHAR(128) PRIMARY KEY,
        config_json JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    DO $$ BEGIN
        IF to_regproc('ditch_config_notify') IS NULL THEN
            CREATE OR REPLACE FUNCTION ditch_config_notify() RETURNS trigger AS $f$
            BEGIN
                PERFORM pg_notify('ditch_config_changed', NEW.node_id);
                RETURN NEW;
            END;
            $f$ LANGUAGE plpgsql;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'ditch_config_changed'
                AND tgrelid = 'ditch_configs'::regclass) THEN
            CREATE TRIGGER ditch_config_changed
                AFTER INSERT OR UPDATE ON ditch_configs
                FOR EACH ROW EXECUTE FUNCTION ditch_config_notify();
        END IF;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END $$;
"#;

static CLIENTS: LazyLock<Mutex<HashMap<String, Arc<Client>>>> = LazyLock::new(Mutex::default);

fn shared() -> std::sync::MutexGuard<'static, HashMap<String, Arc<Client>>> {
    CLIENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The channel a trigger on `ditch_configs` notifies, with the changed row's `node_id`.
pub const CONFIG_CHANNEL: &str = "ditch_config_changed";

/// Synchronizes node configuration with the `ditch_configs` table in PostgreSQL.
#[derive(Debug, Clone)]
pub struct PostgresConfigStore {
    connection_url: String,
}

impl PostgresConfigStore {
    #[must_use]
    pub fn new(connection_url: impl Into<String>) -> Self {
        Self {
            connection_url: connection_url.into(),
        }
    }

    #[must_use]
    pub fn connection_url(&self) -> &str {
        &self.connection_url
    }

    /// One client per URL serves every poll and save, and the schema is applied once per process,
    /// since its DDL takes catalog locks.
    pub(super) async fn connect(&self) -> Result<Arc<Client>, PostgresConfigError> {
        if let Some(client) = shared()
            .get(&self.connection_url)
            .filter(|client| !client.is_closed())
        {
            return Ok(Arc::clone(client));
        }
        let url = PostgresUrl::parse(&self.connection_url).map_err(PostgresConnectError::from)?;
        let client = tokio::time::timeout(QUERY_TIMEOUT, async {
            let client = url.connect_spawned("config").await?;
            client.batch_execute(SCHEMA).await?;
            Ok::<_, PostgresConfigError>(client)
        })
        .await
        .map_err(|_| PostgresConfigError::Timeout)??;
        let client = Arc::new(client);
        // A node follows one URL at a time, so a changed URL leaves no connection behind.
        let mut clients = shared();
        clients.retain(|url, _| *url == self.connection_url);
        clients.insert(self.connection_url.clone(), Arc::clone(&client));
        drop(clients);
        Ok(client)
    }

    /// Runs one query on the shared client, which is dropped on a timeout or an error so that the
    /// next call connects afresh.
    async fn bounded<T>(
        &self,
        client: &Arc<Client>,
        query: impl Future<Output = Result<T, tokio_postgres::Error>>,
    ) -> Result<T, PostgresConfigError> {
        let result = match tokio::time::timeout(QUERY_TIMEOUT, query).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(err)) => PostgresConfigError::Database(err),
            Err(_) => PostgresConfigError::Timeout,
        };
        let mut clients = shared();
        if clients
            .get(&self.connection_url)
            .is_some_and(|cached| Arc::ptr_eq(cached, client))
        {
            clients.remove(&self.connection_url);
        }
        Err(result)
    }

    pub async fn fetch_config(
        &self,
        node_id: &str,
    ) -> Result<Option<DitchConfig>, PostgresConfigError> {
        let client = self.connect().await?;
        debug!(
            node_id,
            "Fetching DitchConfig from PostgreSQL `ditch_configs`"
        );

        let row = self
            .bounded(
                &client,
                client.query_opt(
                    "SELECT config_json::TEXT FROM ditch_configs WHERE node_id = $1",
                    &[&node_id],
                ),
            )
            .await?;

        match row {
            Some(r) => {
                let raw_json: String = r.try_get(0)?;
                let (mut parsed, unknown): (DitchConfig, _) =
                    super::parse_reporting_unknown(raw_json.as_bytes())?;
                super::warn_unknown_keys(&unknown, "ditch_configs");
                if parsed.database_config_url.is_none() {
                    parsed.database_config_url = Some(self.connection_url.clone());
                }
                info!(
                    node_id,
                    "Loaded DitchConfig from PostgreSQL `ditch_configs`"
                );
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    pub async fn save_config(&self, config: &DitchConfig) -> Result<(), PostgresConfigError> {
        let client = self.connect().await?;
        let raw_json = serde_json::to_string(config)?;

        self.bounded(
            &client,
            client.execute(
                r#"
                INSERT INTO ditch_configs (node_id, config_json, updated_at)
                VALUES ($1, $2::TEXT::JSONB, NOW())
                ON CONFLICT (node_id) DO UPDATE
                SET config_json = EXCLUDED.config_json,
                    updated_at = NOW()
                "#,
                &[&config.node_id, &raw_json],
            ),
        )
        .await?;

        info!(
            node_id = %config.node_id,
            "Synchronized DitchConfig to PostgreSQL `ditch_configs` table"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_server_that_never_answers_times_out_instead_of_hanging() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let mut accepted = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.push(stream);
            }
        });
        let store = PostgresConfigStore::new(format!("postgres://ditch@127.0.0.1:{port}/ditch"));

        let started = std::time::Instant::now();
        let result = store.fetch_config("node").await;

        assert!(
            matches!(result, Err(PostgresConfigError::Timeout)),
            "{result:?}"
        );
        assert!(started.elapsed() < QUERY_TIMEOUT * 3);
        held.abort();
    }
}
