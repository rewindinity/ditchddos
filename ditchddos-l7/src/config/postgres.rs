use crate::config::model::DitchConfig;
use crate::postgres_tls::{PostgresConnectError, PostgresUrl};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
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
}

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
        let client = PostgresUrl::parse(&self.connection_url)
            .map_err(PostgresConnectError::from)?
            .connect_spawned("config")
            .await?;
        client.batch_execute(SCHEMA).await?;
        let client = Arc::new(client);
        shared().insert(self.connection_url.clone(), Arc::clone(&client));
        Ok(client)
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

        let row = client
            .query_opt(
                "SELECT config_json::TEXT FROM ditch_configs WHERE node_id = $1",
                &[&node_id],
            )
            .await?;

        match row {
            Some(r) => {
                let raw_json: String = r.try_get(0)?;
                let mut parsed: DitchConfig = serde_json::from_str(&raw_json)?;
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

        client
            .execute(
                r#"
                INSERT INTO ditch_configs (node_id, config_json, updated_at)
                VALUES ($1, $2::TEXT::JSONB, NOW())
                ON CONFLICT (node_id) DO UPDATE
                SET config_json = EXCLUDED.config_json,
                    updated_at = NOW()
                "#,
                &[&config.node_id, &raw_json],
            )
            .await?;

        info!(
            node_id = %config.node_id,
            "Synchronized DitchConfig to PostgreSQL `ditch_configs` table"
        );
        Ok(())
    }
}
