use crate::config::model::DitchConfig;
use thiserror::Error;
use tokio_postgres::NoTls;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum PostgresConfigError {
    #[error("PostgreSQL connection or query error: {0}")]
    Database(#[from] tokio_postgres::Error),

    #[error("failed to serialize or deserialize DitchConfig JSON in `ditch_configs`: {0}")]
    Json(#[from] serde_json::Error),
}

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

    async fn connect(&self) -> Result<tokio_postgres::Client, PostgresConfigError> {
        let (client, connection) = tokio_postgres::connect(&self.connection_url, NoTls).await?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::error!(error = %err, "PostgreSQL config connection task terminated");
            }
        });

        client
            .batch_execute(
                r#"
                CREATE TABLE IF NOT EXISTS ditch_configs (
                    node_id VARCHAR(128) PRIMARY KEY,
                    config_json JSONB NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                "#,
            )
            .await?;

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
                VALUES ($1, $2::JSONB, NOW())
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
