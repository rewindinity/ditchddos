use super::postgres::{CONFIG_CHANNEL, PostgresConfigError, PostgresConfigStore};
use super::{ConfigCheck, ConfigEngine, DitchConfig};
use crate::postgres_tls::{PostgresConnectError, PostgresUrl};
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_postgres::AsyncMessage;
use tracing::{debug, info, warn};

const RECONNECT_DELAY: Duration = Duration::from_secs(5);
/// Polling waits for the listener, so a database that stalls must not hold it up.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(20);

/// Follows this node's `ditch_configs` row through `LISTEN`, and polls every `config_poll_secs`
/// besides, since a notification is lost whenever the listening connection is down. A changed
/// row must pass `check` and is then handed to `applied`.
pub fn spawn_database_watch<F, Fut>(
    engine: ConfigEngine,
    check: Arc<ConfigCheck>,
    applied: F,
) -> JoinHandle<()>
where
    F: Fn(Arc<DitchConfig>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send,
{
    crate::supervise::spawn_critical("database config watch", async move {
        let mut changes = engine.subscribe();
        loop {
            let config = engine.snapshot();
            let Some(url) = database_url(&config) else {
                if changes.changed().await.is_err() {
                    return;
                }
                continue;
            };
            let poll = Duration::from_secs(config.config_poll_secs.max(1));

            let listening = tokio::time::timeout(LISTEN_TIMEOUT, listen(&url, &config.node_id))
                .await
                .unwrap_or(Err(PostgresConfigError::Timeout));
            let mut notified = match listening {
                Ok(listening) => Some(listening),
                Err(err) => {
                    warn!(%err, "Cannot listen for `ditch_configs` changes; polling only");
                    None
                }
            };
            refresh(&engine, &check, &applied).await;

            let retry_at = tokio::time::Instant::now() + RECONNECT_DELAY.max(poll);
            loop {
                tokio::select! {
                    message = async {
                        match &mut notified {
                            Some((_, rx)) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if message.is_none() {
                            warn!("Lost the `ditch_configs` change listener; reconnecting");
                            tokio::time::sleep(RECONNECT_DELAY).await;
                            break;
                        }
                        refresh(&engine, &check, &applied).await;
                    }
                    () = tokio::time::sleep(poll) => {
                        refresh(&engine, &check, &applied).await;
                        if notified.is_none() && tokio::time::Instant::now() >= retry_at {
                            break;
                        }
                    }
                    changed = changes.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        let now = engine.snapshot();
                        if database_url(&now) != Some(url.clone()) || now.config_poll_secs != config.config_poll_secs {
                            break;
                        }
                    }
                }
            }
        }
    })
}

fn database_url(config: &DitchConfig) -> Option<String> {
    config
        .database_config_url
        .as_deref()
        .filter(|url| !url.trim().is_empty())
        .map(str::to_owned)
}

async fn refresh<F, Fut>(engine: &ConfigEngine, check: &Arc<ConfigCheck>, applied: &F)
where
    F: Fn(Arc<DitchConfig>) -> Fut,
    Fut: Future<Output = ()>,
{
    match engine.refresh_from_database(check).await {
        Ok(Some(config)) => applied(config).await,
        Ok(None) => {}
        Err(err) => warn!(%err, "Keeping the active configuration"),
    }
}

type Listening = (tokio_postgres::Client, mpsc::Receiver<()>);

/// The receiver ends when the connection does. The client must be kept, or the connection closes.
async fn listen(url: &str, node_id: &str) -> Result<Listening, PostgresConfigError> {
    PostgresConfigStore::new(url).connect().await?;
    let (client, mut connection) = PostgresUrl::parse(url)
        .map_err(PostgresConnectError::from)?
        .connect()
        .await?;
    let (tx, rx) = mpsc::channel(1);
    let node_id = node_id.to_owned();
    tokio::spawn(async move {
        loop {
            match poll_fn(|cx| connection.poll_message(cx)).await {
                Some(Ok(AsyncMessage::Notification(note))) if note.payload() == node_id => {
                    // A full channel already holds a pending refresh, which reads the newest row.
                    let _ = tx.try_send(());
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    debug!(%err, "The `ditch_configs` listener connection failed");
                    return;
                }
                None => return,
            }
        }
    });
    client
        .batch_execute(&format!("LISTEN {CONFIG_CHANNEL}"))
        .await
        .map_err(PostgresConfigError::Database)?;
    info!("Listening for `ditch_configs` changes");
    Ok((client, rx))
}
