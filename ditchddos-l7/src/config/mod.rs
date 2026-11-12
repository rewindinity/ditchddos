pub mod cache;
mod db_watch;
pub mod edge;
pub mod expr;
pub mod feeds;
pub mod model;
pub mod notify;
pub mod panel;
pub mod postgres;
pub mod threats;
pub mod under_attack;
pub mod xdp;

use arc_swap::{ArcSwap, Guard};
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub use cache::*;
pub use db_watch::spawn_database_watch;
pub use edge::*;
pub use expr::*;
pub use feeds::*;
pub use model::*;
pub use notify::*;
pub use panel::*;
pub use postgres::{PostgresConfigError, PostgresConfigStore};
pub use threats::*;
pub use under_attack::*;
pub use xdp::{
    DEFAULT_AMP_PORTS, SynProxyConfig, SynProxyMode, XdpLimitsConfig, XdpLimitsOverride,
    XdpQuicConfig, effective_limits, validate_limits, validate_quic, validate_synproxy,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file `{path}`: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse configuration JSON from `{path}`: {source}")]
    ParseJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to serialize configuration to JSON: {0}")]
    SerializeJson(#[from] serde_json::Error),

    #[error("failed to write temporary configuration file `{tmp_path}`: {source}")]
    WriteTempFile {
        tmp_path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to fsync temporary configuration file `{tmp_path}`: {source}")]
    FsyncTempFile {
        tmp_path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to atomically rename `{tmp_path}` to `{target_path}`: {source}")]
    AtomicRename {
        tmp_path: PathBuf,
        target_path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("PostgreSQL configuration synchronization failed: {0}")]
    Postgres(#[from] PostgresConfigError),

    #[error("the system random number generator failed while generating `server_secret_key`")]
    GenerateSecret,

    #[error("refusing the configuration from {origin}: {message}")]
    Invalid {
        origin: &'static str,
        message: String,
    },
}

pub type ConfigCheck = dyn Fn(&DitchConfig) -> Result<(), String> + Send + Sync;

pub(crate) fn generate_server_secret() -> Result<String, ConfigError> {
    let mut bytes = [0u8; MIN_SERVER_SECRET_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ConfigError::GenerateSecret)?;

    let mut secret = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(secret, "{byte:02x}");
    }
    Ok(secret)
}

/// Lock-free configuration engine backed by [`ArcSwap`] and atomic file replacement.
#[derive(Debug, Clone)]
pub struct ConfigEngine {
    config_path: PathBuf,
    current: Arc<ArcSwap<DitchConfig>>,
    changes: watch::Sender<()>,
}

impl ConfigEngine {
    /// Loads `config.json` (or creates a default one) and synchronizes with PostgreSQL if configured.
    pub async fn load_or_init(config_path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let config_path = config_path.into();

        let initial_config = if config_path.exists() {
            Self::read_from_disk(&config_path)?
        } else {
            let default_cfg = DitchConfig::default();
            Self::atomic_write_to_disk(&config_path, &default_cfg)?;
            info!(
                path = %config_path.display(),
                "Initialized default DitchDDoS configuration file"
            );
            default_cfg
        };

        let engine = Self::new(config_path, initial_config);

        engine.sync_with_postgres_if_configured().await?;
        engine.ensure_strong_server_secret().await?;

        Ok(engine)
    }

    pub fn load_or_init_local(config_path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let config_path = config_path.into();

        let initial_config = if config_path.exists() {
            Self::read_from_disk(&config_path)?
        } else {
            let default_cfg = DitchConfig::default();
            Self::atomic_write_to_disk(&config_path, &default_cfg)?;
            default_cfg
        };

        Ok(Self::new(config_path, initial_config))
    }

    fn new(config_path: PathBuf, initial_config: DitchConfig) -> Self {
        crate::net::apply(&initial_config);
        Self {
            config_path,
            current: Arc::new(ArcSwap::from_pointee(initial_config)),
            changes: watch::Sender::new(()),
        }
    }

    fn publish(&self, config: Arc<DitchConfig>) {
        crate::net::apply(&config);
        self.current.store(config);
        self.changes.send_replace(());
    }

    /// For background workers that keep state derived from the configuration. Request handling
    /// reads the pointer instead.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// Lock-free read of the active configuration pointer.
    #[inline]
    #[must_use]
    pub fn load(&self) -> Guard<Arc<DitchConfig>> {
        self.current.load()
    }

    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> Arc<DitchConfig> {
        self.current.load_full()
    }

    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Atomically persists `new_config` (`tmp` -> `fsync` -> `rename`) and swaps the `ArcSwap` pointer.
    pub fn save_local(&self, new_config: DitchConfig) -> Result<Arc<DitchConfig>, ConfigError> {
        Self::atomic_write_to_disk(&self.config_path, &new_config)?;
        let shared = Arc::new(new_config);
        self.publish(Arc::clone(&shared));
        info!(
            path = %self.config_path.display(),
            "Atomically saved configuration and swapped ArcSwap pointer"
        );
        Ok(shared)
    }

    pub async fn save(&self, new_config: DitchConfig) -> Result<Arc<DitchConfig>, ConfigError> {
        if let Some(db_url) = new_config
            .database_config_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let store = PostgresConfigStore::new(db_url);
            store.save_config(&new_config).await?;
        }

        self.save_local(new_config)
    }

    /// Rereads `config.json`, and the node's `ditch_configs` row where one is configured, and keeps
    /// the active configuration unless what was read passes `check`.
    pub async fn reload(&self, check: &ConfigCheck) -> Result<Arc<DitchConfig>, ConfigError> {
        let disk = Self::read_from_disk(&self.config_path)?;
        check(&disk).map_err(|message| ConfigError::Invalid {
            origin: "config.json",
            message,
        })?;

        let next = match disk
            .database_config_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
        {
            Some(url) => {
                let store = PostgresConfigStore::new(url);
                match store.fetch_config(&disk.node_id).await? {
                    Some(remote) => {
                        check(&remote).map_err(|message| ConfigError::Invalid {
                            origin: "ditch_configs",
                            message,
                        })?;
                        Self::atomic_write_to_disk(&self.config_path, &remote)?;
                        remote
                    }
                    None => {
                        store.save_config(&disk).await?;
                        disk
                    }
                }
            }
            None => disk,
        };

        let shared = Arc::new(next);
        self.publish(Arc::clone(&shared));
        Ok(shared)
    }

    /// Applies this node's `ditch_configs` row if it differs from the active configuration and
    /// passes `check`. Returns the applied configuration.
    pub async fn refresh_from_database(
        &self,
        check: &ConfigCheck,
    ) -> Result<Option<Arc<DitchConfig>>, ConfigError> {
        let current = self.snapshot();
        let Some(url) = current
            .database_config_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
        else {
            return Ok(None);
        };
        let Some(remote) = PostgresConfigStore::new(url)
            .fetch_config(&current.node_id)
            .await?
        else {
            return Ok(None);
        };
        if remote == *current {
            return Ok(None);
        }
        check(&remote).map_err(|message| ConfigError::Invalid {
            origin: "ditch_configs",
            message,
        })?;

        Self::atomic_write_to_disk(&self.config_path, &remote)?;
        let shared = Arc::new(remote);
        self.publish(Arc::clone(&shared));
        info!(node_id = %shared.node_id, "Applied a changed `ditch_configs` row");
        Ok(Some(shared))
    }

    /// Reads a configuration file without creating, rewriting or synchronizing anything.
    pub fn read_file(path: &Path) -> Result<DitchConfig, ConfigError> {
        Self::read_from_disk(path)
    }

    /// Atomic and owner-only, as every write of the engine is.
    pub fn write_file(path: &Path, config: &DitchConfig) -> Result<(), ConfigError> {
        Self::atomic_write_to_disk(path, config)
    }

    /// Runs after the PostgreSQL sync, so nodes sharing that table adopt one key instead of each
    /// generating their own.
    async fn ensure_strong_server_secret(&self) -> Result<(), ConfigError> {
        let current = self.snapshot();
        if current.has_strong_server_secret() {
            return Ok(());
        }

        let mut updated = (*current).clone();
        updated.server_secret_key = generate_server_secret()?;
        self.save(updated).await?;
        warn!(
            "Replaced a weak `server_secret_key` with a generated one; nodes that do not share a \
             configuration need the same key for clearance cookies to work across them"
        );
        Ok(())
    }

    /// Synchronizes local configuration with the `ditch_configs` table in PostgreSQL when `database_config_url` is set.
    pub async fn sync_with_postgres_if_configured(&self) -> Result<(), ConfigError> {
        let current_snapshot = self.snapshot();
        let Some(db_url) = current_snapshot
            .database_config_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(());
        };

        let store = PostgresConfigStore::new(db_url);
        match store.fetch_config(&current_snapshot.node_id).await? {
            Some(remote_cfg) => {
                Self::atomic_write_to_disk(&self.config_path, &remote_cfg)?;
                self.publish(Arc::new(remote_cfg));
                info!(
                    node_id = %current_snapshot.node_id,
                    "Synchronized local config.json and ArcSwap from PostgreSQL `ditch_configs`"
                );
            }
            None => {
                store.save_config(&current_snapshot).await?;
                info!(
                    node_id = %current_snapshot.node_id,
                    "Seeded initial configuration into PostgreSQL `ditch_configs`"
                );
            }
        }

        Ok(())
    }

    fn read_from_disk(path: &Path) -> Result<DitchConfig, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: DitchConfig =
            serde_json::from_str(&content).map_err(|source| ConfigError::ParseJson {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(cfg)
    }

    /// Writes `config.json.tmp`, calls `fsync()`, and atomically renames over `target_path`.
    fn atomic_write_to_disk(target_path: &Path, config: &DitchConfig) -> Result<(), ConfigError> {
        if let Some(parent) = target_path.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent).map_err(|source| ConfigError::WriteTempFile {
                tmp_path: parent.to_path_buf(),
                source,
            })?;
        }

        let tmp_path = Self::temp_path_for(target_path);
        let serialized = serde_json::to_vec_pretty(config)?;

        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            // It holds password hashes, API keys and webhook URLs.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut tmp_file =
                options
                    .open(&tmp_path)
                    .map_err(|source| ConfigError::WriteTempFile {
                        tmp_path: tmp_path.clone(),
                        source,
                    })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tmp_file
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|source| ConfigError::WriteTempFile {
                        tmp_path: tmp_path.clone(),
                        source,
                    })?;
            }

            tmp_file
                .write_all(&serialized)
                .map_err(|source| ConfigError::WriteTempFile {
                    tmp_path: tmp_path.clone(),
                    source,
                })?;

            tmp_file
                .flush()
                .map_err(|source| ConfigError::WriteTempFile {
                    tmp_path: tmp_path.clone(),
                    source,
                })?;

            tmp_file
                .sync_all()
                .map_err(|source| ConfigError::FsyncTempFile {
                    tmp_path: tmp_path.clone(),
                    source,
                })?;
        }

        fs::rename(&tmp_path, target_path).map_err(|source| ConfigError::AtomicRename {
            tmp_path: tmp_path.clone(),
            target_path: target_path.to_path_buf(),
            source,
        })?;

        if let Some(parent) = target_path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }

        debug!(
            target = %target_path.display(),
            "Completed atomic configuration file write (tmp -> fsync -> rename)"
        );

        Ok(())
    }

    #[must_use]
    pub fn temp_path_for(target_path: &Path) -> PathBuf {
        let mut os_str = target_path.as_os_str().to_os_string();
        os_str.push(".tmp");
        PathBuf::from(os_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn load_or_init_creates_default_config_and_swaps_lock_free() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");

        let engine = ConfigEngine::load_or_init(&cfg_path)
            .await
            .expect("load_or_init succeeds");

        assert!(cfg_path.is_file());
        assert!(!ConfigEngine::temp_path_for(&cfg_path).exists());

        let initial = engine.load();
        assert_eq!(initial.node_id, "default");
        assert!(initial.domains.is_empty());

        let mut updated = (**initial).clone();
        updated.node_id = "edge-eu-central-1".to_string();
        updated.domains.push(DomainConfig {
            domain: "example.com".to_string(),
            mode: DomainMode::proxy("http://127.0.0.1:8000".to_string()),
            protocols: ProtocolConfig::default(),
            tls: TlsCertConfig::default(),
            limits: DomainLimits::default(),
            optimization: OptimizationConfig::default(),
            uptime_monitor: UptimeMonitorConfig::default(),
            waf: DomainWafConfig::default(),
            error_pages: ErrorPageConfig::default(),
            challenge: ChallengeConfig::default(),
            cors: CorsConfig::default(),
            headers: HeadersConfig::default(),
        });

        engine.save(updated).await.expect("atomic save succeeds");

        let after = engine.load();
        assert_eq!(after.node_id, "edge-eu-central-1");
        assert_eq!(after.domains.len(), 1);
        assert_eq!(after.domains[0].domain, "example.com");

        let reloaded_engine = ConfigEngine::load_or_init(&cfg_path)
            .await
            .expect("reload from disk");
        assert_eq!(reloaded_engine.load().node_id, "edge-eu-central-1");
        assert_eq!(reloaded_engine.load().domains.len(), 1);
    }

    #[tokio::test]
    async fn a_new_config_gets_a_random_secret_that_survives_a_restart() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");

        let first = ConfigEngine::load_or_init(&cfg_path).await.expect("init");
        let other = ConfigEngine::load_or_init(tmp.path().join("other.json"))
            .await
            .expect("init other");
        let restarted = ConfigEngine::load_or_init(&cfg_path).await.expect("reload");

        assert!(first.load().has_strong_server_secret());
        assert_eq!(first.load().server_secret_key.len(), 64);
        assert_eq!(
            first.load().server_secret_key,
            restarted.load().server_secret_key
        );
        assert_ne!(
            first.load().server_secret_key,
            other.load().server_secret_key
        );
    }

    #[tokio::test]
    async fn weak_secrets_in_existing_configs_are_replaced_on_disk() {
        for secret in [
            DitchConfig::default().server_secret_key,
            "short".to_string(),
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let cfg_path = tmp.path().join("config.json");
            let config = DitchConfig {
                node_id: "kept".to_string(),
                server_secret_key: secret.clone(),
                ..DitchConfig::default()
            };
            fs::write(&cfg_path, serde_json::to_vec(&config).expect("json")).expect("write");

            let engine = ConfigEngine::load_or_init(&cfg_path).await.expect("load");

            assert!(engine.load().has_strong_server_secret());
            assert_eq!(engine.load().node_id, "kept");
            let saved: DitchConfig =
                serde_json::from_slice(&fs::read(&cfg_path).expect("read")).expect("json");
            assert_eq!(saved.server_secret_key, engine.load().server_secret_key);
        }
    }

    #[tokio::test]
    async fn a_strong_secret_is_left_alone() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let config = DitchConfig {
            server_secret_key: "k".repeat(MIN_SERVER_SECRET_BYTES),
            ..DitchConfig::default()
        };
        fs::write(&cfg_path, serde_json::to_vec(&config).expect("json")).expect("write");

        let engine = ConfigEngine::load_or_init(&cfg_path).await.expect("load");

        assert_eq!(engine.load().server_secret_key, config.server_secret_key);
    }

    #[tokio::test]
    async fn subscribers_hear_about_every_way_of_replacing_the_config() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let engine = ConfigEngine::load_or_init_local(&cfg_path).expect("init local");
        let mut changes = engine.subscribe();

        assert!(!changes.has_changed().expect("sender alive"));

        engine
            .save_local(DitchConfig::default())
            .expect("save_local");
        assert!(changes.has_changed().expect("sender alive"));
        changes.mark_unchanged();

        engine.save(DitchConfig::default()).await.expect("save");
        assert!(changes.has_changed().expect("sender alive"));
        changes.mark_unchanged();

        engine.reload(&|_| Ok(())).await.expect("reload");
        assert!(changes.has_changed().expect("sender alive"));
    }

    #[test]
    fn concurrent_lock_free_reads_while_updating() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let engine = ConfigEngine::load_or_init_local(&cfg_path).expect("init local");

        let reader_handles: Vec<_> = (0..8)
            .map(|_| {
                let eng = engine.clone();
                std::thread::spawn(move || {
                    for _ in 0..1_000 {
                        let guard = eng.load();
                        assert!(!guard.node_id.is_empty());
                    }
                })
            })
            .collect();

        for i in 0..20 {
            let mut next = (**engine.load()).clone();
            next.node_id = format!("node-{i}");
            engine.save_local(next).expect("save_local");
        }

        for handle in reader_handles {
            handle.join().expect("reader thread panicked");
        }

        assert_eq!(engine.load().node_id, "node-19");
    }
}
