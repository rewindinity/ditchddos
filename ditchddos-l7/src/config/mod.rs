pub mod model;
pub mod postgres;

use arc_swap::{ArcSwap, Guard};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tracing::{debug, info};

pub use model::*;
pub use postgres::{PostgresConfigError, PostgresConfigStore};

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
}

/// Lock-free configuration engine backed by [`ArcSwap`] and atomic file replacement.
#[derive(Debug, Clone)]
pub struct ConfigEngine {
    config_path: PathBuf,
    current: Arc<ArcSwap<DitchConfig>>,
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

        let engine = Self {
            config_path,
            current: Arc::new(ArcSwap::from_pointee(initial_config)),
        };

        engine.sync_with_postgres_if_configured().await?;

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

        Ok(Self {
            config_path,
            current: Arc::new(ArcSwap::from_pointee(initial_config)),
        })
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
        self.current.store(Arc::clone(&shared));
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

    pub async fn reload(&self) -> Result<Arc<DitchConfig>, ConfigError> {
        let disk_config = Self::read_from_disk(&self.config_path)?;
        self.current.store(Arc::new(disk_config));
        self.sync_with_postgres_if_configured().await?;
        Ok(self.snapshot())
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
                self.current.store(Arc::new(remote_cfg));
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
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|source| ConfigError::WriteTempFile {
                    tmp_path: tmp_path.clone(),
                    source,
                })?;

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
            mode: DomainMode::Proxy {
                backend_url: "http://127.0.0.1:8000".to_string(),
            },
            protocols: ProtocolConfig::default(),
            tls: TlsCertConfig::Acme,
            limits: DomainLimits::default(),
            optimization: OptimizationConfig::default(),
            uptime_monitor: UptimeMonitorConfig::default(),
            waf: DomainWafConfig::default(),
            error_pages: ErrorPageConfig::DefaultTemplate,
            challenge: ChallengeConfig::default(),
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
