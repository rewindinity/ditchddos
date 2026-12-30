/// Writes a settings block and its field-by-field override from one field list, so that the two
/// cannot drift apart. `@opt` marks a field that is already an `Option`, whose override keeps the
/// same type and falls back to the base when unset.
macro_rules! settings_with_override {
    (@merge plain, $over:expr, $base:expr) => {
        $over.clone().unwrap_or_else(|| $base.clone())
    };
    (@merge opt, $over:expr, $base:expr) => {
        $over.clone().or_else(|| $base.clone())
    };
    (@munch $head:tt [$($done:tt)*]
        $(#[$doc:meta])* @opt $field:ident: $kind:ty = $default:expr, $($rest:tt)*) => {
        settings_with_override!(@munch $head
            [$($done)* {[$(#[$doc])*] $field: $kind; $kind; $default; opt}] $($rest)*);
    };
    (@munch $head:tt [$($done:tt)*]
        $(#[$doc:meta])* $field:ident: $kind:ty = $default:expr, $($rest:tt)*) => {
        settings_with_override!(@munch $head
            [$($done)* {[$(#[$doc])*] $field: $kind; Option<$kind>; $default; plain}] $($rest)*);
    };
    (@munch [[$($config_attr:tt)*] $config:ident [$($over_attr:tt)*] $over:ident $merge:ident]
        [$({[$($doc:tt)*] $field:ident: $kind:ty; $over_kind:ty; $default:expr; $how:ident})*]) => {
        $($config_attr)*
        #[serde(default, deny_unknown_fields)]
        pub struct $config {
            $($($doc)* pub $field: $kind,)*
        }

        impl Default for $config {
            fn default() -> Self {
                Self { $($field: $default,)* }
            }
        }

        $($over_attr)*
        #[serde(default, deny_unknown_fields)]
        pub struct $over {
            $(#[serde(skip_serializing_if = "Option::is_none")] pub $field: $over_kind,)*
        }

        impl $over {
            #[must_use]
            pub fn $merge(&self, base: &$config) -> $config {
                $config {
                    $($field: settings_with_override!(@merge $how, self.$field, base.$field),)*
                }
            }

            #[must_use]
            pub fn is_empty(&self) -> bool {
                true $(&& self.$field.is_none())*
            }
        }
    };
    (
        $(#[$config_attr:meta])* pub struct $config:ident;
        $(#[$over_attr:meta])* pub struct $over:ident;
        pub fn $merge:ident;
        $($fields:tt)*
    ) => {
        settings_with_override!(@munch
            [[$(#[$config_attr])*] $config [$(#[$over_attr])*] $over $merge] [] $($fields)*);
    };
}

/// Writes a `Debug` that names every field, so that a new one, possibly a secret, cannot be added
/// without deciding how it prints. `field: expr` prints the expression instead of the value.
macro_rules! redacted_debug {
    (@shown $field:ident) => {
        $field
    };
    (@shown $field:ident, $shown:expr) => {
        $shown
    };
    ($kind:ident { $($field:ident $(: $shown:expr)?),* $(,)? }) => {
        impl std::fmt::Debug for $kind {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let Self { $($field),* } = self;
                $(let _ = $field;)*
                f.debug_struct(stringify!($kind))
                    $(.field(stringify!($field), &redacted_debug!(@shown $field $(, $shown)?)))*
                    .finish()
            }
        }
    };
}

pub mod access;
mod adaptive;
pub mod agents;
pub mod api;
pub mod cache;
pub mod crs;
mod db_watch;
mod defense;
mod domain_index;
mod durations;
pub mod edge;
pub mod export;
pub mod expr;
pub mod feeds;
pub mod firewall;
mod graphql;
mod grpc;
mod ha;
pub mod login;
pub mod model;
mod notify;
pub mod panel;
mod pentest;
pub mod postgres;
mod rule_tests;
mod shield;
pub mod streams;
pub mod sync;
pub mod threats;
pub mod under_attack;
pub mod xdp;

use crate::layout::{AtomicWriteStage, write_atomic};
use arc_swap::{ArcSwap, Guard};
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, info, warn};

pub use access::*;
pub use adaptive::*;
pub use agents::*;
pub use api::*;
pub use cache::*;
pub use crs::*;
pub use db_watch::spawn_database_watch;
pub use defense::*;
pub use domain_index::DomainIndex;
pub use durations::check_durations;
pub(crate) use durations::clamp_durations;
pub use edge::*;
pub use export::*;
pub use expr::*;
pub use feeds::*;
pub use firewall::*;
pub use graphql::*;
pub use grpc::*;
pub use ha::*;
pub use login::*;
pub use model::*;
pub use notify::*;
pub use panel::*;
pub use pentest::*;
pub use postgres::{PostgresConfigError, PostgresConfigStore};
pub use rule_tests::*;
pub use shield::*;
pub use streams::*;
pub use sync::{
    PULL_NAME_RULE, PULL_SCHEME, PathSegment, SyncScope, is_pull_name, parse_local_path,
    validate_sync,
};
pub use threats::*;
pub use under_attack::*;
pub use xdp::{
    DEFAULT_AMP_PORTS, MAX_AUTO_BAN_SECS, SynProxyConfig, SynProxyMode, XdpLimitsConfig,
    XdpLimitsOverride, XdpQuicConfig, effective_limits, validate_limits, validate_quic,
    validate_synproxy,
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

    #[error("the configuration file task failed: {0}")]
    FileTask(String),

    #[error("the system random number generator failed while generating `server_secret_key`")]
    GenerateSecret,

    #[error("refusing the configuration from {origin}: {message}")]
    Invalid {
        origin: &'static str,
        message: String,
    },
}

pub type ConfigCheck = dyn Fn(&DitchConfig) -> Result<(), String> + Send + Sync;

/// Keys that an older release wrote and this one no longer reads, accepted without a word, as
/// dotted paths where `*` stands for any one segment.
pub const RETIRED_KEYS: &[&str] = &[];

fn is_retired(path: &str) -> bool {
    RETIRED_KEYS.iter().any(|pattern| {
        let (mut wanted, mut got) = (pattern.split('.'), path.split('.'));
        loop {
            match (wanted.next(), got.next()) {
                (None, None) => return true,
                (Some(w), Some(g)) if w == "*" || w == g => {}
                _ => return false,
            }
        }
    })
}

/// Parses like `serde_json` and lists the dotted path of every key that no field took, such as
/// `domains.0.limits.read_timout_ms`.
pub fn parse_reporting_unknown<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<(T, Vec<String>), serde_json::Error> {
    let mut unknown = Vec::new();
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value: T = serde_ignored::deserialize(&mut deserializer, |path| {
        let path = path.to_string();
        if !is_retired(&path) {
            unknown.push(path);
        }
    })?;
    deserializer.end()?;
    Ok((value, unknown))
}

pub fn warn_unknown_keys(unknown: &[String], origin: &str) {
    for key in unknown {
        warn!(origin, key = %key, "Ignoring an unknown configuration key");
    }
}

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
    config_path: Arc<Path>,
    current: Arc<ArcSwap<DitchConfig>>,
    domains: Arc<domain_index::DomainIndexCache>,
    changes: watch::Sender<()>,
    /// Held from the snapshot an edit starts from until it is published, so that panel edits,
    /// cluster pushes, reloads and database refreshes never publish over one another.
    edits: Arc<tokio::sync::Mutex<()>>,
}

/// One read-modify-write of the configuration: nothing else is saved while it is held.
pub struct ConfigEdit<'a> {
    engine: &'a ConfigEngine,
    _held: tokio::sync::MutexGuard<'a, ()>,
}

impl ConfigEdit<'_> {
    /// The configuration this edit starts from.
    #[must_use]
    pub fn current(&self) -> Arc<DitchConfig> {
        self.engine.snapshot()
    }

    pub async fn save(&self, new_config: DitchConfig) -> Result<Arc<DitchConfig>, ConfigError> {
        self.engine.save_held(new_config).await
    }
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

        let table_agrees = engine.sync_with_postgres_if_configured().await?;
        engine.ensure_strong_server_secret(table_agrees).await?;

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
            config_path: config_path.into(),
            current: Arc::new(ArcSwap::from_pointee(initial_config)),
            domains: Arc::default(),
            changes: watch::Sender::new(()),
            edits: Arc::default(),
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

    /// [`DitchConfig::find_domain`] through an index built once per snapshot.
    #[must_use]
    pub fn find_domain<'a>(
        &self,
        config: &'a Arc<DitchConfig>,
        host: &str,
    ) -> Option<&'a DomainConfig> {
        self.domains.find(config, host)
    }

    /// The index behind [`Self::find_domain`] for `config`, shared rather than built twice.
    pub(crate) fn domain_index(&self, config: &Arc<DitchConfig>) -> Arc<DomainIndex> {
        self.domains.index(config)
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

    /// Waits for any other edit, reload or refresh to finish.
    pub async fn edit(&self) -> ConfigEdit<'_> {
        ConfigEdit {
            engine: self,
            _held: self.edits.lock().await,
        }
    }

    /// A whole new configuration. A change derived from the current one belongs in [`Self::edit`],
    /// which keeps that configuration current until the change is saved.
    pub async fn save(&self, new_config: DitchConfig) -> Result<Arc<DitchConfig>, ConfigError> {
        self.edit().await.save(new_config).await
    }

    async fn save_held(&self, new_config: DitchConfig) -> Result<Arc<DitchConfig>, ConfigError> {
        if let Some(db_url) = new_config
            .database_config_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let store = PostgresConfigStore::new(db_url);
            store.save_config(&new_config).await?;
        }

        let shared = Arc::new(new_config);
        self.write_off_runtime(&shared).await?;
        self.publish(Arc::clone(&shared));
        info!(path = %self.config_path.display(), "Saved and applied the configuration");
        Ok(shared)
    }

    /// Rereads `config.json`, and the node's `ditch_configs` row where one is configured, and keeps
    /// the active configuration unless what was read passes `check`.
    /// Publishes nothing when what was read equals the active configuration, so that unchanged
    /// state derived from it is not rebuilt.
    pub async fn reload(&self, check: &Arc<ConfigCheck>) -> Result<Arc<DitchConfig>, ConfigError> {
        let _held = self.edits.lock().await;
        let path = self.config_path.clone();
        let disk = Arc::new(Self::off_runtime(move || Self::read_from_disk(&path)).await?);
        Self::check_off_runtime(check, &disk, "config.json").await?;

        let next = match disk
            .database_config_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
        {
            Some(url) => {
                let store = PostgresConfigStore::new(url);
                match store.fetch_config(&disk.node_id).await? {
                    Some(remote) => {
                        let remote = Arc::new(remote.for_node_from_database(&disk));
                        Self::check_off_runtime(check, &remote, "ditch_configs").await?;
                        if remote != disk {
                            self.write_off_runtime(&remote).await?;
                        }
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

        let current = self.snapshot();
        if *current == *next {
            return Ok(current);
        }
        self.publish(Arc::clone(&next));
        Ok(next)
    }

    async fn off_runtime<T: Send + 'static>(
        task: impl FnOnce() -> Result<T, ConfigError> + Send + 'static,
    ) -> Result<T, ConfigError> {
        tokio::task::spawn_blocking(task)
            .await
            .map_err(|err| ConfigError::FileTask(err.to_string()))?
    }

    /// `check_config` reads TLS, IP set and ban files.
    async fn check_off_runtime(
        check: &Arc<ConfigCheck>,
        config: &Arc<DitchConfig>,
        origin: &'static str,
    ) -> Result<(), ConfigError> {
        let (check, config) = (Arc::clone(check), Arc::clone(config));
        Self::off_runtime(move || {
            check(&config).map_err(|message| ConfigError::Invalid { origin, message })
        })
        .await
    }

    async fn write_off_runtime(&self, config: &Arc<DitchConfig>) -> Result<(), ConfigError> {
        let (path, config) = (self.config_path.clone(), Arc::clone(config));
        Self::off_runtime(move || Self::atomic_write_to_disk(&path, &config)).await
    }

    /// Applies this node's `ditch_configs` row if it differs from the active configuration and
    /// passes `check`. Returns the applied configuration. Like a cluster push, a row never replaces
    /// what [`DitchConfig::for_node`] keeps local, such as the panel credentials and the cluster key,
    /// since every node that follows the table holds a role that can write any node's row.
    pub async fn refresh_from_database(
        &self,
        check: &Arc<ConfigCheck>,
    ) -> Result<Option<Arc<DitchConfig>>, ConfigError> {
        let _held = self.edits.lock().await;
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
        let remote = remote.for_node_from_database(&current);
        if remote == *current {
            return Ok(None);
        }
        let shared = Arc::new(remote);
        Self::check_off_runtime(check, &shared, "ditch_configs").await?;

        self.write_off_runtime(&shared).await?;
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
    async fn ensure_strong_server_secret(&self, table_agrees: bool) -> Result<(), ConfigError> {
        let current = self.snapshot();
        if current.has_strong_server_secret() {
            return Ok(());
        }

        let mut updated = (*current).clone();
        updated.server_secret_key = generate_server_secret()?;
        if table_agrees {
            self.save(updated).await?;
        } else {
            // Saving to the table would replace a row that this node could not use.
            self.save_local(updated)?;
        }
        warn!(
            "Replaced a weak `server_secret_key` with a generated one; nodes that do not share a \
             configuration need the same key for clearance cookies to work across them"
        );
        Ok(())
    }

    /// Synchronizes local configuration with the `ditch_configs` table in PostgreSQL when
    /// `database_config_url` is set. The node starts with the `config.json` it has when the row is
    /// not valid or the database does not answer; the watch task follows the table from then on.
    ///
    /// Returns whether the table and this node now agree.
    async fn sync_with_postgres_if_configured(&self) -> Result<bool, ConfigError> {
        let current_snapshot = self.snapshot();
        let Some(db_url) = current_snapshot
            .database_config_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(true);
        };

        let store = PostgresConfigStore::new(db_url);
        let fetched = match store.fetch_config(&current_snapshot.node_id).await {
            Ok(fetched) => fetched,
            Err(err) => {
                warn!(%err, "Cannot read `ditch_configs`; starting with the local config.json");
                return Ok(false);
            }
        };
        match fetched {
            Some(remote_cfg) => {
                let remote_cfg = Arc::new(remote_cfg.for_node_from_database(&current_snapshot));
                let check: Arc<ConfigCheck> = Arc::new(crate::config_check::validate_config);
                if let Err(err) =
                    Self::check_off_runtime(&check, &remote_cfg, "ditch_configs").await
                {
                    warn!(%err, "Starting with the local config.json");
                    return Ok(false);
                }
                self.write_off_runtime(&remote_cfg).await?;
                self.publish(remote_cfg);
                info!(
                    node_id = %current_snapshot.node_id,
                    "Synchronized local config.json and ArcSwap from PostgreSQL `ditch_configs`"
                );
            }
            None => {
                if let Err(err) = store.save_config(&current_snapshot).await {
                    warn!(%err, "Cannot write this node's `ditch_configs` row");
                    return Ok(false);
                }
                info!(
                    node_id = %current_snapshot.node_id,
                    "Seeded initial configuration into PostgreSQL `ditch_configs`"
                );
            }
        }

        Ok(true)
    }

    /// Also returns the dotted paths of keys that nothing reads, which `check-config` refuses.
    pub fn read_file_reporting(path: &Path) -> Result<(DitchConfig, Vec<String>), ConfigError> {
        let content = fs::read(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        parse_reporting_unknown(&content).map_err(|source| ConfigError::ParseJson {
            path: path.to_path_buf(),
            source,
        })
    }

    /// A node still starts with unknown keys, so an upgrade that drops one cannot keep it down.
    fn read_from_disk(path: &Path) -> Result<DitchConfig, ConfigError> {
        let (cfg, unknown) = Self::read_file_reporting(path)?;
        let origin = path.display().to_string();
        warn_unknown_keys(&unknown, &origin);
        Ok(clamp_durations(cfg, &origin))
    }

    /// Writes a private temporary file, calls `fsync()`, and atomically renames it over `target_path`.
    fn atomic_write_to_disk(target_path: &Path, config: &DitchConfig) -> Result<(), ConfigError> {
        let serialized = serde_json::to_vec_pretty(config)?;
        // It holds password hashes, API keys and webhook URLs.
        write_atomic(target_path, &serialized, true).map_err(|err| match err.stage {
            AtomicWriteStage::Fsync => ConfigError::FsyncTempFile {
                tmp_path: err.path,
                source: err.source,
            },
            AtomicWriteStage::Rename => ConfigError::AtomicRename {
                tmp_path: err.path,
                target_path: target_path.to_path_buf(),
                source: err.source,
            },
            AtomicWriteStage::CreateDir
            | AtomicWriteStage::CreateTemp
            | AtomicWriteStage::Write => ConfigError::WriteTempFile {
                tmp_path: err.path,
                source: err.source,
            },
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn hidden_leftovers(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with('.'))
            .collect()
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn an_atomic_write_creates_its_directory_and_cleans_up_when_the_rename_fails() {
        let tmp = TempDir::new().expect("tempdir");
        let target = tmp.path().join("nested").join("config.json");
        ConfigEngine::atomic_write_to_disk(&target, &DitchConfig::default()).expect("write");
        let saved: DitchConfig =
            serde_json::from_slice(&std::fs::read(&target).expect("read")).expect("parse");
        assert_eq!(saved, DitchConfig::default());
        assert_eq!(mode(&target), 0o600);

        let blocked = tmp.path().join("blocked");
        std::fs::create_dir_all(blocked.join("inside")).expect("dir");
        let err = ConfigEngine::atomic_write_to_disk(&blocked, &DitchConfig::default())
            .expect_err("a directory is in the way");
        assert!(
            matches!(&err, ConfigError::AtomicRename { tmp_path, target_path, .. }
                if target_path == &blocked && tmp_path.parent() == Some(tmp.path())),
            "{err}"
        );
        assert!(hidden_leftovers(tmp.path()).is_empty());
        assert!(hidden_leftovers(&tmp.path().join("nested")).is_empty());
    }

    #[tokio::test]
    async fn load_or_init_creates_default_config_and_swaps_lock_free() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");

        let engine = ConfigEngine::load_or_init(&cfg_path)
            .await
            .expect("load_or_init succeeds");

        assert!(cfg_path.is_file());
        assert_eq!(
            fs::read_dir(tmp.path()).expect("dir").count(),
            1,
            "only config.json is left"
        );

        let initial = engine.load();
        assert_eq!(initial.node_id, "default");
        assert!(initial.domains.is_empty());

        let mut updated = (**initial).clone();
        updated.node_id = "edge-eu-central-1".to_string();
        updated.domains.push(DomainConfig {
            access: Default::default(),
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
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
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
    async fn a_node_starts_while_its_configuration_database_is_down() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let config = DitchConfig {
            node_id: "kept".to_string(),
            database_config_url: Some("postgres://u:p@127.0.0.1:1/none".to_string()),
            ..DitchConfig::default()
        };
        fs::write(&cfg_path, serde_json::to_vec(&config).expect("json")).expect("write");
        let engine = ConfigEngine::load_or_init(&cfg_path).await.expect("starts");
        assert_eq!(engine.load().node_id, "kept");
        assert!(engine.load().has_strong_server_secret());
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

        let held = engine.snapshot();
        let pass: Arc<ConfigCheck> = Arc::new(|_| Ok(()));
        let reloaded = engine.reload(&pass).await.expect("reload");
        assert!(Arc::ptr_eq(&held, &reloaded));
        assert!(
            !changes.has_changed().expect("sender alive"),
            "an unchanged file publishes nothing"
        );

        let edited = DitchConfig {
            node_id: "edited".to_string(),
            ..DitchConfig::default()
        };
        ConfigEngine::write_file(&cfg_path, &edited).expect("edit");
        engine.reload(&pass).await.expect("reload");
        assert!(changes.has_changed().expect("sender alive"));
        assert_eq!(engine.load().node_id, "edited");
    }

    #[tokio::test]
    async fn a_reload_waits_for_an_edit_and_never_publishes_an_older_file() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let engine = ConfigEngine::load_or_init_local(&cfg_path).expect("init local");
        let pass: Arc<ConfigCheck> = Arc::new(|_| Ok(()));

        let edit = engine.edit().await;
        let reload = tokio::spawn({
            let (engine, pass) = (engine.clone(), Arc::clone(&pass));
            async move {
                engine
                    .reload(&pass)
                    .await
                    .map(|config| config.node_id.clone())
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!reload.is_finished(), "the reload waits for the edit");

        let mut next = (*edit.current()).clone();
        next.node_id = "edited".to_string();
        edit.save(next).await.expect("save");
        drop(edit);

        assert_eq!(reload.await.expect("join").expect("reload"), "edited");
        assert_eq!(engine.load().node_id, "edited");
        assert_eq!(
            ConfigEngine::read_file(&cfg_path).expect("read").node_id,
            "edited"
        );
    }

    #[tokio::test]
    async fn a_reload_the_check_refuses_keeps_the_active_config() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.json");
        let engine = ConfigEngine::load_or_init_local(&cfg_path).expect("init local");
        let held = engine.snapshot();
        let edited = DitchConfig {
            node_id: "edited".to_string(),
            ..DitchConfig::default()
        };
        ConfigEngine::write_file(&cfg_path, &edited).expect("edit");

        let refuse: Arc<ConfigCheck> =
            Arc::new(|config: &DitchConfig| Err(format!("refused {}", config.node_id)));
        let err = engine.reload(&refuse).await.expect_err("refused");
        assert!(
            matches!(&err, ConfigError::Invalid { origin: "config.json", message } if message == "refused edited"),
            "{err:?}"
        );
        assert!(Arc::ptr_eq(&held, &engine.snapshot()));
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
