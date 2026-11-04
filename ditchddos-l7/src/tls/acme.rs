use crate::config::{ConfigEngine, DitchConfig, TlsCertConfig, normalize_domain};
use crate::layout::DirectoryLayout;
use crate::tls::cert::{
    CertRegistry, CertSource, RegisteredCert, TlsError, acme_cert_paths,
    is_valid_dns_domain_or_wildcard, load_registered_cert_from_pem_bytes,
};
use crate::tls::ring_crypto_provider;
use arc_swap::ArcSwap;
use bytes::Bytes;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, BodyWrapper, ChallengeType,
    HttpClient, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, Notify, watch};
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

pub const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
pub const DEFAULT_ACME_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
pub const DEFAULT_ACME_RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("invalid DNS domain identifier `{domain}` for ACME order")]
    InvalidDomain { domain: String },

    #[error("HTTP-01 ACME challenge cannot authorize wildcard domain `{domain}`")]
    WildcardUnsupportedForHttp01 { domain: String },

    #[error("ACME protocol error: {0}")]
    Protocol(#[from] instant_acme::Error),

    #[error("ACME authorization for `{domain}` did not offer an http-01 challenge")]
    MissingHttp01Challenge { domain: String },

    #[error("ACME authorization for `{domain}` entered unusable state `{status:?}`")]
    AuthorizationNotUsable {
        domain: String,
        status: AuthorizationStatus,
    },

    #[error("ACME order for `{domain}` did not reach Ready status (got `{status:?}`)")]
    OrderNotReady { domain: String, status: OrderStatus },

    #[error("failed to persist ACME file `{path}`: {source}")]
    PersistFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to serialize or parse ACME account credentials: {0}")]
    AccountCredentialsJson(#[from] serde_json::Error),

    #[error(transparent)]
    Tls(#[from] TlsError),
}

/// RFC 8555 §8.3 requires base64url characters (`[A-Za-z0-9_-]`) for HTTP-01 tokens.
#[must_use]
pub fn is_valid_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Lock-free in-memory store serving `GET /.well-known/acme-challenge/{token}` responses.
#[derive(Debug, Clone)]
pub struct AcmeChallengeStore {
    tokens: Arc<ArcSwap<HashMap<String, Bytes>>>,
}

impl Default for AcmeChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AcmeChallengeStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    pub fn insert(&self, token: impl Into<String>, key_authorization: impl Into<Bytes>) {
        let token = token.into();
        let value = key_authorization.into();
        self.tokens.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(token.clone(), value.clone());
            next
        });
    }

    #[must_use]
    pub fn insert_guarded(
        &self,
        token: impl Into<String>,
        key_authorization: impl Into<Bytes>,
    ) -> ChallengeTokenGuard {
        let token = token.into();
        self.insert(token.clone(), key_authorization);
        ChallengeTokenGuard {
            store: self.clone(),
            token,
        }
    }

    pub fn remove(&self, token: &str) -> bool {
        let mut removed = false;
        self.tokens.rcu(|current| {
            let mut next = (**current).clone();
            removed = next.remove(token).is_some();
            next
        });
        removed
    }

    #[must_use]
    pub fn get(&self, token: &str) -> Option<Bytes> {
        if !is_valid_acme_token(token) {
            return None;
        }
        self.tokens.load().get(token).cloned()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.load().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.load().is_empty()
    }
}

pub struct ChallengeTokenGuard {
    store: AcmeChallengeStore,
    token: String,
}

impl Drop for ChallengeTokenGuard {
    fn drop(&mut self) {
        self.store.remove(&self.token);
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AcmeReconcileReport {
    pub provisioned_or_renewed: usize,
    pub valid_unchanged: usize,
    pub skipped_wildcard: usize,
    pub failed: usize,
}

#[derive(Clone)]
enum AcmeHttpTransport {
    PlatformTls,
    CustomRootCaPem(PathBuf),
    PlainHttp,
    Custom(Arc<dyn Fn() -> Box<dyn HttpClient> + Send + Sync>),
}

impl AcmeHttpTransport {
    fn account_builder(&self) -> Result<AccountBuilder, AcmeError> {
        let _ = ring_crypto_provider();
        match self {
            Self::PlatformTls => Ok(Account::builder()?),
            Self::CustomRootCaPem(pem_path) => Ok(Account::builder_with_root(pem_path)?),
            Self::PlainHttp => {
                let connector = HttpConnector::new();
                let client: HyperClient<HttpConnector, BodyWrapper<Bytes>> =
                    HyperClient::builder(TokioExecutor::new()).build(connector);
                Ok(Account::builder_with_http(Box::new(client)))
            }
            Self::Custom(factory) => Ok(Account::builder_with_http(factory())),
        }
    }
}

pub struct AcmeManagerBuilder {
    config_engine: ConfigEngine,
    layout: DirectoryLayout,
    cert_registry: Arc<CertRegistry>,
    challenge_store: Arc<AcmeChallengeStore>,
    check_interval: Duration,
    renew_before: Duration,
    retry_policy: RetryPolicy,
    directory_url_override: Option<String>,
    transport: AcmeHttpTransport,
}

impl AcmeManagerBuilder {
    #[must_use]
    pub fn new(
        config_engine: ConfigEngine,
        layout: DirectoryLayout,
        cert_registry: Arc<CertRegistry>,
        challenge_store: Arc<AcmeChallengeStore>,
    ) -> Self {
        Self {
            config_engine,
            layout,
            cert_registry,
            challenge_store,
            check_interval: DEFAULT_ACME_CHECK_INTERVAL,
            renew_before: DEFAULT_ACME_RENEW_BEFORE,
            retry_policy: RetryPolicy::new(),
            directory_url_override: None,
            transport: AcmeHttpTransport::PlatformTls,
        }
    }

    #[must_use]
    pub const fn check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
        self
    }

    #[must_use]
    pub const fn renew_before(mut self, window: Duration) -> Self {
        self.renew_before = window;
        self
    }

    #[must_use]
    pub const fn retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    #[must_use]
    pub fn directory_url(mut self, url: impl Into<String>) -> Self {
        self.directory_url_override = Some(url.into());
        self
    }

    #[must_use]
    pub fn root_ca_pem(mut self, pem_path: impl Into<PathBuf>) -> Self {
        self.transport = AcmeHttpTransport::CustomRootCaPem(pem_path.into());
        self
    }

    #[must_use]
    pub fn allow_plain_http_client(mut self) -> Self {
        self.transport = AcmeHttpTransport::PlainHttp;
        self
    }

    #[must_use]
    pub fn custom_http_client<F>(mut self, factory: F) -> Self
    where
        F: Fn() -> Box<dyn HttpClient> + Send + Sync + 'static,
    {
        self.transport = AcmeHttpTransport::Custom(Arc::new(factory));
        self
    }

    #[must_use]
    pub fn build(self) -> AcmeManager {
        AcmeManager {
            config_engine: self.config_engine,
            layout: self.layout,
            cert_registry: self.cert_registry,
            challenge_store: self.challenge_store,
            check_interval: self.check_interval,
            renew_before: self.renew_before,
            retry_policy: self.retry_policy,
            directory_url_override: self.directory_url_override,
            transport: self.transport,
            accounts: Mutex::new(HashMap::new()),
            reconcile_lock: Mutex::new(()),
            reconcile_notify: Arc::new(Notify::new()),
        }
    }
}

pub struct AcmeManager {
    config_engine: ConfigEngine,
    layout: DirectoryLayout,
    cert_registry: Arc<CertRegistry>,
    challenge_store: Arc<AcmeChallengeStore>,
    check_interval: Duration,
    renew_before: Duration,
    retry_policy: RetryPolicy,
    directory_url_override: Option<String>,
    transport: AcmeHttpTransport,
    accounts: Mutex<HashMap<String, Account>>,
    reconcile_lock: Mutex<()>,
    reconcile_notify: Arc<Notify>,
}

impl fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeManager")
            .field("check_interval", &self.check_interval)
            .field("renew_before", &self.renew_before)
            .field("directory_url_override", &self.directory_url_override)
            .finish_non_exhaustive()
    }
}

impl AcmeManager {
    #[must_use]
    pub fn builder(
        config_engine: ConfigEngine,
        layout: DirectoryLayout,
        cert_registry: Arc<CertRegistry>,
        challenge_store: Arc<AcmeChallengeStore>,
    ) -> AcmeManagerBuilder {
        AcmeManagerBuilder::new(config_engine, layout, cert_registry, challenge_store)
    }

    #[must_use]
    pub const fn challenge_store(&self) -> &Arc<AcmeChallengeStore> {
        &self.challenge_store
    }

    #[must_use]
    pub const fn cert_registry(&self) -> &Arc<CertRegistry> {
        &self.cert_registry
    }

    #[must_use]
    pub const fn check_interval(&self) -> Duration {
        self.check_interval
    }

    #[must_use]
    pub const fn renew_before(&self) -> Duration {
        self.renew_before
    }

    pub fn trigger_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    pub async fn reconcile_once(&self) -> AcmeReconcileReport {
        let _guard = self.reconcile_lock.lock().await;
        let cfg = self.config_engine.snapshot();
        self.cert_registry
            .reconcile_from_config_lenient(&cfg, &self.layout);

        let now = SystemTime::now();
        let mut report = AcmeReconcileReport::default();

        for domain_cfg in &cfg.domains {
            if !matches!(domain_cfg.tls, TlsCertConfig::Acme) {
                continue;
            }

            let domain_key = normalize_domain(&domain_cfg.domain).into_owned();
            if domain_key.is_empty() {
                continue;
            }

            if domain_key.starts_with("*.") {
                warn!(
                    domain = %domain_key,
                    "Skipping automatic HTTP-01 ACME order for wildcard domain; upload a custom certificate instead"
                );
                report.skipped_wildcard += 1;
                continue;
            }

            let needs_order = match self.cert_registry.get_exact(&domain_key) {
                None => true,
                Some(entry) if entry.source() != CertSource::Acme => true,
                Some(entry) => entry.expires_within(now, self.renew_before),
            };

            if !needs_order {
                report.valid_unchanged += 1;
                continue;
            }

            match self.provision_domain_inner(&domain_key, &cfg).await {
                Ok(_) => {
                    report.provisioned_or_renewed += 1;
                }
                Err(err) => {
                    warn!(
                        domain = %domain_key,
                        error = %err,
                        "ACME certificate provisioning or renewal failed"
                    );
                    report.failed += 1;
                }
            }
        }

        report
    }

    pub async fn provision_domain(&self, raw_domain: &str) -> Result<RegisteredCert, AcmeError> {
        let _guard = self.reconcile_lock.lock().await;
        let cfg = self.config_engine.snapshot();
        let domain = normalize_domain(raw_domain).into_owned();
        self.provision_domain_inner(&domain, &cfg).await
    }

    pub async fn run_renewal_worker(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let period = if self.check_interval.is_zero() {
            Duration::from_millis(50)
        } else {
            self.check_interval
        };
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal(&mut shutdown_rx) => {
                    debug!("Shutting down ACME renewal background worker");
                    break;
                }
                _ = ticker.tick() => {
                    let report = self.reconcile_once().await;
                    debug!(?report, "Completed scheduled ACME & TLS certificate check");
                }
                _ = self.reconcile_notify.notified() => {
                    let report = self.reconcile_once().await;
                    debug!(?report, "Completed on-demand ACME & TLS certificate check");
                }
            }
        }
    }

    async fn provision_domain_inner(
        &self,
        domain: &str,
        cfg: &DitchConfig,
    ) -> Result<RegisteredCert, AcmeError> {
        let ordered = self.order_certificate(domain, cfg).await;
        if cfg.find_domain(domain).is_some() {
            crate::metrics::metrics().acme_attempt(domain, ordered.is_ok());
        }
        ordered
    }

    async fn order_certificate(
        &self,
        domain: &str,
        cfg: &DitchConfig,
    ) -> Result<RegisteredCert, AcmeError> {
        if domain.starts_with("*.") {
            return Err(AcmeError::WildcardUnsupportedForHttp01 {
                domain: domain.to_string(),
            });
        }
        if !is_valid_dns_domain_or_wildcard(domain) {
            return Err(AcmeError::InvalidDomain {
                domain: domain.to_string(),
            });
        }

        let directory_url = self.effective_directory_url(cfg);
        let account = self
            .get_or_register_account(&directory_url, cfg.listeners.acme_contact_email.as_deref())
            .await?;

        let identifiers = [Identifier::Dns(domain.to_string())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

        let mut challenge_guards = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(authz_res) = authorizations.next().await {
                let mut authz = authz_res?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {
                        let mut challenge =
                            authz.challenge(ChallengeType::Http01).ok_or_else(|| {
                                AcmeError::MissingHttp01Challenge {
                                    domain: domain.to_string(),
                                }
                            })?;
                        let key_auth = challenge.key_authorization();
                        let guard = self.challenge_store.insert_guarded(
                            challenge.token.clone(),
                            Bytes::copy_from_slice(key_auth.as_str().as_bytes()),
                        );
                        challenge_guards.push(guard);
                        challenge.set_ready().await?;
                    }
                    AuthorizationStatus::Invalid
                    | AuthorizationStatus::Revoked
                    | AuthorizationStatus::Expired
                    | AuthorizationStatus::Deactivated => {
                        return Err(AcmeError::AuthorizationNotUsable {
                            domain: domain.to_string(),
                            status: authz.status,
                        });
                    }
                }
            }
        }

        if order.state().status != OrderStatus::Ready {
            let status = order.poll_ready(&self.retry_policy).await?;
            if status != OrderStatus::Ready {
                return Err(AcmeError::OrderNotReady {
                    domain: domain.to_string(),
                    status,
                });
            }
        }
        drop(challenge_guards);

        let private_key_pem = order.finalize().await?;
        let cert_chain_pem = order.poll_certificate(&self.retry_policy).await?;

        let registered = load_registered_cert_from_pem_bytes(
            cert_chain_pem.as_bytes(),
            private_key_pem.as_bytes(),
            domain,
            CertSource::Acme,
        )?;

        let (cert_path, key_path) = acme_cert_paths(domain, self.layout.certs_acme_dir())?;
        atomic_write_file(&cert_path, cert_chain_pem.as_bytes(), false).await?;
        atomic_write_file(&key_path, private_key_pem.as_bytes(), true).await?;

        self.cert_registry
            .upsert_registered(domain, registered.clone());
        info!(
            domain = %domain,
            cert = %cert_path.display(),
            not_after = registered.not_after_unix_secs(),
            "Provisioned and hot-swapped ACME certificate without dropping active connections"
        );

        Ok(registered)
    }

    async fn get_or_register_account(
        &self,
        directory_url: &str,
        contact_email: Option<&str>,
    ) -> Result<Account, AcmeError> {
        let mut cache = self.accounts.lock().await;
        if let Some(existing) = cache.get(directory_url) {
            return Ok(existing.clone());
        }

        let creds_path = self.account_credentials_path(directory_url);
        if creds_path.is_file() {
            let raw =
                tokio::fs::read(&creds_path)
                    .await
                    .map_err(|source| AcmeError::PersistFile {
                        path: creds_path.clone(),
                        source,
                    })?;
            let creds: AccountCredentials = serde_json::from_slice(&raw)?;
            let account = self
                .transport
                .account_builder()?
                .from_credentials(creds)
                .await?;
            info!(
                account_id = %account.id(),
                directory = %directory_url,
                "Restored Let's Encrypt ACME account from disk"
            );
            cache.insert(directory_url.to_string(), account.clone());
            return Ok(account);
        }

        let formatted_contact = format_mailto_contact(contact_email);
        let contact_ref = formatted_contact.as_deref();
        let contact_slice: &[&str] = match &contact_ref {
            Some(c) => std::slice::from_ref(c),
            None => &[],
        };

        let (account, credentials) = self
            .transport
            .account_builder()?
            .create(
                &NewAccount {
                    contact: contact_slice,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory_url.to_string(),
                None,
            )
            .await?;

        let serialized = serde_json::to_vec_pretty(&credentials)?;
        atomic_write_file(&creds_path, &serialized, true).await?;

        info!(
            account_id = %account.id(),
            directory = %directory_url,
            "Registered and persisted new Let's Encrypt ACME account"
        );
        cache.insert(directory_url.to_string(), account.clone());
        Ok(account)
    }

    fn effective_directory_url(&self, cfg: &DitchConfig) -> String {
        if let Some(override_url) = &self.directory_url_override {
            return override_url.clone();
        }
        if cfg.listeners.acme_staging {
            LetsEncrypt::Staging.url().to_string()
        } else {
            LetsEncrypt::Production.url().to_string()
        }
    }

    fn account_credentials_path(&self, directory_url: &str) -> PathBuf {
        let acme_dir = self.layout.certs_acme_dir();
        if directory_url == LetsEncrypt::Production.url() {
            return acme_dir.join("account_letsencrypt_prod.json");
        }
        if directory_url == LetsEncrypt::Staging.url() {
            return acme_dir.join("account_letsencrypt_staging.json");
        }

        let digest = Sha256::digest(directory_url.as_bytes());
        let mut hex_id = String::with_capacity(16);
        for byte in &digest[..8] {
            use std::fmt::Write;
            let _ = write!(&mut hex_id, "{byte:02x}");
        }
        acme_dir.join(format!("account_{hex_id}.json"))
    }
}

fn format_mailto_contact(raw_email: Option<&str>) -> Option<Cow<'_, str>> {
    let trimmed = raw_email?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("mailto:") {
        Some(Cow::Borrowed(trimmed))
    } else {
        Some(Cow::Owned(format!("mailto:{trimmed}")))
    }
}

async fn atomic_write_file(
    target_path: &Path,
    contents: &[u8],
    restrict_permissions: bool,
) -> Result<(), AcmeError> {
    if let Some(parent) = target_path.parent()
        && !parent.exists()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| AcmeError::PersistFile {
                path: parent.to_path_buf(),
                source,
            })?;
    }

    let tmp_name = format!(
        ".{}.tmp",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("acme")
    );
    let tmp_path = target_path.with_file_name(tmp_name);

    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if restrict_permissions {
        open_opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = restrict_permissions;

    let mut file = open_opts
        .open(&tmp_path)
        .await
        .map_err(|source| AcmeError::PersistFile {
            path: tmp_path.clone(),
            source,
        })?;
    file.write_all(contents)
        .await
        .map_err(|source| AcmeError::PersistFile {
            path: tmp_path.clone(),
            source,
        })?;
    file.sync_all()
        .await
        .map_err(|source| AcmeError::PersistFile {
            path: tmp_path.clone(),
            source,
        })?;
    drop(file);

    tokio::fs::rename(&tmp_path, target_path)
        .await
        .map_err(|source| AcmeError::PersistFile {
            path: target_path.to_path_buf(),
            source,
        })
}

async fn wait_for_shutdown_signal(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_guard_cleans_up_ram_store_on_drop_and_validates_base64url() {
        let store = AcmeChallengeStore::new();
        {
            let _guard = store.insert_guarded("tok_Abc-123", "tok_Abc-123.thumbprint");
            assert_eq!(
                store.get("tok_Abc-123").as_deref(),
                Some(b"tok_Abc-123.thumbprint".as_slice())
            );
            assert!(store.get("../bad").is_none());
            assert!(store.get("tok/slash").is_none());
        }
        assert!(store.is_empty());
        assert!(store.get("tok_Abc-123").is_none());
    }

    #[test]
    fn formats_mailto_contact_with_zero_copy_borrow_when_prefixed() {
        assert!(matches!(
            format_mailto_contact(Some("mailto:ops@example.com")),
            Some(Cow::Borrowed("mailto:ops@example.com"))
        ));
        assert_eq!(
            format_mailto_contact(Some("ops@example.com")).as_deref(),
            Some("mailto:ops@example.com")
        );
        assert!(format_mailto_contact(Some("   ")).is_none());
    }
}
