use super::renewal::{
    ALREADY_REPLACED, AriSchedule, DomainRenewal, RenewalStatus, SHORT_WINDOW,
    SHORT_WINDOW_CHECK_INTERVAL, SuggestedWindow, ari_refresh_delay, fixed_due, pick_in_window,
    problem_type, rate_limit_wait, renewal_window, retry_delay, unix_secs,
};
use crate::config::{ConfigEngine, DitchConfig, RenewalPolicy, normalize_domain};
use crate::layout::DirectoryLayout;
use crate::tls::cert::{
    CertRegistry, CertSource, RegisteredCert, TlsError, acme_cert_paths,
    is_valid_dns_domain_or_wildcard, load_registered_cert_from_pem_bytes,
};
use crate::tls::crypto_provider;
use arc_swap::ArcSwap;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, BodyWrapper,
    CertificateIdentifier, ChallengeType, HttpClient, Identifier, LetsEncrypt, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::sync::{Mutex, Notify, watch};
use tracing::{debug, info, warn};

pub const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
pub const DEFAULT_ACME_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
/// Let's Encrypt validates from several network perspectives, which can outlast the crate's
/// default of about 16 seconds of polling.
pub const ACME_VALIDATION_TIMEOUT: Duration = Duration::from_secs(120);

#[must_use]
pub const fn default_retry_policy() -> RetryPolicy {
    RetryPolicy::new()
        .initial_delay(Duration::from_secs(1))
        .backoff(1.5)
        .timeout(ACME_VALIDATION_TIMEOUT)
}

#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("`{domain}` is not a configured domain in ACME certificate mode")]
    NotAcmeDomain { domain: String },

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

    #[error("the ACME CA could not validate `{domain}`: {reason}")]
    Validation { domain: String, reason: String },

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

    #[error("cannot answer HTTP-01 challenges on `{addr}`: {source}")]
    Responder {
        addr: std::net::SocketAddr,
        #[source]
        source: std::io::Error,
    },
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
    /// How long the worker sleeps before checking again.
    pub next_check: Duration,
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
        let _ = crypto_provider();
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
    retry_policy: RetryPolicy,
    directory_url_override: Option<String>,
    transport: AcmeHttpTransport,
    panel_registry: Option<Arc<CertRegistry>>,
    panel_only: bool,
    standalone_http01: Option<std::net::SocketAddr>,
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
            retry_policy: default_retry_policy(),
            directory_url_override: None,
            transport: AcmeHttpTransport::PlatformTls,
            panel_registry: None,
            panel_only: false,
            standalone_http01: None,
        }
    }

    /// Also orders the certificate of an `acme` `panel.tls`, kept apart from the L7 certificates.
    #[must_use]
    pub fn panel_certificates(mut self, registry: Arc<CertRegistry>) -> Self {
        self.panel_registry = Some(registry);
        self
    }

    /// Orders the panel's certificate alone, for `--panel-only`.
    #[must_use]
    pub const fn panel_only(mut self) -> Self {
        self.panel_only = true;
        self
    }

    /// Where nothing else answers port 80: a responder is bound there only while an order runs.
    #[must_use]
    pub const fn standalone_http01(mut self, addr: std::net::SocketAddr) -> Self {
        self.standalone_http01 = Some(addr);
        self
    }

    #[must_use]
    pub const fn check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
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
            retry_policy: self.retry_policy,
            directory_url_override: self.directory_url_override,
            transport: self.transport,
            panel_registry: self.panel_registry,
            panel_only: self.panel_only,
            standalone_http01: self.standalone_http01,
            accounts: Mutex::new(HashMap::new()),
            renewals: std::sync::Mutex::default(),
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
    retry_policy: RetryPolicy,
    directory_url_override: Option<String>,
    transport: AcmeHttpTransport,
    panel_registry: Option<Arc<CertRegistry>>,
    panel_only: bool,
    standalone_http01: Option<std::net::SocketAddr>,
    accounts: Mutex<HashMap<String, Account>>,
    /// Never held across an `await`.
    renewals: std::sync::Mutex<HashMap<String, DomainRenewal>>,
    reconcile_lock: Mutex<()>,
    reconcile_notify: Arc<Notify>,
}

impl fmt::Debug for AcmeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeManager")
            .field("check_interval", &self.check_interval)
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

    pub fn trigger_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn reconcile_once(&self) -> BoxFuture<'_, AcmeReconcileReport> {
        Box::pin(self.reconcile())
    }

    async fn reconcile(&self) -> AcmeReconcileReport {
        let _guard = self.reconcile_lock.lock().await;
        let cfg = self.config_engine.snapshot();
        if !self.panel_only {
            self.cert_registry
                .reconcile_off_runtime(Arc::clone(&cfg), self.layout.clone())
                .await;
        }
        self.load_panel_certificate(&cfg);

        let mut report = AcmeReconcileReport::default();
        let mut sleep = self.base_interval();
        let mut tracked = HashSet::new();

        for (domain, policy) in self.targets(&cfg) {
            if domain.is_empty() {
                continue;
            }
            if domain.starts_with("*.") {
                warn!(
                    domain = %domain,
                    "Skipping automatic HTTP-01 ACME order for wildcard domain; upload a custom certificate instead"
                );
                report.skipped_wildcard += 1;
                continue;
            }
            tracked.insert(domain.clone());

            let now = SystemTime::now();
            let held = self.held_certificate(&domain);
            let due = match &held {
                None => Some(now),
                Some(_) if !policy.auto_renew => None,
                Some(cert) => Some(self.due_time(&domain, cert, policy, &cfg, now).await),
            };
            let due = due.map(|due| {
                self.update(&domain, |state| {
                    let due = state.retry_at.map_or(due, |retry_at| due.max(retry_at));
                    state.next_attempt = Some(due);
                    due
                })
            });
            if due.is_none() {
                self.update(&domain, |state| state.next_attempt = None);
            }
            if policy.auto_renew
                && held
                    .as_ref()
                    .is_some_and(|cert| renewal_window(cert, policy) < SHORT_WINDOW)
            {
                sleep = sleep.min(SHORT_WINDOW_CHECK_INTERVAL);
            }

            match due {
                Some(due) if due <= now => {
                    match self.attempt(&domain, &cfg, held.as_ref(), policy).await {
                        Ok(_) => report.provisioned_or_renewed += 1,
                        Err(_) => report.failed += 1,
                    }
                }
                _ => report.valid_unchanged += 1,
            }

            let next = self.update(&domain, |state| state.next_attempt);
            if let Some(until) = next.and_then(|next| next.duration_since(SystemTime::now()).ok()) {
                sleep = sleep.min(until);
            }
        }

        self.lock_renewals()
            .retain(|domain, _| tracked.contains(domain));
        let floor = Duration::from_secs(1).min(self.base_interval());
        report.next_check = sleep.max(floor);
        report
    }

    fn base_interval(&self) -> Duration {
        if self.check_interval.is_zero() {
            Duration::from_millis(50)
        } else {
            self.check_interval
        }
    }

    fn lock_renewals(&self) -> std::sync::MutexGuard<'_, HashMap<String, DomainRenewal>> {
        self.renewals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn update<T>(&self, domain: &str, change: impl FnOnce(&mut DomainRenewal) -> T) -> T {
        let mut renewals = self.lock_renewals();
        let state = renewals.entry(domain.to_owned()).or_default();
        let result = change(state);
        crate::metrics::metrics().acme_schedule(
            domain,
            state.next_attempt.map(unix_secs),
            state.failures,
        );
        result
    }

    /// The panel's domain follows the global `acme` settings.
    fn targets(&self, cfg: &DitchConfig) -> Vec<(String, RenewalPolicy)> {
        let domains = cfg
            .domains
            .iter()
            .filter(|_| !self.panel_only)
            .filter_map(|domain| {
                let policy = cfg.acme.policy_for(&domain.tls)?;
                let name = normalize_domain(&domain.domain).into_owned();
                (!crate::cluster::scopes::certificate_handed_over(&name)).then_some((name, policy))
            });
        let panel = self.panel_domain(cfg).map(|domain| {
            (
                domain,
                RenewalPolicy {
                    auto_renew: cfg.acme.auto_renew,
                    renew_before_days: cfg.acme.renew_before_days,
                },
            )
        });
        domains.chain(panel).collect()
    }

    fn panel_domain(&self, cfg: &DitchConfig) -> Option<String> {
        self.panel_registry.as_ref()?;
        match &cfg.panel.tls {
            Some(crate::config::PanelTlsConfig::Acme { domain }) => {
                Some(normalize_domain(domain).into_owned())
            }
            _ => None,
        }
    }

    fn registry_for(&self, domain: &str) -> &Arc<CertRegistry> {
        match &self.panel_registry {
            Some(panel)
                if self.panel_domain(&self.config_engine.load()).as_deref() == Some(domain) =>
            {
                panel
            }
            _ => &self.cert_registry,
        }
    }

    /// Picks up a certificate an earlier run left on disk, before the schedule is read.
    fn load_panel_certificate(&self, cfg: &DitchConfig) {
        let (Some(registry), Some(domain)) = (&self.panel_registry, self.panel_domain(cfg)) else {
            return;
        };
        if registry.get_exact(&domain).is_some() {
            return;
        }
        let Ok((cert, key)) = acme_cert_paths(&domain, self.layout.certs_acme_dir()) else {
            return;
        };
        if !(cert.is_file() && key.is_file()) {
            return;
        }
        match crate::tls::load_registered_cert_from_pem_files(&cert, &key, CertSource::Acme) {
            Ok(loaded) => registry.upsert_registered(&domain, loaded),
            Err(err) => warn!(%domain, %err, "Failed to load the panel's ACME certificate"),
        }
    }

    fn held_certificate(&self, domain: &str) -> Option<RegisteredCert> {
        self.registry_for(domain)
            .get_exact(domain)
            .filter(|cert| cert.source() == CertSource::Acme)
    }

    /// The CA's suggested window where it offers one, otherwise `renew_before_days`.
    async fn due_time(
        &self,
        domain: &str,
        cert: &RegisteredCert,
        policy: RenewalPolicy,
        cfg: &DitchConfig,
        now: SystemTime,
    ) -> SystemTime {
        match self.suggested_renewal(domain, cert, cfg, now).await {
            Some(renew_at) => renew_at,
            None => fixed_due(cert, policy),
        }
    }

    async fn suggested_renewal(
        &self,
        domain: &str,
        cert: &RegisteredCert,
        cfg: &DitchConfig,
        now: SystemTime,
    ) -> Option<SystemTime> {
        let id = certificate_id(cert)?;
        let cert_id = id.to_string();
        let cached = self.update(domain, |state| {
            state.ari.clone().filter(|ari| ari.cert_id == cert_id)
        });
        if let Some(ari) = cached.as_ref().filter(|ari| ari.refresh_at > now) {
            return Some(ari.renew_at);
        }

        let directory_url = self.effective_directory_url(cfg);
        let account = match self
            .get_or_register_account(&directory_url, cfg.listeners.acme_contact_email.as_deref())
            .await
        {
            Ok(account) => account,
            Err(err) => {
                debug!(%domain, %err, "Cannot ask for renewal information");
                return cached.map(|ari| ari.renew_at);
            }
        };
        let (info, retry_after) = match account.renewal_info(&id).await {
            Ok(fetched) => fetched,
            Err(instant_acme::Error::Unsupported(_)) => return None,
            Err(err) => {
                debug!(%domain, %err, "Renewal information unavailable; keeping the last window");
                return cached.map(|ari| ari.renew_at);
            }
        };

        let start = SystemTime::from(info.suggested_window.start);
        let end = SystemTime::from(info.suggested_window.end);
        // A new point only for a new window, or a renewal would move with every refresh.
        let renew_at = match &cached {
            Some(ari) if ari.start == start && ari.end == end => ari.renew_at,
            _ => pick_in_window(start, end, now, random_u64()),
        };
        self.update(domain, |state| {
            state.ari = Some(AriSchedule {
                cert_id,
                start,
                end,
                renew_at,
                refresh_at: now + ari_refresh_delay(retry_after),
            });
        });
        if let Some(explanation) = &info.explanation_url {
            info!(%domain, %explanation, "The CA suggests a renewal window");
        }
        Some(renew_at)
    }

    async fn attempt(
        &self,
        domain: &str,
        cfg: &DitchConfig,
        held: Option<&RegisteredCert>,
        policy: RenewalPolicy,
    ) -> Result<RegisteredCert, AcmeError> {
        // RFC 9773 §5 names the replaced certificate, which only a CA offering ARI accepts.
        let replaces = held.and_then(certificate_id).filter(|id| {
            let cert_id = id.to_string();
            self.update(domain, |state| {
                state.ari.as_ref().is_some_and(|ari| ari.cert_id == cert_id)
            })
        });

        let started = SystemTime::now();
        let ordered = self.provision_domain_inner(domain, cfg, replaces).await;
        let ended = SystemTime::now();
        self.update(domain, |state| {
            state.last_attempt = Some(started);
            match &ordered {
                Ok(cert) => {
                    state.failures = 0;
                    state.last_error = None;
                    state.retry_at = None;
                    state.ari = None;
                    state.next_attempt = policy.auto_renew.then(|| fixed_due(cert, policy));
                }
                Err(err) => {
                    state.failures = state.failures.saturating_add(1);
                    state.last_error = Some(err.to_string());
                    let retry_at = ended + retry_delay(state.failures, rate_limit_wait(err, ended));
                    state.retry_at = Some(retry_at);
                    state.next_attempt = (held.is_none() || policy.auto_renew).then_some(retry_at);
                }
            }
        });
        if let Err(err) = &ordered {
            warn!(
                domain = %domain,
                error = %err,
                "ACME certificate provisioning or renewal failed"
            );
        }
        ordered
    }

    /// Orders a certificate now, whatever the schedule, the backoff or `auto_renew` say.
    ///
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn renew_now<'a>(
        &'a self,
        raw_domain: &'a str,
    ) -> BoxFuture<'a, Result<RenewalStatus, AcmeError>> {
        Box::pin(self.renew(raw_domain))
    }

    async fn renew(&self, raw_domain: &str) -> Result<RenewalStatus, AcmeError> {
        let _guard = self.reconcile_lock.lock().await;
        let cfg = self.config_engine.snapshot();
        let domain = normalize_domain(raw_domain).into_owned();
        let policy = self
            .targets(&cfg)
            .into_iter()
            .find(|(candidate, _)| *candidate == domain)
            .map(|(_, policy)| policy)
            .ok_or_else(|| AcmeError::NotAcmeDomain {
                domain: domain.clone(),
            })?;

        let held = self.held_certificate(&domain);
        self.attempt(&domain, &cfg, held.as_ref(), policy).await?;
        Ok(self.status(&domain, policy))
    }

    /// Every domain in ACME mode, the panel's included, even those not yet checked.
    #[must_use]
    pub fn renewal_statuses(&self) -> Vec<RenewalStatus> {
        let cfg = self.config_engine.snapshot();
        self.targets(&cfg)
            .into_iter()
            .map(|(domain, policy)| self.status(&domain, policy))
            .collect()
    }

    fn status(&self, domain: &str, policy: RenewalPolicy) -> RenewalStatus {
        let expires_at = self
            .held_certificate(domain)
            .map(|cert| cert.not_after_unix_secs());
        let renewals = self.lock_renewals();
        let state = renewals.get(domain);
        RenewalStatus {
            domain: domain.to_owned(),
            auto_renew: policy.auto_renew,
            renew_before_days: policy.renew_before_days,
            expires_at,
            last_attempt: state.and_then(|state| state.last_attempt).map(unix_secs),
            last_error: state.and_then(|state| state.last_error.clone()),
            next_attempt: state.and_then(|state| state.next_attempt).map(unix_secs),
            consecutive_failures: state.map_or(0, |state| state.failures),
            suggested_window: state.and_then(|state| state.ari.as_ref()).map(|ari| {
                SuggestedWindow {
                    start: unix_secs(ari.start),
                    end: unix_secs(ari.end),
                }
            }),
        }
    }

    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn run_renewal_worker(
        self: Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ()> {
        Box::pin(self.renew_until_shutdown(shutdown_rx))
    }

    async fn renew_until_shutdown(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            let report = self.reconcile_once().await;
            debug!(?report, "Completed an ACME certificate check");
            tokio::select! {
                biased;
                () = wait_for_shutdown_signal(&mut shutdown_rx) => {
                    debug!("Shutting down ACME renewal background worker");
                    break;
                }
                () = tokio::time::sleep(report.next_check) => {}
                () = self.reconcile_notify.notified() => {}
            }
        }
    }

    async fn provision_domain_inner(
        &self,
        domain: &str,
        cfg: &DitchConfig,
        replaces: Option<CertificateIdentifier<'static>>,
    ) -> Result<RegisteredCert, AcmeError> {
        let ordered = self.order_certificate(domain, cfg, replaces).await;
        if cfg.find_domain(domain).is_some() {
            crate::metrics::metrics().acme_attempt(domain, ordered.is_ok());
        }
        ordered
    }

    async fn order_certificate(
        &self,
        domain: &str,
        cfg: &DitchConfig,
        replaces: Option<CertificateIdentifier<'static>>,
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

        let _responder = match self.standalone_http01 {
            Some(addr) => Some(
                super::responder::Responder::bind(addr, Arc::clone(&self.challenge_store))
                    .await
                    .map_err(|source| AcmeError::Responder { addr, source })?,
            ),
            None => None,
        };
        let identifiers = [Identifier::Dns(domain.to_string())];
        let mut order = match replaces {
            Some(replaced) => {
                match account
                    .new_order(&NewOrder::new(&identifiers).replaces(replaced))
                    .await
                {
                    Err(err) if problem_type(&err) == Some(ALREADY_REPLACED) => {
                        account.new_order(&NewOrder::new(&identifiers)).await?
                    }
                    ordered => ordered?,
                }
            }
            None => account.new_order(&NewOrder::new(&identifiers)).await?,
        };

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
            match order.poll_ready(&self.retry_policy).await {
                Ok(OrderStatus::Ready) => {}
                Ok(OrderStatus::Invalid) | Err(instant_acme::Error::Timeout(_)) => {
                    return Err(AcmeError::Validation {
                        domain: domain.to_string(),
                        reason: validation_failure(&mut order).await,
                    });
                }
                Ok(status) => {
                    return Err(AcmeError::OrderNotReady {
                        domain: domain.to_string(),
                        status,
                    });
                }
                Err(err) => return Err(err.into()),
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

        self.registry_for(domain)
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

fn certificate_id(cert: &RegisteredCert) -> Option<CertificateIdentifier<'static>> {
    let leaf = cert.certified_key().end_entity_cert().ok()?;
    CertificateIdentifier::try_from(leaf)
        .ok()
        .map(CertificateIdentifier::into_owned)
}

/// The CA's own words for why an order stalled or failed, which `poll_ready` does not carry.
async fn validation_failure(order: &mut instant_acme::Order) -> String {
    let mut reasons = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let authz = match authz {
            Ok(authz) => authz,
            Err(err) => {
                reasons.push(format!("cannot read the authorization: {err}"));
                continue;
            }
        };
        if authz.status == AuthorizationStatus::Valid {
            continue;
        }
        let challenge = authz
            .challenges
            .iter()
            .find(|challenge| challenge.r#type == ChallengeType::Http01);
        reasons.push(match challenge {
            Some(challenge) => match &challenge.error {
                Some(problem) => problem
                    .detail
                    .clone()
                    .unwrap_or_else(|| problem.to_string()),
                None => format!(
                    "no result in time, the http-01 challenge is still {:?}; port 80 of this \
                     domain must reach this node",
                    challenge.status
                ),
            },
            None => format!("authorization is {:?}", authz.status),
        });
    }
    if reasons.is_empty() {
        reasons.push(format!("order is {:?}", order.state().status));
    }
    reasons.join("; ")
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return unix_secs(SystemTime::now());
    }
    u64::from_le_bytes(bytes)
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
    let target = target_path.to_path_buf();
    let contents = contents.to_vec();
    tokio::task::spawn_blocking(move || {
        crate::layout::write_atomic(&target, &contents, restrict_permissions).map_err(|err| {
            AcmeError::PersistFile {
                path: if err.stage == crate::layout::AtomicWriteStage::CreateDir {
                    err.path
                } else {
                    target.clone()
                },
                source: err.source,
            }
        })
    })
    .await
    .map_err(|err| AcmeError::PersistFile {
        path: target_path.to_path_buf(),
        source: std::io::Error::other(err),
    })?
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

    #[tokio::test]
    async fn persisted_files_create_their_directory_restrict_keys_and_clean_up_after_a_failure() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir = tmp.path().join("certs").join("example.com");
        atomic_write_file(&dir.join("cert.pem"), b"chain", false)
            .await
            .expect("cert");
        atomic_write_file(&dir.join("key.pem"), b"key", true)
            .await
            .expect("key");
        assert_eq!(std::fs::read(dir.join("cert.pem")).expect("cert"), b"chain");
        assert_eq!(std::fs::read(dir.join("key.pem")).expect("key"), b"key");
        assert_eq!(mode(&dir.join("key.pem")), 0o600);
        atomic_write_file(&dir.join("key.pem"), b"rotated", true)
            .await
            .expect("replace");
        assert_eq!(std::fs::read(dir.join("key.pem")).expect("key"), b"rotated");

        let blocked = dir.join("blocked");
        std::fs::create_dir_all(blocked.join("inside")).expect("dir");
        let err = atomic_write_file(&blocked, b"x", true)
            .await
            .expect_err("a directory is in the way");
        assert!(
            matches!(&err, AcmeError::PersistFile { path, .. } if path == &blocked),
            "{err}"
        );
        assert!(hidden_leftovers(&dir).is_empty());
    }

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
