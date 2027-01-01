use super::antibot::AntiBotPolicy;
use super::network::NetworkPolicy;
use super::path::PathPolicy;
use super::rate_limit::RateLimitPolicy;
use crate::challenge::ClearanceKey;
use crate::config::{ChallengeType, DitchConfig, DomainConfig};
use crate::ipset::IpSetLookup;
use arc_swap::ArcSwapOption;
use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use thiserror::Error;
use tracing::error;

#[derive(Debug, Error)]
pub enum WafConfigError {
    #[error("domain `{domain}`: invalid IP or CIDR `{entry}` in the {list}")]
    InvalidCidr {
        domain: String,
        list: &'static str,
        entry: String,
    },

    #[error("domain `{domain}`: invalid regex in rule `{rule_id}`: {source}")]
    InvalidRegex {
        domain: String,
        rule_id: String,
        #[source]
        source: regex::Error,
    },

    #[error("domain `{domain}`: the Turnstile challenge needs both a site key and a secret key")]
    MissingTurnstileKeys { domain: String },

    #[error("domain `{domain}`: expression rule `{rule}`: {message}")]
    Expression {
        domain: String,
        rule: String,
        message: String,
    },

    #[error("domain `{domain}`: upstream: {message}")]
    Upstream { domain: String, message: String },

    #[error("domain `{domain}`: asn_rules key `{key}` is neither `AS<n>` nor `group:<name>`")]
    InvalidAsnRule { domain: String, key: String },

    #[error("domain `{domain}`: {message}")]
    UnderAttack { domain: String, message: String },

    #[error(
        "domain `{domain}`: path_filter.lfi.inspect_form_body_bytes is {bytes}, above the {max} byte maximum"
    )]
    LfiBodyTooLarge {
        domain: String,
        bytes: u64,
        max: u64,
    },

    #[error(
        "domain `{domain}`: path_filter.{filter}.inspect_form_body_bytes is {bytes}, above the {max} byte maximum"
    )]
    InjectionBodyTooLarge {
        domain: String,
        filter: &'static str,
        bytes: u64,
        max: u64,
    },
}

pub(super) struct IpList(IpNetworkTable<()>);

impl IpList {
    pub(super) fn new() -> Self {
        Self(IpNetworkTable::new())
    }

    pub(super) fn insert(&mut self, network: IpNetwork) {
        self.0.insert(network, ());
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        self.0.longest_match(ip.to_canonical()).is_some()
    }
}

/// Addresses and networks, plus IP sets named by reference.
pub(super) struct SourceList {
    pub(super) ips: IpList,
    pub(super) sets: Vec<String>,
}

impl SourceList {
    pub(super) fn contains(&self, ip: IpAddr, ip_sets: Option<&IpSetLookup<'_>>) -> bool {
        self.ips.contains(ip)
            || ip_sets.is_some_and(|lookup| self.sets.iter().any(|set| lookup.contains(set)))
    }
}

pub struct DomainPolicy {
    pub(super) network: NetworkPolicy,
    pub(super) anti_bot: AntiBotPolicy,
    pub(super) path: PathPolicy,
    pub(super) expression: super::expression::ExpressionPolicy,
    pub(super) rate_limit: RateLimitPolicy,
    pub(super) login: Option<super::login::LoginPolicy>,
    pub(super) under_attack: super::under_attack::UnderAttackGate,
}

impl DomainPolicy {
    /// Invalid entries are left out and reported, so one bad rule cannot disable the others.
    pub(super) fn compile(
        domain: &DomainConfig,
        config: &DitchConfig,
    ) -> (Self, Vec<WafConfigError>) {
        let shared_fingerprints = &config.ja4_tool_fingerprints;
        let mut errors = Vec::new();
        if domain.offers_challenge(ChallengeType::Turnstile)
            && domain.challenge.usable_turnstile_keys().is_none()
        {
            errors.push(WafConfigError::MissingTurnstileKeys {
                domain: domain.domain.clone(),
            });
        }

        let policy = Self {
            network: NetworkPolicy::compile(domain, &config.feeds, &mut errors),
            anti_bot: AntiBotPolicy::compile(domain, shared_fingerprints, &mut errors),
            path: PathPolicy::compile(domain, &mut errors),
            expression: super::expression::ExpressionPolicy::compile(domain, &mut errors),
            rate_limit: RateLimitPolicy::compile(domain, &mut errors),
            login: super::login::LoginPolicy::compile(domain, &mut errors),
            under_attack: super::under_attack::UnderAttackGate::compile(
                domain,
                config,
                &mut errors,
            ),
        };
        (policy, errors)
    }
}

pub(super) struct CompiledConfig {
    config: Arc<DitchConfig>,
    domains: Box<[OnceLock<DomainPolicy>]>,
    clearance: Option<ClearanceKey>,
}

impl CompiledConfig {
    fn new(config: &Arc<DitchConfig>) -> Self {
        let clearance = ClearanceKey::from_config(config);
        if clearance.is_none() {
            error!(
                "`server_secret_key` is weak; clearance cookies are neither issued nor accepted"
            );
        }

        Self {
            config: Arc::clone(config),
            domains: config.domains.iter().map(|_| OnceLock::new()).collect(),
            clearance,
        }
    }

    pub(super) const fn clearance(&self) -> Option<&ClearanceKey> {
        self.clearance.as_ref()
    }

    pub(super) fn domain(&self, index: usize) -> Option<&DomainPolicy> {
        let slot = self.domains.get(index)?;
        let domain = self.config.domains.get(index)?;

        Some(slot.get_or_init(|| {
            let (policy, errors) = DomainPolicy::compile(domain, &self.config);
            for err in errors {
                error!(%err, "Skipping invalid WAF rule");
            }
            policy
        }))
    }
}

pub(super) enum LoadedConfig {
    Cached(arc_swap::Guard<Option<Arc<CompiledConfig>>>),
    Compiled(Arc<CompiledConfig>),
}

impl std::ops::Deref for LoadedConfig {
    type Target = CompiledConfig;

    fn deref(&self) -> &CompiledConfig {
        match self {
            Self::Cached(guard) => guard.as_deref().expect("checked present when loaded"),
            Self::Compiled(compiled) => compiled,
        }
    }
}

/// Domains compile on first use, so a config change never recompiles rules for idle domains.
#[derive(Default)]
pub(super) struct PolicyCache {
    current: ArcSwapOption<CompiledConfig>,
    /// After a reload one worker compiles and the rest wait for its result.
    compiling: std::sync::Mutex<()>,
}

impl PolicyCache {
    fn cached(&self, config: &Arc<DitchConfig>) -> Option<Arc<CompiledConfig>> {
        self.current
            .load()
            .as_ref()
            .filter(|compiled| Arc::ptr_eq(&compiled.config, config))
            .map(Arc::clone)
    }

    /// [`Self::for_config`] for synchronous callers: a hit borrows the cached policy instead of
    /// taking a reference that every worker would write.
    pub(super) fn load(&self, config: &Arc<DitchConfig>) -> LoadedConfig {
        let guard = self.current.load();
        if guard
            .as_ref()
            .is_some_and(|compiled| Arc::ptr_eq(&compiled.config, config))
        {
            return LoadedConfig::Cached(guard);
        }
        drop(guard);
        LoadedConfig::Compiled(self.for_config(config))
    }

    pub(super) fn for_config(&self, config: &Arc<DitchConfig>) -> Arc<CompiledConfig> {
        if let Some(compiled) = self.cached(config) {
            return compiled;
        }
        let _compiling = self
            .compiling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(compiled) = self.cached(config) {
            return compiled;
        }

        let compiled = Arc::new(CompiledConfig::new(config));
        self.current.store(Some(Arc::clone(&compiled)));
        compiled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DomainConfig, DomainMode};

    fn config(names: &[&str]) -> Arc<DitchConfig> {
        let mut config = DitchConfig {
            server_secret_key: "k".repeat(64),
            ..DitchConfig::default()
        };
        for name in names {
            config.domains.push(DomainConfig {
                access: Default::default(),
                domain: (*name).to_string(),
                mode: DomainMode::proxy("http://127.0.0.1:9"),
                protocols: Default::default(),
                tls: Default::default(),
                limits: Default::default(),
                optimization: Default::default(),
                uptime_monitor: Default::default(),
                waf: Default::default(),
                error_pages: Default::default(),
                challenge: Default::default(),
                cors: Default::default(),
                headers: Default::default(),
                redirects: Vec::new(),
                waiting_room: Default::default(),
                grpc: Default::default(),
                rule_tests: Vec::new(),
            });
        }
        Arc::new(config)
    }

    #[tokio::test]
    async fn a_source_list_holds_its_networks_and_the_sets_it_names() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        std::fs::write(
            layout.ipsets_malicious_dir().join("office.cidr"),
            "192.0.2.0/24\n",
        )
        .expect("set");
        let manager = crate::ipset::IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets");
        let snapshot = manager.load();
        let list = |sets: &[&str]| {
            let mut ips = IpList::new();
            ips.insert("198.51.100.0/24".parse().expect("network"));
            SourceList {
                ips,
                sets: sets.iter().map(ToString::to_string).collect(),
            }
        };
        let holds = |list: &SourceList, ip: &str, with_sets: bool| {
            let ip: IpAddr = ip.parse().expect("ip");
            let lookup = snapshot.lookup(ip);
            list.contains(ip, with_sets.then_some(&lookup))
        };

        let named = list(&["office"]);
        assert!(holds(&named, "198.51.100.7", false));
        assert!(holds(&named, "::ffff:198.51.100.7", false));
        assert!(holds(&named, "192.0.2.9", true));
        assert!(!holds(&named, "192.0.2.9", false));
        assert!(!holds(&named, "203.0.113.1", true));
        assert!(!holds(&list(&["elsewhere"]), "192.0.2.9", true));
        assert!(!holds(&list(&[]), "192.0.2.9", true));
    }

    #[test]
    fn one_snapshot_compiles_once_and_a_new_one_compiles_again() {
        let cache = PolicyCache::default();
        let first = config(&["a.example", "b.example"]);
        let second = config(&["a.example"]);

        let compiled = cache.for_config(&first);
        let policy: *const DomainPolicy = compiled.domain(1).expect("domain");
        assert!(compiled.domain(2).is_none());
        assert!(compiled.clearance().is_some());
        let again = cache.for_config(&first);
        assert!(Arc::ptr_eq(&compiled, &again));
        assert!(std::ptr::eq(policy, again.domain(1).expect("domain")));

        let other = cache.for_config(&second);
        assert!(!Arc::ptr_eq(&compiled, &other));
        assert!(other.domain(1).is_none());
        assert!(Arc::ptr_eq(&other, &cache.for_config(&second)));
        assert!(!Arc::ptr_eq(&compiled, &cache.for_config(&first)));
    }

    #[test]
    fn a_loaded_snapshot_is_the_cached_one_or_compiles_in_its_place() {
        let cache = PolicyCache::default();
        let first = config(&["a.example", "b.example"]);
        let second = config(&["a.example"]);

        let loaded = cache.load(&first);
        assert!(matches!(loaded, LoadedConfig::Compiled(_)));
        let policy: *const DomainPolicy = loaded.domain(1).expect("domain");
        drop(loaded);
        let loaded = cache.load(&first);
        assert!(matches!(loaded, LoadedConfig::Cached(_)));
        assert!(std::ptr::eq(policy, loaded.domain(1).expect("domain")));
        assert!(std::ptr::eq(
            &*loaded,
            Arc::as_ptr(&cache.for_config(&first))
        ));
        drop(loaded);

        let other = cache.load(&second);
        assert!(matches!(other, LoadedConfig::Compiled(_)));
        assert!(other.domain(1).is_none());
        assert!(matches!(cache.load(&second), LoadedConfig::Cached(_)));
    }
}
