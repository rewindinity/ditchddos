use super::antibot::AntiBotPolicy;
use super::network::NetworkPolicy;
use super::path::PathPolicy;
use super::rate_limit::RateLimitPolicy;
use crate::challenge::ClearanceKey;
use crate::config::{ChallengeType, DitchConfig, DomainConfig};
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

pub struct DomainPolicy {
    pub(super) network: NetworkPolicy,
    pub(super) anti_bot: AntiBotPolicy,
    pub(super) path: PathPolicy,
    pub(super) expression: super::expression::ExpressionPolicy,
    pub(super) rate_limit: RateLimitPolicy,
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
