use crate::config::{DitchConfig, DomainConfig, DomainIndex, OfferedChallenges};
use crate::metrics::{DomainMetrics, metrics};
use crate::optimization::CacheRules;
use arc_swap::ArcSwapOption;
use ip_network::IpNetwork;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// A per-domain handle that one component keeps here, so a request reaches it without a lookup by
/// name. A slot answers only the instance that filled it; the weak reference keeps that instance's
/// address from being reused.
pub(crate) struct Slot<O, T> {
    cell: OnceLock<(Weak<O>, T)>,
}

impl<O, T> Default for Slot<O, T> {
    fn default() -> Self {
        Self {
            cell: OnceLock::new(),
        }
    }
}

impl<O, T> Slot<O, T> {
    pub(crate) fn get(&self, owner: &Arc<O>) -> Option<&T> {
        self.cell
            .get()
            .filter(|(held, _)| std::ptr::eq(held.as_ptr(), Arc::as_ptr(owner)))
            .map(|(_, value)| value)
    }

    pub(crate) fn set(&self, owner: &Arc<O>, value: T) {
        let _ = self.cell.set((Arc::downgrade(owner), value));
    }
}

/// What a domain needs on every request, resolved once per configuration and on first use.
#[derive(Default)]
pub(crate) struct DomainRuntime {
    metrics: OnceLock<Arc<DomainMetrics>>,
    cache_rules: OnceLock<CacheRules>,
    api: OnceLock<crate::apiguard::CompiledApi>,
    offered_challenges: OnceLock<OfferedChallenges>,
    redirects: OnceLock<crate::edge::Redirects>,
    adaptive: OnceLock<crate::adaptive::DomainGuard>,
    pub(crate) detector: crate::notify::DetectorSlot,
    pub(crate) telemetry: crate::telemetry::TallySlot,
    pub(crate) upstreams: crate::proxy::UpstreamSlot,
}

impl DomainRuntime {
    pub(crate) fn metrics(&self, domain: &DomainConfig) -> &DomainMetrics {
        self.metrics
            .get_or_init(|| metrics().domain(&domain.domain))
    }

    pub(crate) fn cache_rules(&self, domain: &DomainConfig) -> &CacheRules {
        self.cache_rules.get_or_init(|| CacheRules::compile(domain))
    }

    pub(crate) fn api(&self, domain: &DomainConfig) -> &crate::apiguard::CompiledApi {
        self.api
            .get_or_init(|| crate::apiguard::CompiledApi::new(domain))
    }

    pub(crate) fn redirects(&self, domain: &DomainConfig) -> &crate::edge::Redirects {
        self.redirects
            .get_or_init(|| crate::edge::Redirects::compile(domain))
    }

    pub(crate) fn adaptive(
        &self,
        config: &DitchConfig,
        domain: &DomainConfig,
    ) -> &crate::adaptive::DomainGuard {
        self.adaptive
            .get_or_init(|| crate::adaptive::DomainGuard::new(config, domain))
    }

    pub(crate) fn offered_challenges(&self, domain: &DomainConfig) -> OfferedChallenges {
        *self
            .offered_challenges
            .get_or_init(|| domain.offered_challenges())
    }
}

pub(crate) struct ConfigRuntime {
    config: Arc<DitchConfig>,
    index: Arc<DomainIndex>,
    domains: Box<[DomainRuntime]>,
    admin_networks: OnceLock<Box<[IpNetwork]>>,
}

impl fmt::Debug for ConfigRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigRuntime").finish_non_exhaustive()
    }
}

impl ConfigRuntime {
    pub(crate) fn new(config: &Arc<DitchConfig>) -> Self {
        Self::with_index(config, Arc::new(DomainIndex::new(config)))
    }

    /// `index` must come from a configuration with the same domain names in the same order.
    pub(crate) fn with_index(config: &Arc<DitchConfig>, index: Arc<DomainIndex>) -> Self {
        Self {
            config: Arc::clone(config),
            index,
            domains: config
                .domains
                .iter()
                .map(|_| DomainRuntime::default())
                .collect(),
            admin_networks: OnceLock::new(),
        }
    }

    /// [`crate::bans::is_admin_address`] for this snapshot, parsed once.
    pub(crate) fn is_admin(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.admin_networks
            .get_or_init(|| crate::bans::admin_networks(&self.config).into())
            .iter()
            .any(|network| network.contains(ip))
    }

    pub(crate) const fn config(&self) -> &Arc<DitchConfig> {
        &self.config
    }

    pub(crate) fn domain_index(&self, canonical_host: &str) -> Option<usize> {
        self.index.get(canonical_host)
    }

    pub(crate) fn domain(&self, index: usize) -> Option<(&DomainConfig, &DomainRuntime)> {
        Some((self.config.domains.get(index)?, self.domains.get(index)?))
    }
}

/// One runtime per configuration snapshot, built once however many workers miss at the same time.
#[derive(Default)]
pub(crate) struct RuntimeCache {
    current: ArcSwapOption<ConfigRuntime>,
    building: Mutex<()>,
}

impl RuntimeCache {
    pub(crate) fn for_config(
        &self,
        config: &Arc<DitchConfig>,
        index: impl FnOnce() -> Arc<DomainIndex>,
    ) -> Arc<ConfigRuntime> {
        let fresh = |runtime: &Arc<ConfigRuntime>| Arc::ptr_eq(&runtime.config, config);
        if let Some(runtime) = &*self.current.load()
            && fresh(runtime)
        {
            return Arc::clone(runtime);
        }
        let _building = self
            .building
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(runtime) = &*self.current.load()
            && fresh(runtime)
        {
            return Arc::clone(runtime);
        }
        let runtime = Arc::new(ConfigRuntime::with_index(config, index()));
        self.current.store(Some(Arc::clone(&runtime)));
        runtime
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainMode;

    #[test]
    fn administrators_are_the_ones_the_bans_module_names() {
        let mut configs = Vec::new();
        for (trusted, allowed) in [
            (vec![], vec![]),
            (
                vec![" 198.51.100.0/24 ", "2001:db8::/64", "bogus"],
                vec!["192.0.2.7", "198.51.100.0/24"],
            ),
            (vec!["0.0.0.0/0"], vec!["::/0", "192.0.2.7/32"]),
            (vec!["10.0.0.0/8"], vec![]),
        ] {
            let mut config = DitchConfig::default();
            config.xdp.trusted_networks = trusted.into_iter().map(str::to_owned).collect();
            config.panel.allowed_networks = allowed.into_iter().map(str::to_owned).collect();
            configs.push(Arc::new(config));
        }
        let ips = [
            "198.51.100.9",
            "198.51.101.9",
            "192.0.2.7",
            "192.0.2.8",
            "2001:db8::1",
            "2001:db8:0:1::1",
            "::ffff:198.51.100.9",
            "::ffff:192.0.2.7",
            "10.1.2.3",
            "::1",
        ];
        let mut admins = 0;
        for config in &configs {
            let runtime = ConfigRuntime::new(config);
            for ip in ips {
                let ip: std::net::IpAddr = ip.parse().expect("ip");
                let expected = crate::bans::is_admin_address(config, ip);
                admins += usize::from(expected);
                assert_eq!(runtime.is_admin(ip), expected, "{ip}");
            }
        }
        assert!(admins > 0);
    }

    fn config(names: &[&str]) -> Arc<DitchConfig> {
        let mut config = DitchConfig::default();
        let template = serde_json::json!({
            "domain": "",
            "mode": DomainMode::proxy("http://127.0.0.1:9".to_string()),
        });
        for name in names {
            let mut domain: DomainConfig =
                serde_json::from_value(template.clone()).expect("domain");
            domain.domain = (*name).to_string();
            config.domains.push(domain);
        }
        Arc::new(config)
    }

    #[test]
    fn exact_names_come_before_wildcards_and_wildcards_take_one_label() {
        let config = config(&["*.example.com", "App.Example.com.", "example.com", "*.org"]);
        let runtime = ConfigRuntime::new(&config);

        assert_eq!(runtime.domain_index("app.example.com"), Some(1));
        assert_eq!(runtime.domain_index("example.com"), Some(2));
        assert_eq!(runtime.domain_index("www.example.com"), Some(0));
        assert_eq!(runtime.domain_index("a.b.example.com"), None);
        assert_eq!(runtime.domain_index(".example.com"), None);
        assert_eq!(runtime.domain_index("example.org"), Some(3));
        assert_eq!(runtime.domain_index("other.net"), None);
    }

    #[test]
    fn the_index_agrees_with_the_search_it_replaced() {
        let config = config(&["a.example", "*.a.example", "*.example", "a.example"]);
        let runtime = ConfigRuntime::new(&config);

        for host in [
            "a.example",
            "b.a.example",
            "b.example",
            "c.b.a.example",
            "example",
        ] {
            let searched = config
                .find_domain(host)
                .and_then(|found| config.domains.iter().position(|d| std::ptr::eq(d, found)));
            assert_eq!(runtime.domain_index(host), searched, "{host}");
        }
    }

    #[test]
    fn a_configuration_is_compiled_once_and_replaced_by_the_next() {
        let cache = RuntimeCache::default();
        let first = config(&["a.example"]);
        let runtime = cache.for_config(&first, || Arc::new(DomainIndex::new(&first)));
        assert!(Arc::ptr_eq(
            &runtime,
            &cache.for_config(&first, || Arc::new(DomainIndex::new(&first)))
        ));

        let second = config(&["a.example"]);
        assert!(!Arc::ptr_eq(
            &runtime,
            &cache.for_config(&second, || Arc::new(DomainIndex::new(&second)))
        ));
    }

    #[test]
    fn a_slot_answers_only_the_instance_that_filled_it() {
        let slot: Slot<u8, &str> = Slot::default();
        let (owner, other) = (Arc::new(1), Arc::new(1));
        assert_eq!(slot.get(&owner), None);

        slot.set(&owner, "kept");
        slot.set(&other, "ignored");
        assert_eq!(slot.get(&owner), Some(&"kept"));
        assert_eq!(slot.get(&other), None);
    }
}
