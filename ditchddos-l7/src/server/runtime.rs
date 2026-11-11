use crate::config::{DitchConfig, DomainConfig, normalize_domain};
use crate::metrics::{DomainMetrics, metrics};
use crate::optimization::CacheRules;
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::fmt;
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
    pub(crate) detector: crate::notify::DetectorSlot,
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
}

pub(crate) struct ConfigRuntime {
    config: Arc<DitchConfig>,
    exact: HashMap<String, usize>,
    /// Keyed by what follows `*.`.
    wildcards: HashMap<String, usize>,
    domains: Box<[DomainRuntime]>,
}

impl fmt::Debug for ConfigRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigRuntime").finish_non_exhaustive()
    }
}

impl ConfigRuntime {
    pub(crate) fn new(config: &Arc<DitchConfig>) -> Self {
        let mut exact = HashMap::with_capacity(config.domains.len());
        let mut wildcards = HashMap::new();
        // The first domain of a name wins, as it did when the list was searched in order.
        for (index, domain) in config.domains.iter().enumerate() {
            let name = normalize_domain(&domain.domain);
            if let Some(suffix) = name.strip_prefix("*.")
                && !suffix.is_empty()
            {
                wildcards.entry(suffix.to_owned()).or_insert(index);
            }
            exact.entry(name.into_owned()).or_insert(index);
        }
        Self {
            config: Arc::clone(config),
            exact,
            wildcards,
            domains: config
                .domains
                .iter()
                .map(|_| DomainRuntime::default())
                .collect(),
        }
    }

    pub(crate) const fn config(&self) -> &Arc<DitchConfig> {
        &self.config
    }

    /// An exact name first, then a wildcard for the one label in front of its suffix.
    pub(crate) fn domain_index(&self, canonical_host: &str) -> Option<usize> {
        if let Some(index) = self.exact.get(canonical_host) {
            return Some(*index);
        }
        let (label, suffix) = canonical_host.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.wildcards.get(suffix).copied()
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
    pub(crate) fn for_config(&self, config: &Arc<DitchConfig>) -> Arc<ConfigRuntime> {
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
        let runtime = Arc::new(ConfigRuntime::new(config));
        self.current.store(Some(Arc::clone(&runtime)));
        runtime
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainMode;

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
        let runtime = cache.for_config(&first);
        assert!(Arc::ptr_eq(&runtime, &cache.for_config(&first)));

        let second = config(&["a.example"]);
        assert!(!Arc::ptr_eq(&runtime, &cache.for_config(&second)));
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
