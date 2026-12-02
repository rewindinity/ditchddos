use super::{DitchConfig, DomainConfig, normalize_domain};
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type Names = HashMap<String, usize, foldhash::fast::RandomState>;

/// Finds a domain by name in constant time, with the same answers as [`DitchConfig::find_domain`].
#[derive(Debug, Default)]
pub struct DomainIndex {
    exact: Names,
    /// Keyed by what follows `*.`.
    wildcards: Names,
}

impl DomainIndex {
    #[must_use]
    pub fn new(config: &DitchConfig) -> Self {
        let mut exact = Names::with_capacity_and_hasher(config.domains.len(), Default::default());
        let mut wildcards = Names::default();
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
        Self { exact, wildcards }
    }

    /// An exact name first, then a wildcard for the one label in front of its suffix.
    #[must_use]
    pub fn get(&self, canonical_host: &str) -> Option<usize> {
        if let Some(index) = self.exact.get(canonical_host) {
            return Some(*index);
        }
        let (label, suffix) = canonical_host.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.wildcards.get(suffix).copied()
    }
}

#[derive(Debug)]
struct Indexed {
    config: Arc<DitchConfig>,
    index: Arc<DomainIndex>,
}

/// The index of the latest configuration it was asked about, built once per snapshot.
#[derive(Debug, Default)]
pub(crate) struct DomainIndexCache {
    current: ArcSwapOption<Indexed>,
    building: Mutex<()>,
}

impl DomainIndexCache {
    pub(crate) fn find<'a>(
        &self,
        config: &'a Arc<DitchConfig>,
        host: &str,
    ) -> Option<&'a DomainConfig> {
        let host = normalize_domain(host);
        if host.is_empty() {
            return None;
        }
        // The guard keeps the shared `Arc`'s count untouched on the path every handshake takes.
        if let Some(indexed) = &*self.current.load()
            && Arc::ptr_eq(&indexed.config, config)
        {
            return config.domains.get(indexed.index.get(&host)?);
        }
        config.domains.get(self.index(config).get(&host)?)
    }

    pub(crate) fn index(&self, config: &Arc<DitchConfig>) -> Arc<DomainIndex> {
        let fresh = |indexed: &Arc<Indexed>| Arc::ptr_eq(&indexed.config, config);
        if let Some(indexed) = &*self.current.load()
            && fresh(indexed)
        {
            return Arc::clone(&indexed.index);
        }
        let _building = self
            .building
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(indexed) = &*self.current.load()
            && fresh(indexed)
        {
            return Arc::clone(&indexed.index);
        }
        let index = Arc::new(DomainIndex::new(config));
        self.current.store(Some(Arc::new(Indexed {
            config: Arc::clone(config),
            index: Arc::clone(&index),
        })));
        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainMode;

    fn config(names: &[&str]) -> Arc<DitchConfig> {
        let template = serde_json::json!({
            "domain": "",
            "mode": DomainMode::proxy("http://127.0.0.1:9".to_string()),
        });
        let mut config = DitchConfig::default();
        for name in names {
            let mut domain: DomainConfig =
                serde_json::from_value(template.clone()).expect("domain");
            domain.domain = (*name).to_string();
            config.domains.push(domain);
        }
        Arc::new(config)
    }

    #[test]
    fn the_cache_answers_like_the_search_for_each_snapshot_it_is_given() {
        let cache = DomainIndexCache::default();
        let first = config(&["*.example.com", "App.Example.com.", "example.com", "*.org"]);
        let second = config(&["a.example", "*.a.example", "*.example", "a.example"]);
        let hosts = [
            "app.example.com",
            "APP.example.com.",
            "example.com",
            "www.example.com",
            "a.b.example.com",
            ".example.com",
            "example.org",
            "a.example",
            "b.a.example",
            "c.b.a.example",
            "b.example",
            "",
            ".",
            "other.net",
        ];
        for config in [&first, &second, &first, &second] {
            for host in hosts {
                let found = cache.find(config, host).map(std::ptr::from_ref);
                let searched = config.find_domain(host).map(std::ptr::from_ref);
                assert_eq!(found, searched, "{host}");
            }
        }
    }
}
