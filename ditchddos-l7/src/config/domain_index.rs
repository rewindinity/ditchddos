use super::{DitchConfig, DomainConfig, normalize_domain};
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Finds a domain by name in constant time, with the same answers as [`DitchConfig::find_domain`].
#[derive(Debug, Default)]
pub struct DomainIndex {
    exact: HashMap<String, usize>,
    /// Keyed by what follows `*.`.
    wildcards: HashMap<String, usize>,
}

impl DomainIndex {
    #[must_use]
    pub fn new(config: &DitchConfig) -> Self {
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
    index: DomainIndex,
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
        let index = self.indexed(config).index.get(&host)?;
        config.domains.get(index)
    }

    fn indexed(&self, config: &Arc<DitchConfig>) -> Arc<Indexed> {
        let fresh = |indexed: &Arc<Indexed>| Arc::ptr_eq(&indexed.config, config);
        if let Some(indexed) = &*self.current.load()
            && fresh(indexed)
        {
            return Arc::clone(indexed);
        }
        let _building = self
            .building
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(indexed) = &*self.current.load()
            && fresh(indexed)
        {
            return Arc::clone(indexed);
        }
        let indexed = Arc::new(Indexed {
            config: Arc::clone(config),
            index: DomainIndex::new(config),
        });
        self.current.store(Some(Arc::clone(&indexed)));
        indexed
    }
}
