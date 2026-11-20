use super::policy::{IpList, WafConfigError};
use super::{RuleId, WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::{DomainConfig, FeedsConfig};
use crate::ipset::{IpSetCategory, asn_set_name, parse_cidr_entry, strip_cidr_suffix};
use http::StatusCode;
use std::collections::HashMap;

pub(super) struct NetworkPolicy {
    whitelist: IpList,
    blacklist: IpList,
    /// Lists may also hold `set:<name>`, naming a loaded IP set of any category.
    whitelist_sets: Vec<String>,
    blacklist_sets: Vec<String>,
    malicious_default: WafVerdict,
    /// Scanned rather than hashed, so that traffic from listed networks allocates no lowered name.
    malicious_rules: Vec<(String, WafVerdict)>,
    geoip: HashMap<String, WafVerdict>,
    geoip_default: WafVerdict,
    /// Keyed by set name, `AS<n>` or `group-<name>`, each with its configuration key as rule ID.
    asn: HashMap<String, (RuleId, WafVerdict)>,
    /// The configured groups of each AS, so that a group rule follows the AS the longest prefix
    /// names even where the group's union aggregated that prefix away.
    asn_groups: HashMap<String, Vec<String>>,
}

impl NetworkPolicy {
    pub(super) fn compile(
        domain: &DomainConfig,
        feeds: &FeedsConfig,
        errors: &mut Vec<WafConfigError>,
    ) -> Self {
        let waf = &domain.waf;
        let verdict = |rule| WafVerdict::from_rule(rule, waf.full_drop_ban_secs);

        let mut asn = HashMap::new();
        for (key, rule) in &waf.asn_rules {
            match asn_set_name(key) {
                Some(name) => {
                    let id = match name.strip_prefix("group-") {
                        Some(group) => format!("asn:group:{group}"),
                        None => format!("asn:{name}"),
                    };
                    asn.insert(name, (RuleId::from(id), verdict(*rule)));
                }
                None => errors.push(WafConfigError::InvalidAsnRule {
                    domain: domain.domain.clone(),
                    key: key.clone(),
                }),
            }
        }
        let mut asn_groups: HashMap<String, Vec<String>> = HashMap::new();
        if !asn.is_empty()
            && let Some(resolved) = crate::feeds::resolved_asns(feeds)
        {
            for (group, members) in &resolved.groups {
                let set = format!("group-{group}");
                if asn.contains_key(&set) {
                    for number in members {
                        asn_groups
                            .entry(format!("AS{number}"))
                            .or_default()
                            .push(set.clone());
                    }
                }
            }
        }

        let mut compile_list = |entries: &[String], list: &'static str| {
            let mut compiled = IpList::new();
            for entry in entries {
                if set_reference(entry).is_some() {
                    continue;
                }
                match parse_cidr_entry(entry.trim()) {
                    Some(network) => compiled.insert(network),
                    None => errors.push(WafConfigError::InvalidCidr {
                        domain: domain.domain.clone(),
                        list,
                        entry: entry.clone(),
                    }),
                }
            }
            compiled
        };

        Self {
            whitelist: compile_list(&waf.ip_whitelist, "whitelist"),
            blacklist: compile_list(&waf.ip_blacklist, "blacklist"),
            whitelist_sets: set_references(&waf.ip_whitelist),
            blacklist_sets: set_references(&waf.ip_blacklist),
            malicious_default: verdict(waf.malicious_ipset_action),
            malicious_rules: waf
                .malicious_rules
                .iter()
                .map(|(set, rule)| (strip_cidr_suffix(set.trim()).to_owned(), verdict(*rule)))
                .collect(),
            geoip: waf
                .geoip_rules
                .iter()
                .map(|(country, rule)| {
                    let country = strip_cidr_suffix(country.trim()).to_ascii_uppercase();
                    (country, verdict(*rule))
                })
                .collect(),
            geoip_default: verdict(waf.geoip_default_action),
            asn,
            asn_groups,
        }
    }

    /// The rules for a set holding the longest ASN prefix: an AS's own rule wins over the rules of
    /// the groups it is in. Loaded set names are already canonical, so nothing is allocated here.
    fn asn_rules<'a>(&'a self, set: &'a str) -> impl Iterator<Item = &'a (RuleId, WafVerdict)> {
        let own = self.asn.get(set);
        let groups = own
            .is_none()
            .then(|| self.asn_groups.get(set))
            .flatten()
            .into_iter()
            .flatten()
            .filter_map(|group| self.asn.get(group));
        own.into_iter().chain(groups)
    }

    fn malicious_verdict(&self, set: &str) -> WafVerdict {
        self.malicious_rules
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(set))
            .map_or(self.malicious_default, |(_, verdict)| *verdict)
    }
}

/// The set name of a `set:<name>` list entry.
fn set_reference(entry: &str) -> Option<&str> {
    let entry = entry.trim();
    let (prefix, name) = entry.split_at_checked(4)?;
    (prefix.eq_ignore_ascii_case("set:") && !name.trim().is_empty()).then(|| name.trim())
}

fn set_references(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| set_reference(entry))
        .map(str::to_owned)
        .collect()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkFilter;

impl WafRule for NetworkFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        if request.policy?.expression.replaces_basic() {
            return None;
        }
        let policy = &request.policy?.network;

        let lookup = request.ip_sets.as_ref();
        let in_sets = |names: &[String]| {
            lookup.is_some_and(|lookup| names.iter().any(|name| lookup.contains(name)))
        };

        if policy.whitelist.contains(request.client_ip) || in_sets(&policy.whitelist_sets) {
            return Some(WafDecision::new("ip-whitelist", WafVerdict::Bypass));
        }
        if policy.blacklist.contains(request.client_ip) || in_sets(&policy.blacklist_sets) {
            let verdict = WafVerdict::Drop {
                status: StatusCode::FORBIDDEN,
            };
            return Some(WafDecision::new("ip-blacklist", verdict));
        }

        // An address can be on several lists, and the strictest answer must not depend on their order.
        let malicious = lookup
            .iter()
            .flat_map(|lookup| lookup.sets())
            .filter(|set| set.category == IpSetCategory::Malicious)
            .map(|set| (set, request.settle(policy.malicious_verdict(&set.name))))
            .filter(|(_, verdict)| verdict.stops_pipeline())
            .max_by_key(|(_, verdict)| verdict.severity());
        if let Some((set, verdict)) = malicious {
            return Some(WafDecision::new(
                RuleId::interned("malicious:", &set.name),
                verdict,
            ));
        }

        if !policy.asn.is_empty() {
            let asn = lookup
                .iter()
                .flat_map(|lookup| lookup.asn_sets())
                .flat_map(|set| policy.asn_rules(&set.name))
                .map(|(id, verdict)| (id, request.settle(*verdict)))
                .filter(|(_, verdict)| verdict.stops_pipeline())
                .max_by_key(|(_, verdict)| verdict.severity());
            if let Some((id, verdict)) = asn {
                return Some(WafDecision::new(id.clone(), verdict));
            }
        }

        let country = lookup.and_then(|lookup| lookup.country());
        let verdict = country
            .and_then(|country| policy.geoip.get(country))
            .copied()
            .unwrap_or(policy.geoip_default);

        request.settle(verdict).stops_pipeline().then(|| {
            WafDecision::new(
                RuleId::interned("geoip:", country.unwrap_or("unknown")),
                verdict,
            )
        })
    }
}

#[cfg(test)]
mod set_reference_tests {
    use super::*;

    #[test]
    fn list_entries_name_a_set_with_a_prefix() {
        assert_eq!(set_reference(" SET:office-vpn "), Some("office-vpn"));
        assert_eq!(set_reference("set:"), None);
        assert_eq!(set_reference("203.0.113.0/24"), None);
        assert_eq!(set_references(&["set:a".into(), "10.0.0.1".into()]), ["a"]);
    }
}
