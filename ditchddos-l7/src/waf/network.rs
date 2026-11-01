use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::DomainConfig;
use crate::ipset::{IpSetCategory, parse_cidr_entry, strip_cidr_suffix};
use http::StatusCode;
use std::collections::HashMap;

pub(super) struct NetworkPolicy {
    whitelist: IpList,
    blacklist: IpList,
    malicious_default: WafVerdict,
    /// Scanned rather than hashed, so that traffic from listed networks allocates no lowered name.
    malicious_rules: Vec<(String, WafVerdict)>,
    geoip: HashMap<String, WafVerdict>,
    geoip_default: WafVerdict,
}

impl NetworkPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Self {
        let waf = &domain.waf;
        let verdict = |rule| WafVerdict::from_rule(rule, waf.full_drop_ban_secs);

        let mut compile_list = |entries: &[String], list: &'static str| {
            let mut compiled = IpList::new();
            for entry in entries {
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
        }
    }

    fn malicious_verdict(&self, set: &str) -> WafVerdict {
        self.malicious_rules
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(set))
            .map_or(self.malicious_default, |(_, verdict)| *verdict)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkFilter;

impl WafRule for NetworkFilter {
    fn evaluate(&self, request: &WafRequest<'_>) -> Option<WafDecision> {
        let policy = &request.policy?.network;

        if policy.whitelist.contains(request.client_ip) {
            return Some(WafDecision::new("ip-whitelist", WafVerdict::Bypass));
        }
        if policy.blacklist.contains(request.client_ip) {
            let verdict = WafVerdict::Drop {
                status: StatusCode::FORBIDDEN,
            };
            return Some(WafDecision::new("ip-blacklist", verdict));
        }

        let lookup = request.ip_sets.as_ref();

        // An address can be on several lists, and the strictest answer must not depend on their order.
        let malicious = lookup
            .iter()
            .flat_map(|lookup| lookup.sets())
            .filter(|set| set.category == IpSetCategory::Malicious)
            .map(|set| (set, request.settle(policy.malicious_verdict(&set.name))))
            .filter(|(_, verdict)| verdict.stops_pipeline())
            .max_by_key(|(_, verdict)| verdict.severity());
        if let Some((set, verdict)) = malicious {
            return Some(WafDecision::new(format!("malicious:{}", set.name), verdict));
        }

        let country = lookup.and_then(|lookup| lookup.country());
        let verdict = country
            .and_then(|country| policy.geoip.get(country))
            .copied()
            .unwrap_or(policy.geoip_default);

        request.settle(verdict).stops_pipeline().then(|| {
            let rule_id = format!("geoip:{}", country.unwrap_or("unknown"));
            WafDecision::new(rule_id, verdict)
        })
    }
}
