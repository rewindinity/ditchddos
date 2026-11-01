use super::policy::{IpList, WafConfigError};
use super::{WafDecision, WafRequest, WafRule, WafVerdict};
use crate::config::DomainConfig;
use crate::ipset::{IpSetCategory, parse_cidr_entry, strip_cidr_suffix};
use http::StatusCode;
use std::collections::HashMap;

pub(super) struct NetworkPolicy {
    whitelist: IpList,
    blacklist: IpList,
    malicious: WafVerdict,
    geoip: HashMap<String, WafVerdict>,
    geoip_default: WafVerdict,
}

impl NetworkPolicy {
    pub(super) fn compile(domain: &DomainConfig, errors: &mut Vec<WafConfigError>) -> Self {
        let waf = &domain.waf;
        let ban_secs = waf.full_drop_ban_secs;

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
            malicious: WafVerdict::from_action(waf.malicious_ipset_action, ban_secs),
            geoip: waf
                .geoip_rules
                .iter()
                .map(|(country, action)| {
                    let country = strip_cidr_suffix(country.trim()).to_ascii_uppercase();
                    (country, WafVerdict::from_action(*action, ban_secs))
                })
                .collect(),
            geoip_default: WafVerdict::from_action(waf.geoip_default_action, ban_secs),
        }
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

        if policy.malicious.stops_pipeline()
            && let Some(set) = lookup.and_then(|lookup| {
                lookup
                    .sets()
                    .find(|set| set.category == IpSetCategory::Malicious)
            })
        {
            let rule_id = format!("malicious:{}", set.name);
            return Some(WafDecision::new(rule_id, policy.malicious));
        }

        let country = lookup.and_then(|lookup| lookup.country());
        let verdict = country
            .and_then(|country| policy.geoip.get(country))
            .copied()
            .unwrap_or(policy.geoip_default);

        verdict.stops_pipeline().then(|| {
            let rule_id = format!("geoip:{}", country.unwrap_or("unknown"));
            WafDecision::new(rule_id, verdict)
        })
    }
}
