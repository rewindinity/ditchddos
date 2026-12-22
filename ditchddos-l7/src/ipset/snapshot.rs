use ip_network::IpNetwork;
use ip_network_table::IpNetworkTable;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpSetCategory {
    GeoIp,
    Malicious,
    Uptime,
    Proxies,
    /// `AS<n>` sets and `group-<name>` unions of them.
    Asn,
    /// Networks that search crawlers really crawl from, which their User-Agents are checked against.
    Bots,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSetInfo {
    pub category: IpSetCategory,
    /// Upper-cased for GeoIP sets so that it doubles as the country code, and `AS<n>` or
    /// `group-<name>` for ASN sets.
    pub name: String,
    pub path: PathBuf,
    pub ipv4_prefixes: usize,
    pub ipv6_prefixes: usize,
    pub invalid_lines: usize,
    /// `false` for a set left to XDP: it is listed, but never matches at L7.
    pub in_l7: bool,
}

#[derive(Debug)]
pub(super) struct LoadedSet {
    pub(super) info: IpSetInfo,
    pub(super) networks: std::sync::Arc<[IpNetwork]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Chain {
    country: Option<usize>,
    malicious: bool,
    uptime_monitor: bool,
    verified_bot: bool,
    /// Sorted indices into [`IpSetSnapshot::sets`].
    sets: Vec<usize>,
    /// The ASN sets holding the most specific ASN prefix of the chain, which decide when a
    /// more-specific announcement of one AS sits inside another's.
    asn_sets: Vec<usize>,
    /// The first of `asn_sets` named for an AS rather than a group.
    asn: Option<usize>,
}

impl Chain {
    fn add(&mut self, set: usize, category: IpSetCategory) {
        if let Err(position) = self.sets.binary_search(&set) {
            self.sets.insert(position, set);
        }
        match category {
            IpSetCategory::GeoIp => {}
            IpSetCategory::Malicious => self.malicious = true,
            IpSetCategory::Uptime => self.uptime_monitor = true,
            IpSetCategory::Bots => self.verified_bot = true,
            IpSetCategory::Proxies | IpSetCategory::Asn => {}
        }
    }
}

/// The membership of a prefix listed by `group` under `parent`.
fn chain_of(
    parent: Option<&Chain>,
    group: &[(IpNetwork, usize)],
    sets: &[IpSetInfo],
    names_as: &[bool],
) -> Chain {
    let mut membership = parent.cloned().unwrap_or_default();
    let mut own_country = None;
    let mut own_asn = Vec::new();
    for &(_, set) in group {
        let category = sets[set].category;
        match category {
            IpSetCategory::GeoIp => {
                own_country.get_or_insert(set);
            }
            IpSetCategory::Asn => own_asn.push(set),
            _ => {}
        }
        membership.add(set, category);
    }
    if own_country.is_some() {
        membership.country = own_country;
    }
    if !own_asn.is_empty() {
        own_asn.sort_unstable();
        own_asn.dedup();
        membership.asn = own_asn.iter().copied().find(|&set| names_as[set]);
        membership.asn_sets = own_asn;
    }
    membership
}

/// [`Chain`] as stored: `u32` indices and exact-size slices keep the lookup's working set small.
#[derive(Debug)]
struct Membership {
    country: Option<u32>,
    malicious: bool,
    uptime_monitor: bool,
    verified_bot: bool,
    sets: Box<[u32]>,
    asn_sets: Box<[u32]>,
    asn: Option<u32>,
}

impl From<&Chain> for Membership {
    fn from(chain: &Chain) -> Self {
        let narrow = |index: usize| index as u32;
        Self {
            country: chain.country.map(narrow),
            malicious: chain.malicious,
            uptime_monitor: chain.uptime_monitor,
            verified_bot: chain.verified_bot,
            sets: chain.sets.iter().copied().map(narrow).collect(),
            asn_sets: chain.asn_sets.iter().copied().map(narrow).collect(),
            asn: chain.asn.map(narrow),
        }
    }
}

/// A plain longest-prefix match only names the single most specific prefix, which would hide every
/// other set the address belongs to: with `10.0.0.0/8` in `spamhaus` and `10.1.0.0/16` in `tor_exit`,
/// `10.1.2.3` would appear to be outside `spamhaus`. All prefixes containing an address form a chain
/// from least to most specific, so each entry stores the merged membership of its whole chain, and
/// the one longest match then answers every question at once.
pub struct IpSetSnapshot {
    generation: u64,
    table: IpNetworkTable<u32>,
    /// Interned: nearly all entries of a GeoIP list share one membership.
    memberships: Vec<Membership>,
    sets: Vec<IpSetInfo>,
    has_bots: bool,
    /// Loaded and swapped together with the networks, so one reload path serves both.
    agents: std::sync::Arc<crate::agents::AgentSnapshot>,
}

impl IpSetSnapshot {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self::build(1, Vec::new())
    }

    /// Sorting by `(address, prefix length)` is a pre-order walk of the prefix tree, so a stack of
    /// open ancestors supplies each prefix's chain without any table queries. Set indices follow
    /// `(category, name)` order, which makes equal-prefix ties between GeoIP sets deterministic.
    pub(super) fn build(generation: u64, mut loaded: Vec<LoadedSet>) -> Self {
        loaded
            .sort_by(|a, b| (a.info.category, &a.info.name).cmp(&(b.info.category, &b.info.name)));

        let total = loaded.iter().map(|set| set.networks.len()).sum();
        let mut entries: Vec<(IpNetwork, usize)> = Vec::with_capacity(total);
        let mut sets = Vec::with_capacity(loaded.len());
        for (index, set) in loaded.into_iter().enumerate() {
            entries.extend(set.networks.iter().map(|network| (*network, index)));
            sets.push(set.info);
        }
        entries.sort_unstable();
        entries.dedup();

        let has_bots = sets
            .iter()
            .any(|set| set.category == IpSetCategory::Bots && set.in_l7);
        let mut snapshot = Self {
            generation,
            table: IpNetworkTable::new(),
            memberships: Vec::new(),
            sets,
            has_bots,
            agents: crate::agents::AgentSnapshot::builtin(),
        };
        snapshot.insert_sorted_entries(&entries);
        snapshot
    }

    #[must_use]
    pub fn with_agents(mut self, agents: std::sync::Arc<crate::agents::AgentSnapshot>) -> Self {
        self.agents = agents;
        self
    }

    #[must_use]
    pub fn agents(&self) -> &crate::agents::AgentSnapshot {
        &self.agents
    }

    fn insert_sorted_entries(&mut self, entries: &[(IpNetwork, usize)]) {
        let names_as: Vec<bool> = self
            .sets
            .iter()
            .map(|set| super::asn_number(&set.name).is_some())
            .collect();
        let mut interned: HashMap<Chain, u32, foldhash::fast::RandomState> = HashMap::default();
        // Indexed like `memberships`, as the parents of the prefixes inside them.
        let mut chains: Vec<Chain> = Vec::new();
        // Nearly every prefix of a large list is listed by one set under a chain seen before, so
        // its membership is known without being built.
        let mut single: HashMap<(Option<u32>, usize), u32, foldhash::fast::RandomState> =
            HashMap::default();
        // At most one open prefix per length: 33 for IPv4 and 129 for IPv6.
        let mut ancestors: Vec<(IpNetwork, u32)> = Vec::with_capacity(129);

        for group in entries.chunk_by(|a, b| a.0 == b.0) {
            let network = group[0].0;
            while ancestors
                .last()
                .is_some_and(|(open, _)| !open.contains(network.network_address()))
            {
                ancestors.pop();
            }
            let parent = ancestors.last().map(|(_, index)| *index);

            for &(_, set) in group {
                let info = &mut self.sets[set];
                if network.is_ipv4() {
                    info.ipv4_prefixes += 1;
                } else {
                    info.ipv6_prefixes += 1;
                }
            }

            let only = match group {
                [(_, set)] => Some(*set),
                _ => None,
            };
            let known = only.and_then(|set| single.get(&(parent, set)).copied());
            let index = if let Some(index) = known {
                index
            } else {
                let parent_chain = parent.map(|index| &chains[index as usize]);
                let membership = chain_of(parent_chain, group, &self.sets, &names_as);
                let index = if let Some(&index) = interned.get(&membership) {
                    index
                } else {
                    // Bounded by the number of prefixes, far below `u32::MAX`.
                    let index = self.memberships.len() as u32;
                    self.memberships.push(Membership::from(&membership));
                    chains.push(membership.clone());
                    interned.insert(membership, index);
                    index
                };
                if let Some(set) = only {
                    single.insert((parent, set), index);
                }
                index
            };

            self.table.insert(network, index);
            ancestors.push((network, index));
        }
    }

    /// Canonicalizes first so that clients on a dual-stack socket match IPv4 lists.
    #[inline]
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> IpSetLookup<'_> {
        let index = match ip.to_canonical() {
            IpAddr::V4(ip) => self.table.longest_match_ipv4(ip).map(|(_, index)| *index),
            IpAddr::V6(ip) => self.table.longest_match_ipv6(ip).map(|(_, index)| *index),
        };

        IpSetLookup {
            snapshot: self,
            membership: index.map(|index| &self.memberships[index as usize]),
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn sets(&self) -> &[IpSetInfo] {
        &self.sets
    }

    /// Distinct `(IPv4, IPv6)` subnets.
    #[must_use]
    pub fn prefix_counts(&self) -> (usize, usize) {
        self.table.len()
    }
}

impl fmt::Debug for IpSetSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpSetSnapshot")
            .field("generation", &self.generation)
            .field("prefix_counts", &self.prefix_counts())
            .field("sets", &self.sets.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IpSetLookup<'a> {
    snapshot: &'a IpSetSnapshot,
    membership: Option<&'a Membership>,
}

impl<'a> IpSetLookup<'a> {
    /// The most specific GeoIP prefix wins, and identical prefixes go to the alphabetically first
    /// country.
    #[inline]
    #[must_use]
    pub fn country(&self) -> Option<&'a str> {
        let country = self.membership?.country?;
        Some(&self.snapshot.sets[country as usize].name)
    }

    /// The AS whose prefix is the most specific one holding the address; equal prefixes go to the
    /// alphabetically first. Group sets never answer this.
    #[inline]
    #[must_use]
    pub fn asn(&self) -> Option<&'a str> {
        let asn = self.membership?.asn?;
        Some(&self.snapshot.sets[asn as usize].name)
    }

    /// The ASN sets, groups included, that hold the most specific ASN prefix for the address.
    pub fn asn_sets(&self) -> impl Iterator<Item = &'a IpSetInfo> + use<'a> {
        let snapshot = self.snapshot;
        self.membership
            .into_iter()
            .flat_map(|m| m.asn_sets.iter())
            .map(move |&set| &snapshot.sets[set as usize])
    }

    #[inline]
    #[must_use]
    pub fn is_malicious(&self) -> bool {
        self.membership.is_some_and(|m| m.malicious)
    }

    #[inline]
    #[must_use]
    pub fn is_uptime_monitor(&self) -> bool {
        self.membership.is_some_and(|m| m.uptime_monitor)
    }

    #[inline]
    #[must_use]
    pub fn is_verified_bot(&self) -> bool {
        self.membership.is_some_and(|m| m.verified_bot)
    }

    /// Whether any `bots` set is loaded, without which no crawler can be told from an impostor.
    #[inline]
    #[must_use]
    pub const fn bots_known(&self) -> bool {
        self.snapshot.has_bots
    }

    #[must_use]
    pub fn agents(&self) -> &'a crate::agents::AgentSnapshot {
        &self.snapshot.agents
    }

    pub fn sets(&self) -> impl Iterator<Item = &'a IpSetInfo> + use<'a> {
        let snapshot = self.snapshot;
        self.membership
            .into_iter()
            .flat_map(|m| m.sets.iter())
            .map(move |&set| &snapshot.sets[set as usize])
    }

    /// Ignores case and an optional `.cidr` suffix. A name used in several categories matches any.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        let name = strip_cidr_suffix(name);
        self.sets().any(|set| set.name.eq_ignore_ascii_case(name))
    }
}

pub(crate) fn strip_cidr_suffix(name: &str) -> &str {
    const SUFFIX: &str = ".cidr";

    name.len()
        .checked_sub(SUFFIX.len())
        .filter(|&stem_len| {
            name.is_char_boundary(stem_len) && name[stem_len..].eq_ignore_ascii_case(SUFFIX)
        })
        .map_or(name, |stem_len| &name[..stem_len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipset::parse_cidr_entry;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn loaded(category: IpSetCategory, name: &str, entries: &[&str]) -> LoadedSet {
        LoadedSet {
            info: IpSetInfo {
                category,
                name: name.to_string(),
                path: PathBuf::from(format!("{name}.cidr")),
                ipv4_prefixes: 0,
                ipv6_prefixes: 0,
                invalid_lines: 0,
                in_l7: true,
            },
            networks: entries
                .iter()
                .map(|entry| parse_cidr_entry(entry).expect("valid test entry"))
                .collect::<Vec<_>>()
                .into(),
        }
    }

    fn geoip(name: &str, entries: &[&str]) -> LoadedSet {
        loaded(IpSetCategory::GeoIp, name, entries)
    }

    #[test]
    fn crawler_networks_mark_verified_bots_and_say_they_are_known() {
        let without = IpSetSnapshot::build(1, vec![geoip("US", &["66.0.0.0/8"])]);
        assert!(
            !without
                .lookup("66.249.66.1".parse().expect("ip"))
                .bots_known()
        );

        let with = IpSetSnapshot::build(
            2,
            vec![
                geoip("US", &["66.0.0.0/8"]),
                loaded(IpSetCategory::Bots, "googlebot", &["66.249.64.0/19"]),
            ],
        );
        let crawler = with.lookup("66.249.66.1".parse().expect("ip"));
        let impostor = with.lookup("66.1.2.3".parse().expect("ip"));
        assert!(crawler.bots_known() && crawler.is_verified_bot());
        assert_eq!(crawler.country(), Some("US"));
        assert!(impostor.bots_known() && !impostor.is_verified_bot());
    }

    fn malicious(name: &str, entries: &[&str]) -> LoadedSet {
        loaded(IpSetCategory::Malicious, name, entries)
    }

    fn uptime(name: &str, entries: &[&str]) -> LoadedSet {
        loaded(IpSetCategory::Uptime, name, entries)
    }

    fn asn(name: &str, entries: &[&str]) -> LoadedSet {
        loaded(IpSetCategory::Asn, name, entries)
    }

    #[test]
    fn the_longest_asn_prefix_names_the_as_and_groups_never_do() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                asn("AS100", &["198.18.0.0/15", "2001:db8::/32"]),
                asn("AS200", &["198.18.4.0/24"]),
                asn("AS300", &["198.18.4.0/24"]),
                asn("group-hosting", &["198.18.0.0/15"]),
                asn("group-only", &["203.0.113.0/24"]),
                malicious("bad", &["198.18.4.7"]),
            ],
        );
        let names = |raw: &str| -> Vec<String> {
            snapshot
                .lookup(ip(raw))
                .asn_sets()
                .map(|set| set.name.clone())
                .collect()
        };

        assert_eq!(snapshot.lookup(ip("198.18.9.9")).asn(), Some("AS100"));
        assert_eq!(names("198.18.9.9"), ["AS100", "group-hosting"]);
        assert_eq!(
            snapshot.lookup(ip("198.18.4.9")).asn(),
            Some("AS200"),
            "a more-specific announcement wins; equal prefixes go alphabetically"
        );
        assert_eq!(names("198.18.4.9"), ["AS200", "AS300"]);
        assert_eq!(
            names("198.18.4.7"),
            ["AS200", "AS300"],
            "a longer prefix of another category does not hide the ASN chain"
        );
        assert!(snapshot.lookup(ip("198.18.4.9")).contains("group-hosting"));
        assert_eq!(snapshot.lookup(ip("203.0.113.5")).asn(), None);
        assert_eq!(names("203.0.113.5"), ["group-only"]);
        assert_eq!(
            snapshot.lookup(ip("::ffff:198.18.9.9")).asn(),
            Some("AS100")
        );
        assert_eq!(snapshot.lookup(ip("2001:db8::1")).asn(), Some("AS100"));
        assert_eq!(snapshot.lookup(ip("192.0.2.1")).asn(), None);
    }

    #[test]
    fn a_name_that_is_no_as_number_is_passed_over_for_the_next_one() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                asn("AS0", &["198.18.0.0/16"]),
                asn("AS7", &["198.18.0.0/16"]),
                asn("as5.cidr", &["198.18.1.0/24"]),
                asn("AS0", &["198.18.2.0/24"]),
            ],
        );

        assert_eq!(snapshot.lookup(ip("198.18.9.9")).asn(), Some("AS7"));
        assert_eq!(snapshot.lookup(ip("198.18.1.1")).asn(), Some("as5.cidr"));
        assert_eq!(snapshot.lookup(ip("198.18.2.2")).asn(), None);
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("valid test IP")
    }

    fn set_names(snapshot: &IpSetSnapshot, raw_ip: &str) -> Vec<String> {
        snapshot
            .lookup(ip(raw_ip))
            .sets()
            .map(|set| set.name.clone())
            .collect()
    }

    #[test]
    fn empty_snapshot_matches_nothing() {
        let snapshot = IpSetSnapshot::build(1, Vec::new());

        for raw in [
            "0.0.0.0",
            "192.0.2.1",
            "255.255.255.255",
            "::",
            "2001:db8::1",
        ] {
            let result = snapshot.lookup(ip(raw));
            assert_eq!(result.country(), None);
            assert!(!result.is_malicious());
            assert!(!result.is_uptime_monitor());
            assert_eq!(result.sets().count(), 0);
        }
        assert_eq!(snapshot.prefix_counts(), (0, 0));
    }

    #[test]
    fn answers_country_malicious_and_uptime_from_one_lookup() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("PL", &["192.0.2.0/24", "2001:db8:1::/48"]),
                geoip("DE", &["198.51.100.0/24"]),
                malicious("spamhaus", &["192.0.2.128/25"]),
                uptime("betterstack", &["192.0.2.7"]),
            ],
        );

        let plain = snapshot.lookup(ip("192.0.2.1"));
        assert_eq!(plain.country(), Some("PL"));
        assert!(!plain.is_malicious());
        assert!(!plain.is_uptime_monitor());

        let bad = snapshot.lookup(ip("192.0.2.200"));
        assert_eq!(bad.country(), Some("PL"));
        assert!(bad.is_malicious());
        assert!(!bad.is_uptime_monitor());

        let monitor = snapshot.lookup(ip("192.0.2.7"));
        assert_eq!(monitor.country(), Some("PL"));
        assert!(!monitor.is_malicious());
        assert!(monitor.is_uptime_monitor());

        assert_eq!(snapshot.lookup(ip("198.51.100.9")).country(), Some("DE"));
        assert_eq!(snapshot.lookup(ip("2001:db8:1::5")).country(), Some("PL"));
        assert_eq!(snapshot.lookup(ip("203.0.113.1")).country(), None);
    }

    #[test]
    fn more_specific_prefix_in_another_set_does_not_hide_the_broader_set() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                malicious("spamhaus", &["10.0.0.0/8"]),
                malicious("tor_exit", &["10.1.0.0/16"]),
                malicious("zzz", &["10.1.2.0/24"]),
            ],
        );

        assert_eq!(
            set_names(&snapshot, "10.1.2.3"),
            ["spamhaus", "tor_exit", "zzz"]
        );
        assert_eq!(set_names(&snapshot, "10.1.9.9"), ["spamhaus", "tor_exit"]);
        assert_eq!(set_names(&snapshot, "10.9.9.9"), ["spamhaus"]);
        assert!(snapshot.lookup(ip("10.1.2.3")).contains("spamhaus"));
    }

    #[test]
    fn sibling_prefixes_do_not_inherit_from_each_other() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("AA", &["10.0.0.0/8"]),
                malicious("left", &["10.0.0.0/16"]),
                malicious("right", &["10.1.0.0/16"]),
                malicious("deep", &["10.0.0.0/32"]),
                geoip("BB", &["11.0.0.0/8"]),
            ],
        );

        assert_eq!(set_names(&snapshot, "10.0.0.0"), ["AA", "deep", "left"]);
        assert_eq!(set_names(&snapshot, "10.0.0.1"), ["AA", "left"]);
        assert_eq!(set_names(&snapshot, "10.1.0.0"), ["AA", "right"]);
        assert_eq!(set_names(&snapshot, "10.2.0.0"), ["AA"]);
        assert_eq!(set_names(&snapshot, "11.0.0.0"), ["BB"]);
    }

    #[test]
    fn narrowest_geoip_prefix_decides_the_country() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("US", &["8.0.0.0/8"]),
                geoip("DE", &["8.8.0.0/16"]),
                geoip("PL", &["8.8.8.0/24"]),
                malicious("list", &["8.8.8.8"]),
            ],
        );

        assert_eq!(snapshot.lookup(ip("8.1.1.1")).country(), Some("US"));
        assert_eq!(snapshot.lookup(ip("8.8.1.1")).country(), Some("DE"));
        assert_eq!(snapshot.lookup(ip("8.8.8.1")).country(), Some("PL"));
        assert_eq!(snapshot.lookup(ip("8.8.8.8")).country(), Some("PL"));

        let chain = snapshot.lookup(ip("8.8.8.8"));
        assert!(chain.contains("US") && chain.contains("DE") && chain.contains("PL"));
    }

    #[test]
    fn identical_prefix_in_two_countries_resolves_alphabetically_regardless_of_input_order() {
        let forward = IpSetSnapshot::build(
            1,
            vec![
                geoip("AT", &["192.0.2.0/24"]),
                geoip("ZA", &["192.0.2.0/24"]),
            ],
        );
        let reversed = IpSetSnapshot::build(
            1,
            vec![
                geoip("ZA", &["192.0.2.0/24"]),
                geoip("AT", &["192.0.2.0/24"]),
            ],
        );

        assert_eq!(forward.lookup(ip("192.0.2.1")).country(), Some("AT"));
        assert_eq!(reversed.lookup(ip("192.0.2.1")).country(), Some("AT"));
        assert_eq!(set_names(&reversed, "192.0.2.1"), ["AT", "ZA"]);
    }

    #[test]
    fn ipv4_mapped_client_address_matches_ipv4_sets() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("PL", &["192.0.2.0/24"]),
                malicious("list", &["::ffff:192.0.2.9"]),
            ],
        );

        let mapped = snapshot.lookup(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped()));
        assert_eq!(mapped.country(), Some("PL"));
        assert!(mapped.is_malicious());
    }

    #[test]
    fn ipv4_and_ipv6_entries_do_not_interfere() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("V4", &["0.0.0.0/0"]),
                geoip("V6", &["::/0"]),
                malicious("low", &["::/128", "0.0.0.0"]),
            ],
        );

        assert_eq!(snapshot.lookup(ip("192.0.2.1")).country(), Some("V4"));
        assert_eq!(snapshot.lookup(ip("2001:db8::1")).country(), Some("V6"));
        assert_eq!(set_names(&snapshot, "0.0.0.0"), ["V4", "low"]);
        assert_eq!(set_names(&snapshot, "::"), ["V6", "low"]);
    }

    #[test]
    fn extreme_addresses_and_prefix_lengths_resolve_without_panicking() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("V4", &["0.0.0.0/0", "255.255.255.255/32", "128.0.0.0/1"]),
                geoip(
                    "V6",
                    &[
                        "::/0",
                        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
                        "8000::/1",
                    ],
                ),
            ],
        );

        for raw in [
            "0.0.0.0",
            "0.0.0.1",
            "127.255.255.255",
            "128.0.0.0",
            "255.255.255.254",
            "255.255.255.255",
        ] {
            assert_eq!(snapshot.lookup(ip(raw)).country(), Some("V4"), "{raw}");
        }
        for raw in [
            "::",
            "::1",
            "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "8000::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(snapshot.lookup(ip(raw)).country(), Some("V6"), "{raw}");
        }
    }

    #[test]
    fn repeated_entries_count_once_per_set_and_shared_prefixes_once_in_the_table() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                malicious(
                    "first",
                    &[
                        "192.0.2.0/24",
                        "192.0.2.77/24",
                        "192.0.2.0/24",
                        "2001:db8::/32",
                    ],
                ),
                malicious("second", &["192.0.2.0/24"]),
            ],
        );

        let first = &snapshot.sets()[0];
        assert_eq!((first.ipv4_prefixes, first.ipv6_prefixes), (1, 1));
        let second = &snapshot.sets()[1];
        assert_eq!((second.ipv4_prefixes, second.ipv6_prefixes), (1, 0));
        assert_eq!(snapshot.prefix_counts(), (1, 1));
    }

    #[test]
    fn identical_memberships_are_interned() {
        let entries: Vec<String> = (0..=255).map(|i| format!("10.{i}.0.0/16")).collect();
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();

        let snapshot = IpSetSnapshot::build(1, vec![geoip("PL", &entries)]);

        assert_eq!(snapshot.prefix_counts(), (256, 0));
        assert_eq!(snapshot.memberships.len(), 1);
    }

    #[test]
    fn contains_ignores_case_and_cidr_suffix() {
        let snapshot = IpSetSnapshot::build(
            1,
            vec![
                geoip("PL", &["192.0.2.0/24"]),
                malicious("Tor_Exit", &["192.0.2.0/24"]),
            ],
        );
        let result = snapshot.lookup(ip("192.0.2.1"));

        for name in [
            "PL",
            "pl",
            "PL.cidr",
            "pl.CIDR",
            "tor_exit",
            "TOR_EXIT.cidr",
        ] {
            assert!(result.contains(name), "{name}");
        }
        for name in ["DE", "PL.cidr.cidr", "", ".cidr", "cidr", "ąę", "ł.cidr"] {
            assert!(!result.contains(name), "{name}");
        }
    }

    #[test]
    fn multibyte_query_ending_near_the_suffix_does_not_panic() {
        assert_eq!(strip_cidr_suffix("zażółć"), "zażółć");
        assert_eq!(strip_cidr_suffix("łłł"), "łłł");
        assert_eq!(strip_cidr_suffix("ł.cidr"), "ł");
        assert_eq!(strip_cidr_suffix(".cidr"), "");
        assert_eq!(strip_cidr_suffix("cidr"), "cidr");
    }

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        fn next_u128(&mut self) -> u128 {
            (u128::from(self.next()) << 64) | u128::from(self.next())
        }
    }

    type TestSet = (IpSetCategory, String, Vec<IpNetwork>);

    fn assert_matches_linear_scan(sets: &[TestSet], probes: &[IpAddr]) {
        let snapshot = IpSetSnapshot::build(
            7,
            sets.iter()
                .map(|(category, name, networks)| LoadedSet {
                    info: IpSetInfo {
                        category: *category,
                        name: name.clone(),
                        path: PathBuf::new(),
                        ipv4_prefixes: 0,
                        ipv6_prefixes: 0,
                        invalid_lines: 0,
                        in_l7: true,
                    },
                    networks: networks.clone().into(),
                })
                .collect(),
        );

        for &probe in probes {
            let mut expected: Vec<&str> = sets
                .iter()
                .filter(|(_, _, networks)| networks.iter().any(|n| n.contains(probe)))
                .map(|(_, name, _)| name.as_str())
                .collect();
            expected.sort_unstable();

            let mut actual: Vec<&str> = snapshot
                .lookup(probe)
                .sets()
                .map(|set| set.name.as_str())
                .collect();
            actual.sort_unstable();
            assert_eq!(actual, expected, "memberships differ for {probe}");

            // Longest prefix wins, with ties to the alphabetically first set.
            let expected_country = sets
                .iter()
                .filter(|(category, _, _)| *category == IpSetCategory::GeoIp)
                .filter_map(|(_, name, networks)| {
                    networks
                        .iter()
                        .filter(|n| n.contains(probe))
                        .map(|n| n.netmask())
                        .max()
                        .map(|len| (std::cmp::Reverse(len), name.as_str()))
                })
                .min()
                .map(|(_, name)| name);
            assert_eq!(
                snapshot.lookup(probe).country(),
                expected_country,
                "country differs for {probe}"
            );

            let in_category = |wanted| {
                sets.iter().any(|(category, _, networks)| {
                    *category == wanted && networks.iter().any(|n| n.contains(probe))
                })
            };
            assert_eq!(
                snapshot.lookup(probe).is_malicious(),
                in_category(IpSetCategory::Malicious),
                "malicious flag differs for {probe}"
            );
            assert_eq!(
                snapshot.lookup(probe).is_uptime_monitor(),
                in_category(IpSetCategory::Uptime),
                "uptime flag differs for {probe}"
            );
        }
    }

    const CATEGORIES: [IpSetCategory; 3] = [
        IpSetCategory::GeoIp,
        IpSetCategory::Malicious,
        IpSetCategory::Uptime,
    ];

    #[test]
    fn randomized_ipv4_lookups_match_a_linear_scan() {
        for seed in 1..=8u64 {
            let mut rng = XorShift(0x9E37_79B9_7F4A_7C15 ^ seed);

            // A narrow base address forces nesting, and thus long ancestor chains.
            let base = |rng: &mut XorShift| 0x0A00_0000 | (rng.next() as u32 & 0x00FF_FFFF);
            let sets: Vec<TestSet> = (0..9usize)
                .map(|index| {
                    let networks = (0..60)
                        .map(|_| {
                            let len = 8 + rng.below(25) as u8;
                            IpNetwork::new_truncate(Ipv4Addr::from(base(&mut rng)), len)
                                .expect("len <= 32")
                        })
                        .collect();
                    (CATEGORIES[index % 3], format!("set{index}"), networks)
                })
                .collect();

            let mut probes: Vec<IpAddr> = Vec::new();
            for _ in 0..1_500 {
                probes.push(IpAddr::V4(Ipv4Addr::from(base(&mut rng))));
            }
            for (_, _, networks) in &sets {
                for network in networks {
                    let IpAddr::V4(start) = network.network_address() else {
                        unreachable!("the generator only produces IPv4 networks");
                    };
                    let start = u32::from(start);
                    let last = start | u32::MAX.checked_shr(network.netmask().into()).unwrap_or(0);
                    for address in [start.wrapping_sub(1), start, last, last.wrapping_add(1)] {
                        probes.push(IpAddr::V4(Ipv4Addr::from(address)));
                    }
                }
            }

            assert_matches_linear_scan(&sets, &probes);
        }
    }

    #[test]
    fn randomized_ipv6_lookups_match_a_linear_scan() {
        for seed in 1..=8u64 {
            let mut rng = XorShift(0xD1B5_4A32_D192_ED03 ^ seed);

            let base = |rng: &mut XorShift| (0x2001_u128 << 112) | (rng.next_u128() >> 16);
            let sets: Vec<TestSet> = (0..9usize)
                .map(|index| {
                    let networks = (0..60)
                        .map(|_| {
                            let len = 16 + rng.below(113) as u8;
                            IpNetwork::new_truncate(Ipv6Addr::from(base(&mut rng)), len)
                                .expect("len <= 128")
                        })
                        .collect();
                    (CATEGORIES[index % 3], format!("set{index}"), networks)
                })
                .collect();

            let mut probes: Vec<IpAddr> = Vec::new();
            for _ in 0..1_500 {
                probes.push(IpAddr::V6(Ipv6Addr::from(base(&mut rng))));
            }
            for (_, _, networks) in &sets {
                for network in networks {
                    let IpAddr::V6(start) = network.network_address() else {
                        unreachable!("the generator only produces IPv6 networks");
                    };
                    let start = u128::from(start);
                    let last = start | u128::MAX.checked_shr(network.netmask().into()).unwrap_or(0);
                    for address in [start.wrapping_sub(1), start, last, last.wrapping_add(1)] {
                        probes.push(IpAddr::V6(Ipv6Addr::from(address)));
                    }
                }
            }

            assert_matches_linear_scan(&sets, &probes);
        }
    }
}
