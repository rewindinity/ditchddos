use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) trait Word: Copy + Ord + std::fmt::Debug {
    const BITS: u32;
    const MAX: Self;
    const ZERO: Self;
    fn checked_add_one(self) -> Option<Self>;
    fn checked_sub_one(self) -> Option<Self>;
    fn trailing_zeros(self) -> u32;
    fn diff(self, smaller: Self) -> Self;
    fn leading_zeros(self) -> u32;
    fn checked_add_pow2(self, bits: u32) -> Option<Self>;
}

macro_rules! word {
    ($t:ty) => {
        impl Word for $t {
            const BITS: u32 = <$t>::BITS;
            const MAX: Self = <$t>::MAX;
            const ZERO: Self = 0;
            fn checked_add_one(self) -> Option<Self> {
                self.checked_add(1)
            }
            fn checked_sub_one(self) -> Option<Self> {
                self.checked_sub(1)
            }
            fn trailing_zeros(self) -> u32 {
                <$t>::trailing_zeros(self)
            }
            fn diff(self, smaller: Self) -> Self {
                self - smaller
            }
            fn leading_zeros(self) -> u32 {
                <$t>::leading_zeros(self)
            }
            fn checked_add_pow2(self, bits: u32) -> Option<Self> {
                if bits >= Self::BITS {
                    return None;
                }
                self.checked_add(1 << bits)
            }
        }
    };
}

word!(u32);
word!(u128);

/// Inclusive ranges, one list per family. After [`RangeSet::normalize`] each list is sorted, with
/// overlapping and adjacent ranges merged, which makes it the canonical form of the set: the
/// semantics of `go4.org/netipx`'s `IPSet`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    normalized: bool,
}

impl RangeSet {
    #[must_use]
    pub fn new() -> Self {
        Self {
            normalized: true,
            ..Self::default()
        }
    }

    pub fn from_networks(networks: impl IntoIterator<Item = IpNetwork>) -> Self {
        let mut set = Self::new();
        for network in networks {
            set.add_network(network);
        }
        set.normalize();
        set
    }

    pub fn add_network(&mut self, network: IpNetwork) {
        match network {
            IpNetwork::V4(network) => {
                let (start, end) = v4_bounds(network);
                self.v4.push((start, end));
            }
            IpNetwork::V6(network) => {
                let (start, end) = v6_bounds(network);
                self.v6.push((start, end));
            }
        }
        self.normalized = false;
    }

    /// Returns `false` for mixed families or a reversed range.
    pub fn add_range(&mut self, start: IpAddr, end: IpAddr) -> bool {
        match (start, end) {
            (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
                self.v4.push((start.into(), end.into()));
            }
            (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
                self.v6.push((start.into(), end.into()));
            }
            _ => return false,
        }
        self.normalized = false;
        true
    }

    /// Returns how many distinct ranges were listed before merging.
    pub fn normalize(&mut self) -> usize {
        if self.normalized {
            return self.v4.len() + self.v6.len();
        }
        let distinct = merge(&mut self.v4) + merge(&mut self.v6);
        self.normalized = true;
        distinct
    }

    /// Sorts and drops repeated listings without merging, so that each listed entry can still be
    /// judged on its own. Returns how many remain, a listed range counting once per prefix of its
    /// cover, as if it had been listed as those prefixes.
    pub fn dedup_listed(&mut self) -> usize {
        if self.normalized {
            return self.v4.len() + self.v6.len();
        }
        self.v4.sort_unstable();
        self.v4.dedup();
        self.v6.sort_unstable();
        self.v6.dedup();
        cidr_count(&self.v4) + cidr_count(&self.v6)
    }

    /// How many of the prefixes as listed meet `other`, and how many lie entirely inside it, a
    /// listed range standing for the prefixes of its cover.
    #[must_use]
    pub fn listed_against(&self, other: &Self) -> (usize, usize) {
        let other = other.normalized_view();
        let (touch4, inside4) = against(&self.v4, &other.v4);
        let (touch6, inside6) = against(&self.v6, &other.v6);
        (touch4 + touch6, inside4 + inside6)
    }

    /// Returns how many of this set's ranges lost addresses.
    pub fn subtract(&mut self, other: &Self) -> usize {
        self.normalize();
        let other = other.normalized_view();
        subtract(&mut self.v4, &other.v4) + subtract(&mut self.v6, &other.v6)
    }

    pub fn remove_network(&mut self, network: IpNetwork) -> usize {
        self.subtract(&Self::from_networks([network]))
    }

    fn normalized_view(&self) -> std::borrow::Cow<'_, Self> {
        if self.normalized {
            std::borrow::Cow::Borrowed(self)
        } else {
            let mut copy = self.clone();
            copy.normalize();
            std::borrow::Cow::Owned(copy)
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn v4_ranges(&mut self) -> &[(u32, u32)] {
        self.normalize();
        &self.v4
    }

    pub fn v6_ranges(&mut self) -> &[(u128, u128)] {
        self.normalize();
        &self.v6
    }

    /// The minimal CIDR cover, IPv4 first, each family in address order.
    pub fn for_each_network(&mut self, mut each: impl FnMut(IpNetwork)) {
        self.normalize();
        for &(start, end) in &self.v4 {
            range_cidrs(start, end, |start, bits| {
                let network = Ipv4Network::new(Ipv4Addr::from(start), (32 - bits) as u8)
                    .expect("aligned prefix");
                each(IpNetwork::V4(network));
            });
        }
        for &(start, end) in &self.v6 {
            range_cidrs(start, end, |start, bits| {
                let network = Ipv6Network::new(Ipv6Addr::from(start), (128 - bits) as u8)
                    .expect("aligned prefix");
                each(IpNetwork::V6(network));
            });
        }
    }

    pub fn networks(&mut self) -> Vec<IpNetwork> {
        let mut networks = Vec::new();
        self.for_each_network(|network| networks.push(network));
        networks
    }

    /// `(IPv4, IPv6)` prefixes in the minimal cover.
    pub fn prefix_counts(&mut self) -> (usize, usize) {
        self.normalize();
        (cidr_count(&self.v4), cidr_count(&self.v6))
    }

    /// Requires a normalized set.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        debug_assert!(self.normalized);
        match ip.to_canonical() {
            IpAddr::V4(ip) => covers(&self.v4, u32::from(ip), u32::from(ip)),
            IpAddr::V6(ip) => covers(&self.v6, u128::from(ip), u128::from(ip)),
        }
    }

    /// Requires a normalized set.
    #[must_use]
    pub fn overlaps(&self, network: IpNetwork) -> bool {
        debug_assert!(self.normalized);
        match network {
            IpNetwork::V4(network) => {
                let (start, end) = v4_bounds(network);
                covers(&self.v4, start, end)
            }
            IpNetwork::V6(network) => {
                let (start, end) = v6_bounds(network);
                covers(&self.v6, start, end)
            }
        }
    }

    /// Identifies the set's content independently of how it was listed.
    pub fn digest(&mut self) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        self.normalize();
        let mut hasher = Sha256::new();
        for &(start, end) in &self.v4 {
            hasher.update(start.to_be_bytes());
            hasher.update(end.to_be_bytes());
        }
        hasher.update(b"/");
        for &(start, end) in &self.v6 {
            hasher.update(start.to_be_bytes());
            hasher.update(end.to_be_bytes());
        }
        let mut hex = String::with_capacity(64);
        for byte in hasher.finalize() {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

fn v4_bounds(network: Ipv4Network) -> (u32, u32) {
    let start = u32::from(network.network_address());
    let host = u32::MAX
        .checked_shr(u32::from(network.netmask()))
        .unwrap_or(0);
    (start, start | host)
}

fn v6_bounds(network: Ipv6Network) -> (u128, u128) {
    let start = u128::from(network.network_address());
    let host = u128::MAX
        .checked_shr(u32::from(network.netmask()))
        .unwrap_or(0);
    (start, start | host)
}

/// Whether any range intersects `[start, end]`, in a sorted disjoint list.
fn covers<T: Word>(ranges: &[(T, T)], start: T, end: T) -> bool {
    let index = ranges.partition_point(|&(_, range_end)| range_end < start);
    ranges
        .get(index)
        .is_some_and(|&(range_start, _)| range_start <= end)
}

fn against<T: Word>(ranges: &[(T, T)], other: &[(T, T)]) -> (usize, usize) {
    if other.is_empty() {
        return (0, 0);
    }
    let mut touching = 0;
    let mut inside = 0;
    for &(start, end) in ranges {
        range_cidrs(start, end, |block, bits| {
            let block_end = block
                .checked_add_pow2(bits)
                .and_then(Word::checked_sub_one)
                .unwrap_or(T::MAX);
            let index = other.partition_point(|&(_, other_end)| other_end < block);
            if let Some(&(other_start, other_end)) = other.get(index)
                && other_start <= block_end
            {
                touching += 1;
                inside += usize::from(other_start <= block && block_end <= other_end);
            }
        });
    }
    (touching, inside)
}

fn merge<T: Word>(ranges: &mut Vec<(T, T)>) -> usize {
    ranges.sort_unstable();
    ranges.dedup();
    let distinct = ranges.len();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        if let Some(last) = merged.last_mut() {
            let touches = last.1.checked_add_one().is_none_or(|next| start <= next);
            if touches {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged.shrink_to_fit();
    *ranges = merged;
    distinct
}

/// Both lists sorted and disjoint.
fn subtract<T: Word>(ranges: &mut Vec<(T, T)>, removed: &[(T, T)]) -> usize {
    if removed.is_empty() || ranges.is_empty() {
        return 0;
    }
    let mut out = Vec::with_capacity(ranges.len());
    let mut cut = 0;
    let mut next = 0;
    for &(start, end) in ranges.iter() {
        while next < removed.len() && removed[next].1 < start {
            next += 1;
        }
        let mut cursor = Some(start);
        let mut touched = false;
        let mut index = next;
        while let Some(from) = cursor {
            let Some(&(cut_start, cut_end)) = removed.get(index) else {
                break;
            };
            if cut_start > end {
                break;
            }
            touched = true;
            if cut_start > from {
                out.push((from, cut_start.checked_sub_one().expect("above from")));
            }
            cursor = cut_end.checked_add_one().filter(|after| *after <= end);
            if cut_end >= end {
                cursor = None;
                break;
            }
            index += 1;
        }
        if let Some(from) = cursor {
            out.push((from, end));
        }
        cut += usize::from(touched);
    }
    *ranges = out;
    cut
}

fn cidr_count<T: Word>(ranges: &[(T, T)]) -> usize {
    let mut total = 0;
    for &(start, end) in ranges {
        range_cidrs(start, end, |_, _| total += 1);
    }
    total
}

/// Calls `each(start, host_bits)` for the minimal aligned blocks covering `[start, end]`.
fn range_cidrs<T: Word>(mut start: T, end: T, mut each: impl FnMut(T, u32)) {
    loop {
        let align = if start == T::ZERO {
            T::BITS
        } else {
            start.trailing_zeros()
        };
        let span = end.diff(start);
        // `span + 1` addresses remain; the largest power of two not above that.
        let fits = if span == T::MAX {
            T::BITS
        } else {
            T::BITS - 1 - span.checked_add_one().expect("below MAX").leading_zeros()
        };
        let bits = align.min(fits);
        each(start, bits);
        match start.checked_add_pow2(bits) {
            Some(next) if next <= end && next > start => start = next,
            _ => return,
        }
    }
}

/// How many prefixes [`range_to_networks`] would return, counted without building them.
#[must_use]
pub fn range_cover_len(start: IpAddr, end: IpAddr) -> Option<usize> {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
            Some(cidr_count(&[(u32::from(start), u32::from(end))]))
        }
        (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
            Some(cidr_count(&[(u128::from(start), u128::from(end))]))
        }
        _ => None,
    }
}

/// The minimal CIDR cover of an inclusive range, or `None` for mixed families or a reversed range.
#[must_use]
pub fn range_to_networks(start: IpAddr, end: IpAddr) -> Option<Vec<IpNetwork>> {
    let mut set = RangeSet::new();
    set.add_range(start, end).then(|| set.networks())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(raw: &str) -> IpNetwork {
        crate::ipset::parse_cidr_entry(raw).expect("test network")
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("test address")
    }

    fn prefixes(set: &mut RangeSet) -> Vec<String> {
        set.networks().iter().map(ToString::to_string).collect()
    }

    fn ranges(set: &mut RangeSet) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = set
            .v4_ranges()
            .iter()
            .map(|&(a, b)| (Ipv4Addr::from(a).to_string(), Ipv4Addr::from(b).to_string()))
            .collect();
        out.extend(
            set.v6_ranges()
                .iter()
                .map(|&(a, b)| (Ipv6Addr::from(a).to_string(), Ipv6Addr::from(b).to_string())),
        );
        out
    }

    fn pairs(raw: &[(&str, &str)]) -> Vec<(String, String)> {
        raw.iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect()
    }

    fn remove_range(set: &mut RangeSet, start: &str, end: &str) {
        let mut removed = RangeSet::new();
        assert!(removed.add_range(ip(start), ip(end)));
        set.subtract(&removed);
    }

    #[test]
    fn range_prefixes_match_netipx() {
        let cases: [(&str, &str, &[&str]); 7] = [
            ("0.0.0.0", "255.255.255.255", &["0.0.0.0/0"]),
            ("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &["::/0"]),
            ("10.0.0.0", "10.255.255.255", &["10.0.0.0/8"]),
            ("10.0.0.0", "10.127.255.255", &["10.0.0.0/9"]),
            ("0.0.0.4", "0.0.0.11", &["0.0.0.4/30", "0.0.0.8/30"]),
            (
                "10.0.0.0",
                "11.10.255.255",
                &["10.0.0.0/8", "11.0.0.0/13", "11.8.0.0/15", "11.10.0.0/16"],
            ),
            (
                "1.2.3.5",
                "5.6.7.8",
                &[
                    "1.2.3.5/32",
                    "1.2.3.6/31",
                    "1.2.3.8/29",
                    "1.2.3.16/28",
                    "1.2.3.32/27",
                    "1.2.3.64/26",
                    "1.2.3.128/25",
                    "1.2.4.0/22",
                    "1.2.8.0/21",
                    "1.2.16.0/20",
                    "1.2.32.0/19",
                    "1.2.64.0/18",
                    "1.2.128.0/17",
                    "1.3.0.0/16",
                    "1.4.0.0/14",
                    "1.8.0.0/13",
                    "1.16.0.0/12",
                    "1.32.0.0/11",
                    "1.64.0.0/10",
                    "1.128.0.0/9",
                    "2.0.0.0/7",
                    "4.0.0.0/8",
                    "5.0.0.0/14",
                    "5.4.0.0/15",
                    "5.6.0.0/22",
                    "5.6.4.0/23",
                    "5.6.6.0/24",
                    "5.6.7.0/29",
                    "5.6.7.8/32",
                ],
            ),
        ];
        for (from, to, want) in cases {
            let got: Vec<String> = range_to_networks(ip(from), ip(to))
                .expect("valid range")
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(got, want, "{from}-{to}");
        }
    }

    #[test]
    fn single_addresses_at_the_top_of_each_family() {
        let top4 = range_to_networks(ip("255.255.255.255"), ip("255.255.255.255"));
        assert_eq!(top4, Some(vec![net("255.255.255.255/32")]));
        let top6 = ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
        assert_eq!(
            range_to_networks(top6, top6),
            Some(vec![net("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")])
        );
        assert_eq!(
            range_to_networks(ip("255.255.255.254"), ip("255.255.255.255")),
            Some(vec![net("255.255.255.254/31")])
        );
    }

    #[test]
    fn mixed_families_and_reversed_ranges_are_refused() {
        assert_eq!(range_to_networks(ip("10.0.0.1"), ip("::1")), None);
        assert_eq!(range_to_networks(ip("10.0.0.2"), ip("10.0.0.1")), None);
    }

    #[test]
    fn mix_family() {
        let mut set = RangeSet::from_networks([net("10.0.0.0/8"), net("::/0")]);
        set.remove_network(net("10.2.0.0/16"));
        assert_eq!(
            ranges(&mut set),
            pairs(&[
                ("10.0.0.0", "10.1.255.255"),
                ("10.3.0.0", "10.255.255.255"),
                ("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ])
        );
    }

    #[test]
    fn merge_adjacent() {
        let mut set = RangeSet::from_networks([net("10.0.0.0/8"), net("11.0.0.0/8")]);
        assert_eq!(ranges(&mut set), pairs(&[("10.0.0.0", "11.255.255.255")]));
        assert_eq!(prefixes(&mut set), ["10.0.0.0/7"]);
    }

    const REMOVE_32_TAIL: [&str; 23] = [
        "10.1.0.0/23",
        "10.1.2.0/31",
        "10.1.2.2/32",
        "10.1.2.4/30",
        "10.1.2.8/29",
        "10.1.2.16/28",
        "10.1.2.32/27",
        "10.1.2.64/26",
        "10.1.2.128/25",
        "10.1.3.0/24",
        "10.1.4.0/22",
        "10.1.8.0/21",
        "10.1.16.0/20",
        "10.1.32.0/19",
        "10.1.64.0/18",
        "10.1.128.0/17",
        "10.2.0.0/15",
        "10.4.0.0/14",
        "10.8.0.0/13",
        "10.16.0.0/12",
        "10.32.0.0/11",
        "10.64.0.0/10",
        "10.128.0.0/9",
    ];

    #[test]
    fn remove_32() {
        let mut set = RangeSet::from_networks([net("10.0.0.0/8")]);
        assert_eq!(set.remove_network(net("10.1.2.3/32")), 1);
        assert_eq!(
            ranges(&mut set),
            pairs(&[("10.0.0.0", "10.1.2.2"), ("10.1.2.4", "10.255.255.255")])
        );
        let mut want = vec!["10.0.0.0/16"];
        want.extend(REMOVE_32_TAIL);
        assert_eq!(prefixes(&mut set), want);
    }

    #[test]
    fn remove_32_and_first_16() {
        let mut set = RangeSet::from_networks([net("10.0.0.0/8")]);
        set.remove_network(net("10.1.2.3/32"));
        set.remove_network(net("10.0.0.0/16"));
        assert_eq!(
            ranges(&mut set),
            pairs(&[("10.1.0.0", "10.1.2.2"), ("10.1.2.4", "10.255.255.255")])
        );
        assert_eq!(prefixes(&mut set), REMOVE_32_TAIL);
    }

    #[test]
    fn duplicates_and_contained_subnets_add_nothing() {
        for (second, distinct) in [("10.0.0.0/8", 1), ("10.0.0.0/16", 2)] {
            let mut set = RangeSet::new();
            set.add_network(net("10.0.0.0/8"));
            set.add_network(net(second));
            assert_eq!(set.normalize(), distinct);
            assert_eq!(ranges(&mut set), pairs(&[("10.0.0.0", "10.255.255.255")]));
        }
        let mut set = RangeSet::from_networks([net("10.0.0.0/8"), net("10.0.0.0/8")]);
        assert_eq!(set.prefix_counts(), (1, 0));
    }

    #[test]
    fn add_remove_add() {
        let mut set = RangeSet::from_networks([net("10.0.0.0/8")]);
        set.remove_network(net("10.1.2.3/32"));
        set.add_network(net("10.1.0.0/16"));
        assert_eq!(ranges(&mut set), pairs(&[("10.0.0.0", "10.255.255.255")]));
    }

    #[test]
    fn remove_then_add() {
        let mut set = RangeSet::new();
        assert_eq!(set.remove_network(net("1.2.3.4/32")), 0);
        set.add_network(net("1.2.3.4/32"));
        assert_eq!(ranges(&mut set), pairs(&[("1.2.3.4", "1.2.3.4")]));
    }

    #[test]
    fn remove_end_on_add_start() {
        let mut set = RangeSet::new();
        set.add_range(ip("0.0.0.38"), ip("0.0.0.177"));
        remove_range(&mut set, "0.0.0.18", "0.0.0.38");
        assert_eq!(ranges(&mut set), pairs(&[("0.0.0.39", "0.0.0.177")]));
    }

    #[test]
    fn fuzz_fail_2() {
        let mut set = RangeSet::new();
        let add = |set: &mut RangeSet, a: &str, b: &str| assert!(set.add_range(ip(a), ip(b)));
        add(&mut set, "0.0.0.143", "0.0.0.185");
        add(&mut set, "0.0.0.84", "0.0.0.174");
        add(&mut set, "0.0.0.51", "0.0.0.61");
        remove_range(&mut set, "0.0.0.66", "0.0.0.146");
        add(&mut set, "0.0.0.22", "0.0.0.207");
        remove_range(&mut set, "0.0.0.198", "0.0.0.203");
        remove_range(&mut set, "0.0.0.23", "0.0.0.69");
        add(&mut set, "0.0.0.64", "0.0.0.105");
        add(&mut set, "0.0.0.151", "0.0.0.203");
        add(&mut set, "0.0.0.138", "0.0.0.160");
        remove_range(&mut set, "0.0.0.64", "0.0.0.161");
        assert_eq!(
            ranges(&mut set),
            pairs(&[("0.0.0.22", "0.0.0.22"), ("0.0.0.162", "0.0.0.207")])
        );
        assert!(set.contains(ip("0.0.0.22")));
    }

    #[test]
    fn single_ips() {
        let mut set = RangeSet::new();
        for last in 0..=4 {
            set.add_network(net(&format!("10.0.0.{last}")));
        }
        set.remove_network(net("10.0.0.4"));
        set.add_network(net("10.0.0.255"));
        assert_eq!(
            ranges(&mut set),
            pairs(&[("10.0.0.0", "10.0.0.3"), ("10.0.0.255", "10.0.0.255")])
        );
        assert_eq!(prefixes(&mut set), ["10.0.0.0/30", "10.0.0.255/32"]);
    }

    #[test]
    fn removing_everything_leaves_nothing() {
        let mut set = RangeSet::from_networks([net("0.0.0.0/0"), net("::/0")]);
        set.subtract(&RangeSet::from_networks([net("0.0.0.0/0"), net("::/0")]));
        assert!(set.is_empty());
        assert_eq!(prefixes(&mut set), Vec::<String>::new());
    }

    #[test]
    fn a_protected_address_splits_its_listed_subnet() {
        let mut set = RangeSet::from_networks([net("45.12.0.0/24")]);
        set.remove_network(net("45.12.0.77"));
        assert!(!set.contains(ip("45.12.0.77")));
        assert!(set.contains(ip("45.12.0.76")));
        assert!(set.contains(ip("45.12.0.78")));
        assert_eq!(set.prefix_counts(), (8, 0));
    }

    #[test]
    fn overlaps_finds_any_intersection() {
        let set = RangeSet::from_networks([net("10.1.0.0/16"), net("2001:db8::/32")]);
        assert!(set.overlaps(net("10.0.0.0/8")));
        assert!(set.overlaps(net("10.1.2.3")));
        assert!(!set.overlaps(net("10.2.0.0/16")));
        assert!(set.overlaps(net("2001:db8:1::/48")));
        assert!(!set.overlaps(net("2001:db9::/32")));
    }

    #[test]
    fn digest_ignores_how_the_set_was_listed() {
        let mut listed = RangeSet::from_networks([net("10.0.0.0/9"), net("10.128.0.0/9")]);
        let mut merged = RangeSet::from_networks([net("10.0.0.0/8")]);
        assert_eq!(listed.digest(), merged.digest());
        let mut other = RangeSet::from_networks([net("10.0.0.0/7")]);
        assert_ne!(listed.digest(), other.digest());
    }

    #[test]
    fn digests_stay_the_same_across_releases() {
        let mut both = RangeSet::from_networks([
            net("10.0.0.0/8"),
            net("192.0.2.7"),
            net("2001:db8::/32"),
            net("::1"),
        ]);
        assert_eq!(
            both.digest(),
            "1f1dd9cadda5b72fa8a041185488d045eab0eba691fae03544ae0152e3739e3e"
        );
        assert_eq!(
            RangeSet::new().digest(),
            "8a5edab282632443219e051e4ade2d1d5bbc671c781051bf1437897cbdfea0f1"
        );
    }

    #[test]
    fn listed_entries_are_judged_before_merging() {
        let mut listed = RangeSet::new();
        for raw in [
            "10.0.0.1",
            "10.0.0.1",
            "10.0.0.2",
            "10.0.1.0/24",
            "11.0.0.0/8",
        ] {
            listed.add_network(net(raw));
        }
        assert_eq!(listed.dedup_listed(), 4);
        let removed = RangeSet::from_networks([net("10.0.0.0/24"), net("11.1.0.0/16")]);
        assert_eq!(listed.listed_against(&removed), (3, 2));
        assert_eq!(listed.normalize(), 4);
    }

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// The netipx fuzz test: random adds and removes over `0.0.0.0/24` against a bitmap.
    #[test]
    fn random_adds_and_removes_match_a_bitmap() {
        let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
        for _ in 0..5000 {
            let mut set = RangeSet::new();
            let mut want = [false; 256];
            for _ in 0..2 + rng.next() % 10 {
                let (mut a, mut b) = ((rng.next() % 256) as u8, (rng.next() % 256) as u8);
                if b < a {
                    std::mem::swap(&mut a, &mut b);
                }
                let (start, end) = (Ipv4Addr::new(0, 0, 0, a), Ipv4Addr::new(0, 0, 0, b));
                let add = rng.next().is_multiple_of(2);
                if add {
                    set.add_range(start.into(), end.into());
                } else {
                    let mut removed = RangeSet::new();
                    removed.add_range(start.into(), end.into());
                    set.subtract(&removed);
                }
                for cell in &mut want[usize::from(a)..=usize::from(b)] {
                    *cell = add;
                }
            }
            set.normalize();
            for (last, wanted) in want.iter().enumerate() {
                let probe = IpAddr::V4(Ipv4Addr::new(0, 0, 0, last as u8));
                assert_eq!(set.contains(probe), *wanted, "{probe}");
            }
            let mut covered = [false; 256];
            for network in set.networks() {
                let IpNetwork::V4(network) = network else {
                    unreachable!("IPv4 only");
                };
                let (start, end) = v4_bounds(network);
                for cell in start..=end {
                    covered[cell as usize] = true;
                }
            }
            assert_eq!(covered, want);
        }
    }

    /// Each set bit of a 16-bit pattern is one address; the ranges must be its runs of ones.
    #[test]
    fn ranges_match_the_runs_of_every_16_bit_pattern() {
        for pattern in 0..=u16::MAX {
            let mut set = RangeSet::new();
            for bit in 0..16u32 {
                if pattern & (1 << bit) != 0 {
                    set.add_network(net(&format!("0.0.0.{bit}")));
                }
            }
            let mut want = Vec::new();
            let mut bit = 0u32;
            while bit < 16 {
                if pattern & (1 << bit) == 0 {
                    bit += 1;
                    continue;
                }
                let start = bit;
                while bit < 16 && pattern & (1 << bit) != 0 {
                    bit += 1;
                }
                want.push((start, bit - 1));
            }
            assert_eq!(set.v4_ranges(), want.as_slice(), "{pattern:#06x}");
        }
    }
}
