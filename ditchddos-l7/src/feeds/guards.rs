use super::presets::ResolvedSource;
use super::state::Removed;
use crate::config::FeedFormat;
use crate::ipset::{CidrLine, RangeSet, classify_cidr_line, parse_cidr_entry, range_to_networks};
use ip_network::IpNetwork;
use std::sync::LazyLock;

const MAX_SAMPLE_CHARS: usize = 64;

/// Addresses that never belong in a drop list: unspecified, loopback, private, shared, link-local,
/// multicast, reserved and documentation ranges, for both families.
static NON_GLOBAL: LazyLock<RangeSet> = LazyLock::new(|| {
    RangeSet::from_networks(
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "64:ff9b:1::/48",
            "100::/64",
            "2001:db8::/32",
            "3fff::/20",
            "fc00::/7",
            "fe80::/10",
            "fec0::/10",
            "ff00::/8",
        ]
        .into_iter()
        .map(|raw| parse_cidr_entry(raw).expect("static network")),
    )
});

/// Whether an address can belong to anyone on the internet, which no private or reserved one does.
#[must_use]
pub fn is_global(ip: std::net::IpAddr) -> bool {
    !NON_GLOBAL.contains(ip.to_canonical())
}

/// Turns a streamed list into ranges, dropping prefixes broader than the source allows.
#[derive(Debug)]
pub struct ListParser {
    format: FeedFormat,
    min_v4: u8,
    min_v6: u8,
    pub set: RangeSet,
    pub too_broad: u64,
    pub invalid_lines: u64,
    pub first_invalid: Option<String>,
}

impl ListParser {
    #[must_use]
    pub fn new(source: &ResolvedSource) -> Self {
        Self::with_format(source.format, source.min_prefix_v4, source.min_prefix_v6)
    }

    #[must_use]
    pub fn with_format(format: FeedFormat, min_v4: u8, min_v6: u8) -> Self {
        Self {
            format,
            min_v4,
            min_v6,
            set: RangeSet::new(),
            too_broad: 0,
            invalid_lines: 0,
            first_invalid: None,
        }
    }

    /// Of a list that is not one line per entry.
    pub fn entry(&mut self, raw: &str) {
        match classify_cidr_line(raw) {
            CidrLine::Blank => {}
            CidrLine::Network(network) => self.add(network),
            CidrLine::Range(start, end) => self.add_range(start, end),
            CidrLine::Invalid(entry) => self.invalid(entry),
        }
    }

    /// Stored as the runs of its cover that clear the prefix floor, usually one range, rather
    /// than the up to 254 prefixes of the cover.
    pub fn add_range(&mut self, start: std::net::IpAddr, end: std::net::IpAddr) {
        let floor = if start.is_ipv4() {
            self.min_v4
        } else {
            self.min_v6
        };
        let mut run: Option<(std::net::IpAddr, std::net::IpAddr)> = None;
        for network in range_to_networks(start, end).unwrap_or_default() {
            if network.netmask() < floor {
                self.too_broad += 1;
                if let Some((first, last)) = run.take() {
                    self.set.add_range(first, last);
                }
                continue;
            }
            let last = match network {
                IpNetwork::V4(network) => std::net::IpAddr::V4(network.broadcast_address()),
                IpNetwork::V6(network) => std::net::IpAddr::V6(network.last_address()),
            };
            run = Some((
                run.map_or(network.network_address(), |(first, _)| first),
                last,
            ));
        }
        if let Some((first, last)) = run {
            self.set.add_range(first, last);
        }
    }

    pub fn line(&mut self, raw: &[u8]) {
        let text = String::from_utf8_lossy(raw);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        match self.format {
            FeedFormat::Plain | FeedFormat::Csv | FeedFormat::Archive => self.entry(text),
            FeedFormat::Columns => {
                let data = text.split('#').next().unwrap_or_default().trim();
                if data.is_empty() {
                    return;
                }
                let found = data
                    .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|'))
                    .map(|field| field.trim_matches(|c| c == '"' || c == '\''))
                    .find_map(parse_cidr_entry);
                match found {
                    Some(network) => self.add(network),
                    // A CSV header such as `dest_ip,dest_port` names columns and lists nothing.
                    None if !data.bytes().any(|byte| byte.is_ascii_digit()) => {}
                    None => self.invalid(data),
                }
            }
            // Keys, numbers and dates are structure, so a line without a network is not invalid.
            FeedFormat::Json => {
                for quoted in text.split('"').skip(1).step_by(2) {
                    if let Some(network) = parse_cidr_entry(quoted) {
                        self.add(network);
                    }
                }
            }
        }
    }

    pub fn add(&mut self, network: IpNetwork) {
        let floor = if network.is_ipv4() {
            self.min_v4
        } else {
            self.min_v6
        };
        if network.netmask() < floor {
            self.too_broad += 1;
        } else {
            self.set.add_network(network);
        }
    }

    pub fn invalid(&mut self, entry: &str) {
        self.invalid_lines += 1;
        self.first_invalid
            .get_or_insert_with(|| entry.chars().take(MAX_SAMPLE_CHARS).collect());
    }
}

#[derive(Debug)]
pub struct Guarded {
    pub set: RangeSet,
    /// Distinct listed entries that kept at least one address.
    pub entries: u64,
    pub prefixes_v4: u64,
    pub prefixes_v6: u64,
    pub removed: Removed,
    pub digest: String,
}

/// `protected` is `Some` for lists that drop: those also lose non-global addresses. Subtracting
/// rather than skipping means a protected address inside a listed `/24` splits it and stays
/// reachable, and no longer prefix of the list can outrank a whitelist in a trie lookup.
#[must_use]
pub fn apply(parsed: ListParser, protected: Option<&RangeSet>) -> Guarded {
    let mut removed = Removed {
        too_broad: parsed.too_broad,
        ..Removed::default()
    };
    let mut set = parsed.set;
    let listed = set.dedup_listed() as u64;
    let mut gone = 0;
    if let Some(protected) = protected {
        let (bogons, _) = set.listed_against(&NON_GLOBAL);
        let (protected_hits, _) = set.listed_against(protected);
        let mut union = protected.clone();
        for network in NON_GLOBAL.clone().networks() {
            union.add_network(network);
        }
        union.normalize();
        let (_, inside) = set.listed_against(&union);
        removed.bogons = bogons as u64;
        removed.protected = protected_hits as u64;
        gone = inside as u64;
        set.subtract(&union);
    } else {
        set.normalize();
    }
    let (prefixes_v4, prefixes_v6) = set.prefix_counts();
    let digest = set.digest();
    Guarded {
        entries: listed - gone,
        prefixes_v4: prefixes_v4 as u64,
        prefixes_v6: prefixes_v6 as u64,
        removed,
        digest,
        set,
    }
}

/// An uploaded list in another format, rewritten in the `.cidr` grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedList {
    pub text: String,
    pub entries: u64,
    pub invalid_lines: u64,
    pub first_invalid: Option<String>,
    pub too_broad: u64,
}

/// `json` takes every quoted address; any other format reads each line as `.cidr` first and then as
/// a table, so that plain lists, ranges, CSV and `host address` lines all work. Prefixes broader
/// than a /8 or a /16 are left out, as in feeds.
#[must_use]
pub fn normalize_ip_upload(bytes: &[u8], json: bool) -> NormalizedList {
    let format = if json {
        FeedFormat::Json
    } else {
        FeedFormat::Columns
    };
    let mut parser = ListParser::with_format(format, 8, 16);
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        if json {
            parser.line(line.as_bytes());
            continue;
        }
        let data = line.trim().trim_start_matches('\u{feff}');
        match classify_cidr_line(data) {
            CidrLine::Blank => {}
            CidrLine::Network(network) => parser.add(network),
            CidrLine::Range(start, end) => parser.add_range(start, end),
            CidrLine::Invalid(_) => parser.line(data.as_bytes()),
        }
    }
    let (invalid_lines, first_invalid, too_broad) = (
        parser.invalid_lines,
        parser.first_invalid.clone(),
        parser.too_broad,
    );
    let mut guarded = apply(parser, None);
    let mut out = String::new();
    guarded.set.for_each_network(|network| {
        out.push_str(&network.to_string());
        out.push('\n');
    });
    NormalizedList {
        text: out,
        entries: guarded.entries,
        invalid_lines,
        first_invalid,
        too_broad,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FeedCategory, FeedSourceConfig};

    #[test]
    fn a_range_line_is_stored_as_ranges_not_as_its_cover() {
        let mut parser = ListParser::with_format(FeedFormat::Plain, 8, 16);
        parser.entry("2a00:1::1-2a00:1:ffff:ffff:ffff:ffff:ffff:fffe");
        parser.entry("10.0.0.0-12.255.255.255");
        assert_eq!(parser.too_broad, 1, "10.0.0.0/7 is under the /8 floor");
        assert_eq!(parser.set.v6_ranges().len(), 1);
        assert_eq!(parser.set.v4_ranges().len(), 1, "only 12.0.0.0/8 is kept");
        let guarded = apply(parser, None);
        assert_eq!(guarded.prefixes_v6, 190);
        assert_eq!(guarded.prefixes_v4, 1);
    }

    #[test]
    fn uploads_in_any_format_become_cidr_lines() {
        let csv = normalize_ip_upload(
            b"dest_ip,dest_port\n203.0.113.7,8080\n\"2001:db8::1\",443\n198.51.100.0-198.51.100.3\n10.0.0.0/4\nnope 1\n",
            false,
        );
        assert_eq!(
            csv.text,
            "198.51.100.0/30\n203.0.113.7/32\n2001:db8::1/128\n"
        );
        assert_eq!((csv.entries, csv.too_broad, csv.invalid_lines), (3, 1, 1));
        let json = normalize_ip_upload(br#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}"#, true);
        assert_eq!(json.text, "192.0.2.0/24\n");
    }

    fn parser(format: FeedFormat) -> ListParser {
        let source = FeedSourceConfig {
            url: Some("https://lists.example/x".into()),
            category: Some(FeedCategory::Malicious),
            format: Some(format),
            preset: None,
            ..FeedSourceConfig::from_preset("x", "x")
        };
        ListParser::new(&super::super::presets::resolve(&source).expect("source"))
    }

    fn feed(parser: &mut ListParser, text: &str) {
        for line in text.lines() {
            parser.line(line.as_bytes());
        }
    }

    fn listed(guarded: &mut Guarded) -> Vec<String> {
        guarded
            .set
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn columns_take_the_first_field_that_is_an_address() {
        let mut parser = parser(FeedFormat::Columns);
        feed(
            &mut parser,
            "wk1.hetrixtools.com 52.207.41.187\n\
             # comment\n\
             \n\
             host-a 2a01:4f8::1 extra\n\
             45.1.2.3\n\
             only-a-name\n",
        );
        let mut guarded = apply(parser, None);
        assert_eq!(
            listed(&mut guarded),
            ["45.1.2.3/32", "52.207.41.187/32", "2a01:4f8::1/128"]
        );
        assert_eq!(guarded.entries, 3);
    }

    #[test]
    fn columns_read_csv_lists_and_skip_their_header() {
        let mut parser = parser(FeedFormat::Columns);
        feed(
            &mut parser,
            "dest_ip,dest_port,metadata_comment\n\
             1.0.171.213,8080,\"PROXY_ALL_openproxy_list.csv, other.csv\"\n\
             \"2620:7:6003::141\";443\n\
             204.8.96.141|9001\n\
             not-an-address-42,1\n",
        );
        assert_eq!(
            (parser.invalid_lines, parser.first_invalid.clone()),
            (1, Some("not-an-address-42,1".into()))
        );
        let mut guarded = apply(parser, None);
        assert_eq!(
            listed(&mut guarded),
            ["1.0.171.213/32", "204.8.96.141/32", "2620:7:6003::141/128"]
        );
    }

    #[test]
    fn broad_prefixes_are_dropped_and_counted() {
        let mut parser = parser(FeedFormat::Plain);
        feed(
            &mut parser,
            "0.0.0.0/0\n45.0.0.0/7\n45.0.0.0/8\n::/0\n2a01::/15\n2a01::/16\n",
        );
        let mut guarded = apply(parser, None);
        assert_eq!(listed(&mut guarded), ["45.0.0.0/8", "2a01::/16"]);
        assert_eq!(guarded.removed.too_broad, 4);
    }

    #[test]
    fn drop_lists_lose_non_global_and_protected_addresses() {
        let mut parser = parser(FeedFormat::Plain);
        feed(
            &mut parser,
            "0.0.0.2\n10.1.2.3\n127.0.0.1\n192.168.1.0/24\n224.0.0.1\n\
             45.12.0.0/24\n46.1.1.1\nfe80::1\n2001:db8::5\n2a01:4f8::/32\n",
        );
        let protected = RangeSet::from_networks([
            parse_cidr_entry("45.12.0.77").expect("monitor"),
            parse_cidr_entry("46.1.1.1").expect("node"),
        ]);
        let mut guarded = apply(parser, Some(&protected));
        assert!(!guarded.set.contains("45.12.0.77".parse().expect("ip")));
        assert!(guarded.set.contains("45.12.0.76".parse().expect("ip")));
        assert!(!guarded.set.contains("10.1.2.3".parse().expect("ip")));
        assert_eq!(guarded.removed.bogons, 7);
        assert_eq!(guarded.removed.protected, 2);
        assert_eq!(
            guarded.entries, 2,
            "the /24 and the IPv6 /32 keep addresses"
        );
        assert_eq!((guarded.prefixes_v4, guarded.prefixes_v6), (8, 1));
        assert!(listed(&mut guarded).contains(&"45.12.0.78/31".to_string()));
    }

    #[test]
    fn allow_lists_keep_what_they_list() {
        let mut parser = parser(FeedFormat::Plain);
        feed(&mut parser, "10.1.2.3\n45.1.1.1\n");
        let guarded = apply(parser, None);
        assert_eq!(guarded.entries, 2);
        assert_eq!(guarded.removed, Removed::default());
    }

    #[test]
    fn garbage_lines_are_counted_with_a_sample() {
        let mut parser = parser(FeedFormat::Plain);
        feed(&mut parser, "<html>\n<body>502 Bad Gateway</body>\n");
        assert_eq!(parser.invalid_lines, 2);
        assert_eq!(parser.first_invalid.as_deref(), Some("<html>"));
        assert_eq!(apply(parser, None).entries, 0);
    }

    #[test]
    fn the_digest_ignores_listing_order_and_duplicates() {
        let mut first = parser(FeedFormat::Plain);
        feed(&mut first, "45.1.1.1\n45.1.1.0\n45.1.1.1\n");
        let mut second = parser(FeedFormat::Plain);
        feed(&mut second, "45.1.1.0/31\n");
        assert_eq!(apply(first, None).digest, apply(second, None).digest);
    }
}
