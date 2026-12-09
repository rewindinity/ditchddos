use super::algebra::{range_cover_len, range_to_networks};
use ip_network::IpNetwork;
use std::net::IpAddr;

const MAX_INVALID_TEXT_CHARS: usize = 64;

/// Prefixes one uploaded or pushed IP set may expand to. A range line costs up to 254 of them, so
/// the byte caps alone would let a small file take gigabytes once expanded.
pub const MAX_SET_PREFIXES: usize = 2_000_000;

/// Prefixes one feed, and so one set file on disk, may hold. Aggregated public block lists such as
/// bitwire's run to 4 or 5 million; the XDP map takes 8 million IPv4 prefixes, and
/// [`MAX_NODE_PREFIXES`] still bounds what L7 loads in all.
pub const MAX_FEED_PREFIXES: usize = 6_000_000;

/// Prefixes all IP sets of a node may hold in the L7 table together, about 160 MB of networks and
/// trie nodes: the per-set cap alone does not bound how many sets a dataset token uploads.
pub const MAX_NODE_PREFIXES: usize = 8_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCidrLine {
    /// 1-based.
    pub line: usize,
    /// Truncated, unsanitized file content: print it with `{:?}` so it cannot forge log lines.
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedCidrList {
    pub networks: Vec<IpNetwork>,
    pub invalid_lines: usize,
    pub first_invalid: Option<InvalidCidrLine>,
    /// Set when the file expands past [`MAX_FEED_PREFIXES`]; parsing stopped there.
    pub too_many_prefixes: bool,
}

/// One IP address, CIDR subnet or dashed range (`a.b.c.d-e.f.g.h`) per line. `#` and `;` start a
/// comment anywhere on a line, as in Spamhaus DROP (`1.10.16.0/20 ; SBL256894`).
#[must_use]
pub fn parse_cidr_list(content: &str) -> ParsedCidrList {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut parsed = ParsedCidrList::default();

    for (index, line) in content.lines().enumerate() {
        let classified = classify_cidr_line(line);
        if parsed.networks.len() + classified.cost() > MAX_FEED_PREFIXES {
            parsed.too_many_prefixes = true;
            return parsed;
        }
        match classified {
            CidrLine::Blank => {}
            CidrLine::Network(network) => parsed.networks.push(network),
            CidrLine::Range(start, end) => parsed
                .networks
                .extend(range_to_networks(start, end).unwrap_or_default()),
            CidrLine::Invalid(entry) => {
                parsed.invalid_lines += 1;
                parsed.first_invalid.get_or_insert_with(|| InvalidCidrLine {
                    line: index + 1,
                    text: entry.chars().take(MAX_INVALID_TEXT_CHARS).collect(),
                });
            }
        }
    }

    parsed
}

/// Whether an uploaded list may replace a file: within [`MAX_SET_PREFIXES`] once expanded, and
/// with a valid entry unless every line is valid. Builds no networks.
#[must_use]
pub fn cidr_list_acceptable(content: &str) -> bool {
    cidr_list_prefixes(content).is_some()
}

/// The prefixes an acceptable list expands to, or `None` for one [`cidr_list_acceptable`] refuses.
#[must_use]
pub fn cidr_list_prefixes(content: &str) -> Option<usize> {
    match check_cidr_list(content, MAX_SET_PREFIXES) {
        CidrListCheck::Fits(prefixes) => Some(prefixes),
        CidrListCheck::NoValidEntries | CidrListCheck::TooManyPrefixes => None,
    }
}

/// What [`check_cidr_list`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrListCheck {
    Fits(usize),
    NoValidEntries,
    TooManyPrefixes,
}

/// [`cidr_list_prefixes`] with the limit given and the reason of a refusal.
#[must_use]
pub fn check_cidr_list(content: &str, limit: usize) -> CidrListCheck {
    let (mut prefixes, mut valid, mut invalid) = (0usize, false, false);
    for line in content.strip_prefix('\u{feff}').unwrap_or(content).lines() {
        match classify_cidr_line(line) {
            CidrLine::Blank => {}
            CidrLine::Network(_) => {
                valid = true;
                prefixes += 1;
            }
            CidrLine::Range(start, end) => {
                valid = true;
                prefixes += range_cover_len(start, end).unwrap_or(0);
            }
            CidrLine::Invalid(_) => invalid = true,
        }
        if prefixes > limit {
            return CidrListCheck::TooManyPrefixes;
        }
    }
    if valid || !invalid {
        CidrListCheck::Fits(prefixes)
    } else {
        CidrListCheck::NoValidEntries
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CidrLine<'a> {
    Blank,
    Network(IpNetwork),
    Range(IpAddr, IpAddr),
    Invalid(&'a str),
}

impl CidrLine<'_> {
    /// The prefixes this line expands to.
    pub(crate) fn cost(&self) -> usize {
        match self {
            Self::Network(_) => 1,
            Self::Range(start, end) => range_cover_len(*start, *end).unwrap_or(0),
            Self::Blank | Self::Invalid(_) => 0,
        }
    }
}

pub(crate) fn classify_cidr_line(line: &str) -> CidrLine<'_> {
    let entry = line
        .find(['#', ';'])
        .map_or(line, |comment_start| &line[..comment_start])
        .trim();
    if entry.is_empty() {
        return CidrLine::Blank;
    }
    if let Some(network) = parse_cidr_entry(entry) {
        return CidrLine::Network(network);
    }
    match parse_range_entry(entry) {
        Some((start, end)) => CidrLine::Range(start, end),
        None => CidrLine::Invalid(entry),
    }
}

/// Both ends in one family and in order. IPv4-mapped ends become IPv4, as single entries do.
#[must_use]
pub fn parse_range_entry(entry: &str) -> Option<(IpAddr, IpAddr)> {
    let (start, end) = entry.split_once('-')?;
    let start = start.trim().parse::<IpAddr>().ok()?.to_canonical();
    let end = end.trim().parse::<IpAddr>().ok()?.to_canonical();
    let ordered = match (start, end) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a <= b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a <= b,
        _ => false,
    };
    ordered.then_some((start, end))
}

/// Host bits are truncated, matching `ipset`. IPv4-mapped entries become IPv4 because lookups
/// canonicalize mapped client addresses, so an entry kept as IPv6 could never match. IPv6 may be
/// bracketed, as in URLs and logs.
#[must_use]
pub fn parse_cidr_entry(entry: &str) -> Option<IpNetwork> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (parse_address(address)?, Some(parse_prefix_len(prefix)?)),
        None => (parse_address(entry)?, None),
    };

    let (address, prefix) = match address {
        IpAddr::V4(_) => (address, prefix.unwrap_or(32)),
        IpAddr::V6(v6) => {
            let prefix = prefix.unwrap_or(128);
            match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
                _ => (address, prefix),
            }
        }
    };

    IpNetwork::new_truncate(address, prefix).ok()
}

fn parse_address(raw: &str) -> Option<IpAddr> {
    if let Some(v4) = dotted_quad(raw.as_bytes()) {
        return Some(IpAddr::V4(v4));
    }
    match raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(inner) => inner.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6),
        None => raw.parse().ok(),
    }
}

/// The plain IPv4 form that nearly every line of a large list has, read without the general
/// parser. It accepts only what `Ipv4Addr::from_str` accepts; anything else, valid or not, gets
/// `None` and goes to that parser.
fn dotted_quad(raw: &[u8]) -> Option<std::net::Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut groups = raw.split(|byte| *byte == b'.');
    for octet in &mut octets {
        let group = groups.next()?;
        if group.is_empty() || group.len() > 3 || (group.len() > 1 && group[0] == b'0') {
            return None;
        }
        let mut value = 0u16;
        for &byte in group {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u16::from(byte - b'0');
        }
        *octet = u8::try_from(value).ok()?;
    }
    if groups.next().is_some() {
        return None;
    }
    Some(std::net::Ipv4Addr::from(octets))
}

/// `u8::from_str` alone would also accept a leading `+`.
fn parse_prefix_len(raw: &str) -> Option<u8> {
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ipv4_shortcut_accepts_exactly_what_the_standard_parser_does() {
        let mut samples: Vec<String> = [
            "",
            ".",
            "1.2.3",
            "1.2.3.4.",
            ".1.2.3.4",
            "1..2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            "255.255.255.255",
            "0.0.0.0",
            "01.2.3.4",
            "1.2.3.04",
            "1.2.3.0",
            "00.1.1.1",
            "1.2.3.4 ",
            " 1.2.3.4",
            "+1.2.3.4",
            "1.2.3.-4",
            "1.2.3.4a",
            "1234.1.1.1",
            "999.1.1.1",
            "1.2.3.٣",
            "::1",
            "1.2.3.4/24",
            "0x1.2.3.4",
            "1e2.1.1.1",
        ]
        .iter()
        .map(|sample| (*sample).to_owned())
        .collect();
        for a in [
            0u16, 1, 9, 10, 99, 100, 199, 200, 249, 250, 255, 256, 300, 999,
        ] {
            samples.push(format!("{a}.{a}.0.{a}"));
            samples.push(format!("0{a}.1.1.1"));
        }
        for sample in samples {
            assert_eq!(
                dotted_quad(sample.as_bytes()),
                sample.parse::<std::net::Ipv4Addr>().ok(),
                "{sample:?}"
            );
        }
    }

    #[test]
    fn a_file_that_expands_past_the_prefix_cap_is_refused_before_it_is_built() {
        // 254 prefixes a line, so this many lines are over the cap in well under a megabyte.
        let line = "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe\n";
        let lines = MAX_FEED_PREFIXES / 254 + 1;
        let content = line.repeat(lines);
        assert!(content.len() < 2 * 1024 * 1024);

        let parsed = parse_cidr_list(&content);
        assert!(parsed.too_many_prefixes);
        assert!(parsed.networks.len() <= MAX_FEED_PREFIXES);
        assert!(!cidr_list_acceptable(&content));
        assert!(!cidr_list_acceptable(
            &line.repeat(MAX_SET_PREFIXES / 254 + 1)
        ));

        assert!(cidr_list_acceptable(&line.repeat(10)));
        assert!(cidr_list_acceptable("# only a comment\n"));
        assert!(cidr_list_acceptable("192.0.2.0/24\nnot an address\n"));
        assert!(!cidr_list_acceptable("<html>\n"));
    }

    fn network(raw: &str) -> IpNetwork {
        let (address, prefix) = raw.split_once('/').expect("test network has a prefix");
        IpNetwork::new(
            address.parse::<IpAddr>().expect("test address"),
            prefix.parse().expect("test prefix"),
        )
        .expect("test network has no host bits")
    }

    #[test]
    fn bracketed_ipv6_is_read_as_in_a_url() {
        assert_eq!(
            parse_cidr_entry("[2001:db8::1]"),
            Some(network("2001:db8::1/128"))
        );
        assert_eq!(
            parse_cidr_entry("[2001:DB8:0:0:1::]/48"),
            Some(network("2001:db8::/48"))
        );
        assert_eq!(parse_cidr_entry("[192.0.2.1]"), None);
        assert_eq!(parse_cidr_entry("[2001:db8::1"), None);
    }

    #[test]
    fn bare_addresses_become_host_routes() {
        assert_eq!(parse_cidr_entry("192.0.2.1"), Some(network("192.0.2.1/32")));
        assert_eq!(
            parse_cidr_entry("2001:db8::1"),
            Some(network("2001:db8::1/128"))
        );
    }

    #[test]
    fn subnets_parse_for_both_families_including_boundary_prefixes() {
        assert_eq!(parse_cidr_entry("10.0.0.0/8"), Some(network("10.0.0.0/8")));
        assert_eq!(
            parse_cidr_entry("2001:db8::/32"),
            Some(network("2001:db8::/32"))
        );
        assert_eq!(parse_cidr_entry("0.0.0.0/0"), Some(network("0.0.0.0/0")));
        assert_eq!(parse_cidr_entry("::/0"), Some(network("::/0")));
        assert_eq!(parse_cidr_entry("1.2.3.4/32"), Some(network("1.2.3.4/32")));
        assert_eq!(parse_cidr_entry("::1/128"), Some(network("::1/128")));
    }

    #[test]
    fn host_bits_are_truncated_to_the_network() {
        assert_eq!(
            parse_cidr_entry("192.0.2.77/24"),
            Some(network("192.0.2.0/24"))
        );
        assert_eq!(
            parse_cidr_entry("2001:db8::dead:beef/64"),
            Some(network("2001:db8::/64"))
        );
    }

    #[test]
    fn ipv4_mapped_entries_are_normalized_to_ipv4() {
        assert_eq!(
            parse_cidr_entry("::ffff:192.0.2.1"),
            Some(network("192.0.2.1/32"))
        );
        assert_eq!(
            parse_cidr_entry("::ffff:192.0.2.0/120"),
            Some(network("192.0.2.0/24"))
        );
        assert_eq!(
            parse_cidr_entry("::ffff:0:0/96"),
            Some(network("0.0.0.0/0"))
        );
    }

    #[test]
    fn ipv6_prefix_shorter_than_the_mapped_range_stays_ipv6() {
        assert_eq!(
            parse_cidr_entry("::ffff:0:0/95"),
            Some(network("::fffe:0:0/95"))
        );
    }

    #[test]
    fn malformed_entries_are_rejected() {
        for entry in [
            "",
            "/",
            "/24",
            "1.2.3.4/",
            "1.2.3.4/33",
            "2001:db8::/129",
            "1.2.3.4/-1",
            "1.2.3.4/+24",
            "1.2.3.4/ 24",
            "1.2.3.4/999",
            "1.2.3.4/24/8",
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            "010.0.0.1",
            "1.2.3.4 5.6.7.8",
            "1.2.3.4/255.255.255.0",
            "fe80::1%eth0",
            "gggg::1",
            "example.com",
            "<html>",
        ] {
            assert_eq!(parse_cidr_entry(entry), None, "accepted `{entry}`");
        }
    }

    #[test]
    fn comments_blank_lines_and_trailing_whitespace_are_ignored() {
        let parsed = parse_cidr_list(
            "# full line comment\n\
             ; Spamhaus DROP header\n\
             \n\
             \t   \n\
             1.10.16.0/20 ; SBL256894\n\
             2.56.192.0/22;SBL459831\n\
             192.0.2.1 # inline\n\
             \t198.51.100.0/24   \n",
        );

        assert_eq!(
            parsed.networks,
            vec![
                network("1.10.16.0/20"),
                network("2.56.192.0/22"),
                network("192.0.2.1/32"),
                network("198.51.100.0/24"),
            ]
        );
        assert_eq!(parsed.invalid_lines, 0);
        assert_eq!(parsed.first_invalid, None);
    }

    #[test]
    fn crlf_line_endings_and_utf8_bom_are_accepted() {
        let parsed = parse_cidr_list("\u{feff}192.0.2.0/24\r\n# note\r\n2001:db8::/32\r\n");

        assert_eq!(
            parsed.networks,
            vec![network("192.0.2.0/24"), network("2001:db8::/32")]
        );
        assert_eq!(parsed.invalid_lines, 0);
    }

    #[test]
    fn malformed_lines_are_counted_without_losing_valid_ones() {
        let parsed = parse_cidr_list("192.0.2.0/24\nnot-an-ip\n\n198.51.100.0/33\n203.0.113.1\n");

        assert_eq!(
            parsed.networks,
            vec![network("192.0.2.0/24"), network("203.0.113.1/32")]
        );
        assert_eq!(parsed.invalid_lines, 2);
        assert_eq!(
            parsed.first_invalid,
            Some(InvalidCidrLine {
                line: 2,
                text: "not-an-ip".to_string(),
            })
        );
    }

    #[test]
    fn reported_invalid_text_is_truncated_on_a_character_boundary() {
        let parsed = parse_cidr_list(&"ż".repeat(100_000));

        let first_invalid = parsed.first_invalid.expect("line is invalid");
        assert_eq!(first_invalid.text, "ż".repeat(MAX_INVALID_TEXT_CHARS));
    }

    #[test]
    fn dashed_ranges_become_their_minimal_cidr_cover() {
        let parsed = parse_cidr_list(
            "198.51.100.0-198.51.100.255\n\
             203.0.113.4 - 203.0.113.11 # spaced\n\
             2001:db8::-2001:db8::1\n\
             ::ffff:192.0.2.0-::ffff:192.0.2.1\n",
        );

        assert_eq!(
            parsed.networks,
            vec![
                network("198.51.100.0/24"),
                network("203.0.113.4/30"),
                network("203.0.113.8/30"),
                network("2001:db8::/127"),
                network("192.0.2.0/31"),
            ]
        );
        assert_eq!(parsed.invalid_lines, 0);
    }

    #[test]
    fn reversed_mixed_and_partial_ranges_are_invalid() {
        for entry in [
            "10.0.0.2-10.0.0.1",
            "10.0.0.1-::1",
            "10.0.0.1-",
            "-10.0.0.1",
            "10.0.0.0/24-10.0.1.0/24",
            "10.0.0.1-10.0.0.2-10.0.0.3",
        ] {
            assert_eq!(parse_range_entry(entry), None, "accepted `{entry}`");
            assert_eq!(parse_cidr_list(entry).invalid_lines, 1, "{entry}");
        }
    }

    #[test]
    fn empty_and_comment_only_input_yields_an_empty_list() {
        assert_eq!(parse_cidr_list(""), ParsedCidrList::default());
        assert_eq!(parse_cidr_list("# nothing\n\n"), ParsedCidrList::default());
    }
}
