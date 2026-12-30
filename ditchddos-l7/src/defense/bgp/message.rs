use super::{Family, FlowMatch, FlowRule, Route};
use crate::config::{BgpConfig, Community};
use ip_network::IpNetwork;
use std::net::{IpAddr, Ipv4Addr};
use thiserror::Error;

pub(super) const HEADER_BYTES: usize = 19;
const MAX_MESSAGE_BYTES: usize = 4096;
/// Stands in the 16-bit field for a number that needs 32 bits.
const AS_TRANS: u16 = 23456;

const TYPE_OPEN: u8 = 1;
const TYPE_UPDATE: u8 = 2;
const TYPE_NOTIFICATION: u8 = 3;
const TYPE_KEEPALIVE: u8 = 4;
const TYPE_ROUTE_REFRESH: u8 = 5;

const CAPABILITIES: u8 = 2;
const CAP_MULTIPROTOCOL: u8 = 1;
const CAP_FOUR_OCTET_AS: u8 = 65;

const TRANSITIVE: u8 = 0x40;
const OPTIONAL: u8 = 0x80;
const EXTENDED: u8 = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub asn: u32,
    pub hold_time_secs: u16,
    pub router_id: Ipv4Addr,
    pub families: Vec<Family>,
    pub four_octet_as: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Open(Open),
    /// The peer's routes, which this speaker has no use for.
    Update,
    Notification {
        code: u8,
        subcode: u8,
    },
    Keepalive,
    RouteRefresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("the header marker is not all ones")]
    Marker,
    #[error("a message of {0} bytes is out of range for its type")]
    Length(usize),
    #[error("unknown message type {0}")]
    Type(u8),
    #[error("the OPEN message is malformed")]
    Open,
    #[error("BGP version {0} is not supported")]
    Version(u8),
}

impl DecodeError {
    /// The NOTIFICATION that says so.
    pub(super) const fn notification(self) -> (u8, u8) {
        match self {
            Self::Marker => (1, 1),
            Self::Length(_) => (1, 2),
            Self::Type(_) => (1, 3),
            Self::Version(_) => (2, 1),
            Self::Open => (2, 0),
        }
    }
}

/// The first message in `bytes` and its length, or `None` while it is incomplete.
pub fn decode(bytes: &[u8]) -> Result<Option<(Message, usize)>, DecodeError> {
    let Some(header) = bytes.get(..HEADER_BYTES) else {
        return Ok(None);
    };
    if header[..16].iter().any(|byte| *byte != 0xff) {
        return Err(DecodeError::Marker);
    }
    let length = usize::from(u16::from_be_bytes([header[16], header[17]]));
    if !(HEADER_BYTES..=MAX_MESSAGE_BYTES).contains(&length) {
        return Err(DecodeError::Length(length));
    }
    let kind = header[18];
    let least = match kind {
        TYPE_OPEN => 29,
        TYPE_UPDATE | TYPE_ROUTE_REFRESH => 23,
        TYPE_NOTIFICATION => 21,
        TYPE_KEEPALIVE => HEADER_BYTES,
        other => return Err(DecodeError::Type(other)),
    };
    if length < least || (kind == TYPE_KEEPALIVE && length != HEADER_BYTES) {
        return Err(DecodeError::Length(length));
    }
    let Some(body) = bytes.get(HEADER_BYTES..length) else {
        return Ok(None);
    };
    let message = match kind {
        TYPE_OPEN => Message::Open(decode_open(body)?),
        TYPE_UPDATE => Message::Update,
        TYPE_NOTIFICATION => Message::Notification {
            code: body[0],
            subcode: body[1],
        },
        TYPE_ROUTE_REFRESH => Message::RouteRefresh,
        _ => Message::Keepalive,
    };
    Ok(Some((message, length)))
}

/// Splits a type, a length of one byte and that many bytes off the front.
fn take_field(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[kind, length], rest) = bytes.split_first_chunk::<2>()?;
    let (value, rest) = rest.split_at_checked(usize::from(length))?;
    Some((kind, value, rest))
}

fn decode_open(body: &[u8]) -> Result<Open, DecodeError> {
    let (fixed, parameters) = body.split_first_chunk::<10>().ok_or(DecodeError::Open)?;
    if fixed[0] != 4 {
        return Err(DecodeError::Version(fixed[0]));
    }
    let mut open = Open {
        asn: u32::from(u16::from_be_bytes([fixed[1], fixed[2]])),
        hold_time_secs: u16::from_be_bytes([fixed[3], fixed[4]]),
        router_id: Ipv4Addr::new(fixed[5], fixed[6], fixed[7], fixed[8]),
        families: Vec::new(),
        four_octet_as: false,
    };
    let mut parameters = parameters
        .get(..usize::from(fixed[9]))
        .ok_or(DecodeError::Open)?;
    let mut announced = false;
    while !parameters.is_empty() {
        let (kind, mut value, rest) = take_field(parameters).ok_or(DecodeError::Open)?;
        parameters = rest;
        if kind != CAPABILITIES {
            continue;
        }
        while !value.is_empty() {
            let (code, capability, rest) = take_field(value).ok_or(DecodeError::Open)?;
            value = rest;
            match (code, capability) {
                (CAP_MULTIPROTOCOL, &[afi_high, afi_low, _, safi]) => {
                    announced = true;
                    let wanted = (u16::from_be_bytes([afi_high, afi_low]), safi);
                    if let Some(family) = Family::ALL.into_iter().find(|f| f.code() == wanted)
                        && !open.families.contains(&family)
                    {
                        open.families.push(family);
                    }
                }
                (CAP_FOUR_OCTET_AS, &[a, b, c, d]) => {
                    open.asn = u32::from_be_bytes([a, b, c, d]);
                    open.four_octet_as = true;
                }
                _ => {}
            }
        }
    }
    if !announced {
        // What a peer without the multiprotocol capability speaks.
        open.families.push(Family::Ipv4);
    }
    Ok(open)
}

fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = HEADER_BYTES + body.len();
    debug_assert!(length <= MAX_MESSAGE_BYTES);
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&[0xff; 16]);
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

pub(super) fn keepalive() -> Vec<u8> {
    framed(TYPE_KEEPALIVE, &[])
}

pub(super) fn notification(code: u8, subcode: u8) -> Vec<u8> {
    framed(TYPE_NOTIFICATION, &[code, subcode])
}

pub(super) fn open(open: &Open) -> Vec<u8> {
    let mut capabilities = Vec::new();
    for family in &open.families {
        let (afi, safi) = family.code();
        let [high, low] = afi.to_be_bytes();
        capabilities.extend_from_slice(&[CAP_MULTIPROTOCOL, 4, high, low, 0, safi]);
    }
    if open.four_octet_as {
        capabilities.extend_from_slice(&[CAP_FOUR_OCTET_AS, 4]);
        capabilities.extend_from_slice(&open.asn.to_be_bytes());
    }
    let mut body = vec![4];
    body.extend_from_slice(&u16::try_from(open.asn).unwrap_or(AS_TRANS).to_be_bytes());
    body.extend_from_slice(&open.hold_time_secs.to_be_bytes());
    body.extend_from_slice(&open.router_id.octets());
    // At most four families and one number: 30 bytes.
    #[allow(clippy::cast_possible_truncation)]
    let length = capabilities.len() as u8;
    body.extend_from_slice(&[length + 2, CAPABILITIES, length]);
    body.extend_from_slice(&capabilities);
    framed(TYPE_OPEN, &body)
}

fn attribute(out: &mut Vec<u8>, flags: u8, kind: u8, value: &[u8]) {
    if let Ok(short) = u8::try_from(value.len()) {
        out.extend_from_slice(&[flags, kind, short]);
    } else {
        out.extend_from_slice(&[flags | EXTENDED, kind]);
        #[allow(clippy::cast_possible_truncation)]
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
}

/// The prefix length and only as many bytes as it needs.
fn prefix(network: &IpNetwork) -> (u8, Vec<u8>) {
    let bits = network.netmask();
    let mut octets = match network {
        IpNetwork::V4(network) => network.network_address().octets().to_vec(),
        IpNetwork::V6(network) => network.network_address().octets().to_vec(),
    };
    octets.truncate(usize::from(bits).div_ceil(8));
    (bits, octets)
}

const OP_END: u8 = 0x80;
const OP_AND: u8 = 0x40;
const OP_TWO_BYTES: u8 = 0x10;
const OP_EQUAL: u8 = 0x01;
const BITS_NOT: u8 = 0x02;
const BITS_ALL: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
/// Is a fragment, the first or the last one: any of them.
const ANY_FRAGMENT: u8 = 0x0e;

/// Components in ascending order of their type, as the RFC demands.
fn flowspec_nlri(rule: &FlowRule) -> Vec<u8> {
    let (bits, octets) = prefix(&rule.destination);
    let mut parts = vec![1, bits];
    if rule.destination.is_ipv6() {
        parts.push(0);
    }
    parts.extend_from_slice(&octets);
    let protocol = |parts: &mut Vec<u8>, number: u8| {
        parts.extend_from_slice(&[3, OP_END | OP_EQUAL, number]);
    };
    match rule.matches {
        FlowMatch::UdpFrom { port } => {
            protocol(&mut parts, 17);
            let [high, low] = port.to_be_bytes();
            parts.extend_from_slice(&[6, OP_END | OP_TWO_BYTES | OP_EQUAL, high, low]);
        }
        FlowMatch::Udp => protocol(&mut parts, 17),
        FlowMatch::Tcp => protocol(&mut parts, 6),
        FlowMatch::TcpSyn => {
            protocol(&mut parts, 6);
            parts.extend_from_slice(&[9, BITS_ALL, TCP_SYN, OP_END | OP_AND | BITS_NOT, TCP_ACK]);
        }
        FlowMatch::Icmp => protocol(&mut parts, if rule.destination.is_ipv4() { 1 } else { 58 }),
        FlowMatch::Fragment => parts.extend_from_slice(&[12, OP_END, ANY_FRAGMENT]),
        FlowMatch::Any => {}
    }
    // Always under 240 bytes, which one length byte can say.
    #[allow(clippy::cast_possible_truncation)]
    let mut nlri = vec![parts.len() as u8];
    nlri.append(&mut parts);
    nlri
}

fn unicast_nlri(network: &IpNetwork) -> Vec<u8> {
    let (bits, mut octets) = prefix(network);
    octets.insert(0, bits);
    octets
}

fn multiprotocol(family: Family, next_hop: Option<&[u8]>, nlri: &[u8]) -> Vec<u8> {
    let (afi, safi) = family.code();
    let mut value = afi.to_be_bytes().to_vec();
    value.push(safi);
    if let Some(next_hop) = next_hop {
        #[allow(clippy::cast_possible_truncation)]
        value.push(next_hop.len() as u8);
        value.extend_from_slice(next_hop);
        value.push(0);
    }
    value.extend_from_slice(nlri);
    value
}

fn update(withdrawn: &[u8], attributes: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    #[allow(clippy::cast_possible_truncation)]
    for part in [withdrawn, attributes] {
        body.extend_from_slice(&(part.len() as u16).to_be_bytes());
        body.extend_from_slice(part);
    }
    body.extend_from_slice(nlri);
    framed(TYPE_UPDATE, &body)
}

pub(super) fn announce(route: &Route, config: &BgpConfig, external: bool) -> Vec<u8> {
    let mut attributes = Vec::new();
    attribute(&mut attributes, TRANSITIVE, 1, &[0]);
    let mut path = Vec::new();
    if external {
        path.extend_from_slice(&[2, 1]);
        path.extend_from_slice(&config.local_as.to_be_bytes());
    }
    attribute(&mut attributes, TRANSITIVE, 2, &path);
    let next_hop_v4 = match route {
        Route::Blackhole(IpNetwork::V4(_)) => Some(config.blackhole_next_hop_v4()),
        Route::Serve {
            next_hop: IpAddr::V4(next_hop),
            ..
        } => Some(*next_hop),
        _ => None,
    };
    if let Some(next_hop) = next_hop_v4 {
        attribute(&mut attributes, TRANSITIVE, 3, &next_hop.octets());
    }
    if !external {
        attribute(&mut attributes, TRANSITIVE, 5, &100u32.to_be_bytes());
    }
    match route {
        Route::Blackhole(network) => {
            let (mut standard, mut large) = (Vec::new(), Vec::new());
            for community in config.communities() {
                match community {
                    Community::Standard(high, low) => {
                        standard.extend_from_slice(&high.to_be_bytes());
                        standard.extend_from_slice(&low.to_be_bytes());
                    }
                    Community::Large(a, b, c) => {
                        for part in [a, b, c] {
                            large.extend_from_slice(&part.to_be_bytes());
                        }
                    }
                }
            }
            if !standard.is_empty() {
                attribute(&mut attributes, OPTIONAL | TRANSITIVE, 8, &standard);
            }
            let nlri = unicast_nlri(network);
            let mut plain: &[u8] = &nlri;
            if network.is_ipv6() {
                let next_hop = config.blackhole_next_hop_v6().octets();
                let value = multiprotocol(Family::Ipv6, Some(&next_hop), &nlri);
                attribute(&mut attributes, OPTIONAL, 14, &value);
                plain = &[];
            }
            if !large.is_empty() {
                attribute(&mut attributes, OPTIONAL | TRANSITIVE, 32, &large);
            }
            update(&[], &attributes, plain)
        }
        Route::Serve { network, next_hop } => {
            let nlri = unicast_nlri(network);
            if let IpAddr::V6(next_hop) = next_hop {
                let value = multiprotocol(Family::Ipv6, Some(&next_hop.octets()), &nlri);
                attribute(&mut attributes, OPTIONAL, 14, &value);
                return update(&[], &attributes, &[]);
            }
            update(&[], &attributes, &nlri)
        }
        Route::Pass(rule) => {
            let value = multiprotocol(route.family(), Some(&[]), &flowspec_nlri(rule));
            attribute(&mut attributes, OPTIONAL, 14, &value);
            update(&[], &attributes, &[])
        }
        Route::Flow(rule) => {
            let value = multiprotocol(route.family(), Some(&[]), &flowspec_nlri(rule));
            attribute(&mut attributes, OPTIONAL, 14, &value);
            let mut action = vec![0x80, 0x06];
            // Informational, and only 16 bits wide.
            action.extend_from_slice(
                &u16::try_from(config.local_as)
                    .unwrap_or(AS_TRANS)
                    .to_be_bytes(),
            );
            #[allow(clippy::cast_precision_loss)]
            action.extend_from_slice(&(rule.rate_bytes as f32).to_be_bytes());
            attribute(&mut attributes, OPTIONAL | TRANSITIVE, 16, &action);
            update(&[], &attributes, &[])
        }
    }
}

pub(super) fn withdraw(route: &Route) -> Vec<u8> {
    let nlri = match route {
        Route::Blackhole(network) | Route::Serve { network, .. } => unicast_nlri(network),
        Route::Pass(rule) | Route::Flow(rule) => flowspec_nlri(rule),
    };
    if route.family() == Family::Ipv4 {
        return update(&nlri, &[], &[]);
    }
    let mut attributes = Vec::new();
    attribute(
        &mut attributes,
        OPTIONAL,
        15,
        &multiprotocol(route.family(), None, &nlri),
    );
    update(&[], &attributes, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> BgpConfig {
        serde_json::from_value(serde_json::json!({
            "local_as": 64512, "router_id": "192.0.2.2",
            "blackhole_communities": ["65535:666", "4200000000:666:0"],
            "peers": [{"address": "192.0.2.1", "remote_as": 64496}],
        }))
        .expect("config")
    }

    fn rule(destination: &str, matches: FlowMatch) -> FlowRule {
        FlowRule {
            destination: destination.parse().expect("network"),
            matches,
            rate_bytes: 0,
        }
    }

    #[test]
    fn an_open_survives_the_round_trip() {
        let sent = Open {
            asn: 4_200_000_001,
            hold_time_secs: 90,
            router_id: Ipv4Addr::new(192, 0, 2, 2),
            families: Family::ALL.to_vec(),
            four_octet_as: true,
        };
        let bytes = open(&sent);
        assert_eq!(&bytes[20..22], &AS_TRANS.to_be_bytes());
        assert_eq!(decode(&bytes), Ok(Some((Message::Open(sent), bytes.len()))));
        for cut in 0..bytes.len() {
            assert_eq!(decode(&bytes[..cut]), Ok(None), "{cut} bytes");
        }
    }

    #[test]
    fn malformed_messages_are_named() {
        let mut bytes = keepalive();
        bytes[3] = 0;
        assert_eq!(decode(&bytes), Err(DecodeError::Marker));
        let mut bytes = keepalive();
        bytes[17] = 18;
        assert_eq!(decode(&bytes), Err(DecodeError::Length(18)));
        let mut bytes = keepalive();
        bytes[18] = 9;
        assert_eq!(decode(&bytes), Err(DecodeError::Type(9)));
        // A capability that says it is longer than the parameter around it.
        let body = [4, 0xfc, 0, 0, 90, 192, 0, 2, 1, 4, 2, 2, 1, 200];
        assert_eq!(decode(&framed(TYPE_OPEN, &body)), Err(DecodeError::Open));
    }

    #[test]
    fn flowspec_rules_follow_the_rfc() {
        assert_eq!(
            flowspec_nlri(&rule("198.51.100.0/24", FlowMatch::UdpFrom { port: 123 })),
            [12, 1, 24, 198, 51, 100, 3, 0x81, 17, 6, 0x91, 0, 123],
        );
        assert_eq!(
            flowspec_nlri(&rule("198.51.100.7/32", FlowMatch::TcpSyn)),
            [
                14, 1, 32, 198, 51, 100, 7, 3, 0x81, 6, 9, 0x01, 0x02, 0xc2, 0x10
            ],
        );
        assert_eq!(
            flowspec_nlri(&rule("2001:db8::/32", FlowMatch::Fragment)),
            [10, 1, 32, 0, 0x20, 0x01, 0x0d, 0xb8, 12, 0x80, 0x0e],
        );
    }

    #[test]
    fn a_blackhole_route_carries_its_communities() {
        let route = Route::Blackhole("198.51.100.7/32".parse().expect("network"));
        let bytes = announce(&route, &config(), true);
        assert!(matches!(decode(&bytes), Ok(Some((Message::Update, n))) if n == bytes.len()));
        assert!(bytes.ends_with(&[32, 198, 51, 100, 7]));
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        assert!(has(&[0xc0, 8, 4, 0xff, 0xff, 0x02, 0x9a]), "BLACKHOLE");
        assert!(has(&[0xc0, 32, 12]), "large community");
        assert!(has(&[0x40, 3, 4, 192, 0, 2, 2]), "next hop");
        assert!(has(&[0x40, 2, 6, 2, 1, 0, 0, 0xfc, 0]), "AS path");

        let internal = announce(&route, &config(), false);
        let has = |needle: &[u8]| {
            internal
                .windows(needle.len())
                .any(|window| window == needle)
        };
        assert!(has(&[0x40, 2, 0]) && has(&[0x40, 5, 4, 0, 0, 0, 100]));
    }

    #[test]
    fn a_served_network_names_the_node_and_carries_no_blackhole() {
        let route = |network: &str, next_hop: &str| Route::Serve {
            network: network.parse().expect("network"),
            next_hop: next_hop.parse().expect("next hop"),
        };
        let has = |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        let v4 = announce(&route("203.0.113.0/24", "192.0.2.9"), &config(), true);
        assert!(v4.ends_with(&[24, 203, 0, 113]));
        assert!(has(&v4, &[0x40, 3, 4, 192, 0, 2, 9]), "next hop");
        assert!(!has(&v4, &[0xff, 0xff, 0x02, 0x9a]), "BLACKHOLE");

        let v6 = announce(&route("2001:db8:10::/48", "2001:db8::9"), &config(), true);
        let next_hop: std::net::Ipv6Addr = "2001:db8::9".parse().expect("address");
        assert!(has(&v6, &next_hop.octets()));
        assert!(has(&v6, &[48, 0x20, 0x01, 0x0d, 0xb8, 0, 0x10]));
        assert!(!has(&v6, &[0xff, 0xff, 0x02, 0x9a]));
        for (route, network) in [
            (route("203.0.113.0/24", "192.0.2.9"), "203.0.113.0/24"),
            (route("2001:db8:10::/48", "2001:db8::9"), "2001:db8:10::/48"),
        ] {
            assert_eq!(
                withdraw(&route),
                withdraw(&Route::Blackhole(network.parse().expect("network")))
            );
        }
    }
}
