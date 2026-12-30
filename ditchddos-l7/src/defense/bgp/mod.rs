//! A BGP speaker that only announces: blackhole routes (RFC 7999) and FlowSpec rules (RFC 8955 and
//! 8956) to a local routing daemon or the provider's router. What the peer sends is not used.
//!
//! A session that ends takes its routes with it, so a node that dies leaves nothing blocked.

pub(crate) mod message;
mod session;

pub use message::{DecodeError, Message, Open, decode};
pub use session::{BgpSpeaker, PeerState, PeerStatus};

use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::fmt;

/// What a FlowSpec rule matches besides its destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowMatch {
    /// UDP from one source port, as a reflector answers.
    UdpFrom {
        port: u16,
    },
    Udp,
    TcpSyn,
    Tcp,
    Icmp,
    Fragment,
    Any,
}

impl fmt::Display for FlowMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UdpFrom { port } => write!(f, "UDP from port {port}"),
            Self::Udp => f.write_str("UDP"),
            Self::TcpSyn => f.write_str("TCP SYN"),
            Self::Tcp => f.write_str("TCP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Fragment => f.write_str("fragments"),
            Self::Any => f.write_str("everything"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlowRule {
    pub destination: IpNetwork,
    pub matches: FlowMatch,
    /// Bytes a second that still pass. `0` drops all.
    pub rate_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Blackhole(IpNetwork),
    /// Brings the traffic for a network to this node, for as long as it works.
    Serve {
        network: IpNetwork,
        next_hop: std::net::IpAddr,
    },
    /// Lets a narrower destination through ahead of a rule for the network around it: routers apply
    /// the rule with the most specific destination first and stop there (RFC 8955, 5.1 and 7.3).
    /// Ordered before `Flow`, so that it is announced first and withdrawn last.
    Pass(FlowRule),
    Flow(FlowRule),
}

/// The address families of the routes above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ipv4,
    Ipv6,
    FlowspecV4,
    FlowspecV6,
}

impl Family {
    pub const ALL: [Self; 4] = [Self::Ipv4, Self::Ipv6, Self::FlowspecV4, Self::FlowspecV6];

    /// AFI and SAFI.
    #[must_use]
    pub const fn code(self) -> (u16, u8) {
        match self {
            Self::Ipv4 => (1, 1),
            Self::Ipv6 => (2, 1),
            Self::FlowspecV4 => (1, 133),
            Self::FlowspecV6 => (2, 133),
        }
    }
}

impl Route {
    #[must_use]
    pub const fn family(&self) -> Family {
        match self {
            Self::Serve {
                network: IpNetwork::V4(_),
                ..
            }
            | Self::Blackhole(IpNetwork::V4(_)) => Family::Ipv4,
            Self::Serve {
                network: IpNetwork::V6(_),
                ..
            }
            | Self::Blackhole(IpNetwork::V6(_)) => Family::Ipv6,
            Self::Pass(rule) | Self::Flow(rule) => match rule.destination {
                IpNetwork::V4(_) => Family::FlowspecV4,
                IpNetwork::V6(_) => Family::FlowspecV6,
            },
        }
    }
}
