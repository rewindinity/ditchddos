//! Writes the PROXY protocol header that names the client to a backend.

use crate::config::StreamProtocol;
use std::net::{IpAddr, SocketAddr};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Both ends in one family, as the header wants: IPv6 when either is.
fn paired(client: SocketAddr, local: SocketAddr) -> (IpAddr, IpAddr) {
    match (client.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(client), IpAddr::V4(local)) => (client.into(), local.into()),
        (client, local) => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
                v6 => v6,
            };
            (v6(client), v6(local))
        }
    }
}

pub(super) fn v1(client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let (source, destination) = paired(client, local);
    let family = if source.is_ipv4() { "TCP4" } else { "TCP6" };
    format!(
        "PROXY {family} {source} {destination} {} {}\r\n",
        client.port(),
        local.port()
    )
    .into_bytes()
}

pub(super) fn v2(client: SocketAddr, local: SocketAddr, protocol: StreamProtocol) -> Vec<u8> {
    let transport = match protocol {
        StreamProtocol::Tcp => 1,
        StreamProtocol::Udp => 2,
    };
    let mut header = V2_SIGNATURE.to_vec();
    header.push(0x21);
    match paired(client, local) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            header.extend([0x10 | transport, 0, 12]);
            header.extend(source.octets());
            header.extend(destination.octets());
        }
        (source, destination) => {
            header.extend([0x20 | transport, 0, 36]);
            for ip in [source, destination] {
                if let IpAddr::V6(ip) = ip {
                    header.extend(ip.octets());
                }
            }
        }
    }
    header.extend(client.port().to_be_bytes());
    header.extend(local.port().to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(raw: &str) -> SocketAddr {
        raw.parse().expect("address")
    }

    #[test]
    fn headers_name_both_ends() {
        let (client, local) = (address("203.0.113.7:4000"), address("192.0.2.1:22"));
        assert_eq!(
            v1(client, local),
            b"PROXY TCP4 203.0.113.7 192.0.2.1 4000 22\r\n"
        );
        let mut expected = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
        expected.extend([203, 0, 113, 7, 192, 0, 2, 1, 0x0f, 0xa0, 0, 22]);
        assert_eq!(v2(client, local, StreamProtocol::Tcp), expected);
        expected[13] = 0x12;
        assert_eq!(v2(client, local, StreamProtocol::Udp), expected);
    }

    #[test]
    fn a_dual_stack_socket_still_names_ipv4_clients_as_ipv4() {
        let mapped = v1(
            address("[::ffff:203.0.113.7]:1"),
            address("[::ffff:192.0.2.1]:2"),
        );
        assert_eq!(mapped, b"PROXY TCP4 203.0.113.7 192.0.2.1 1 2\r\n");
        let v6 = v2(
            address("[2001:db8::7]:1"),
            address("[2001:db8::1]:2"),
            StreamProtocol::Tcp,
        );
        assert_eq!(v6.len(), 16 + 36);
        assert_eq!(&v6[12..16], &[0x21, 0x21, 0, 36]);
    }
}
