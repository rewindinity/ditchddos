//! Crafted packets through the live XDP program and its live maps, with `BPF_PROG_TEST_RUN`.
//! Nothing leaves the host, but the counters, buckets and auto-bans of the test sources move.

use super::XdpError;
use super::maps::{DROP_SLOTS, PASSED_SLOTS};
use super::sys::{self, Map};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;

pub const PROGRAM_PIN: &str = "prog_xdp_filter";
const SCRATCH_PIN: &str = "xdp_capture_scratch";
/// TEST-NET-1, so that a ban the test causes can never hit a real client.
const SOURCE_NET: [u8; 3] = [192, 0, 2];
const DESTINATION: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const FLOOD: u32 = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseResult {
    pub name: String,
    pub description: String,
    pub packets: u32,
    /// `drop`, `pass`, `tx`, `redirect` or `aborted`, for the last packet.
    pub verdict: String,
    /// The counter the last packet went to, such as `synflood` or `firewall`.
    pub counter: String,
}

/// The ports the protocol cases aim at; a case without one is left out.
#[derive(Debug, Clone, Copy, Default)]
pub struct Targets {
    pub closed_tcp_port: Option<u16>,
    pub wireguard_port: Option<u16>,
    pub dns_port: Option<u16>,
}

struct Case {
    name: &'static str,
    description: String,
    frame: Vec<u8>,
    repeat: u32,
}

fn ipv4(source: u8, protocol: u8, fragment: u16, l4: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00]);
    let total = u16::try_from(20 + l4.len()).unwrap_or(u16::MAX);
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&total.to_be_bytes());
    header[6..8].copy_from_slice(&fragment.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..15].copy_from_slice(&SOURCE_NET);
    header[15] = source;
    header[16..20].copy_from_slice(&DESTINATION.octets());
    let sum = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum::<u32>();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(0);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(l4);
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

/// A TCP segment; a SYN carries the options a Linux client sends.
fn tcp(source: u8, port: u16, flags: u8) -> Vec<u8> {
    let options: &[u8] = if flags == 0x02 {
        &[
            2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ]
    } else {
        &[]
    };
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&(40_000 + u16::from(source)).to_be_bytes());
    segment[2..4].copy_from_slice(&port.to_be_bytes());
    segment[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    if flags & 0x10 != 0 {
        segment[8..12].copy_from_slice(&0x0abc_def0u32.to_be_bytes());
    }
    segment[12] = u8::try_from((20 + options.len()) / 4 * 16).unwrap_or(0x50);
    segment[13] = flags;
    segment[14..16].copy_from_slice(&64_240u16.to_be_bytes());
    segment.extend_from_slice(options);
    ipv4(source, 6, 0x4000, &segment)
}

fn udp(source: u8, from: u16, to: u16, payload: &[u8], fragment: u16) -> Vec<u8> {
    let mut datagram = vec![0u8; 8];
    datagram[0..2].copy_from_slice(&from.to_be_bytes());
    datagram[2..4].copy_from_slice(&to.to_be_bytes());
    let length = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    datagram[4..6].copy_from_slice(&length.to_be_bytes());
    datagram.extend_from_slice(payload);
    ipv4(source, 17, fragment, &datagram)
}

fn icmp_echo(source: u8) -> Vec<u8> {
    let mut message = vec![8, 0, 0, 0, 0, 1, 0, 1];
    message.extend_from_slice(&[0x61; 56]);
    ipv4(source, 1, 0x4000, &message)
}

fn cases(targets: Targets) -> Vec<Case> {
    let mut list = vec![
        Case {
            name: "syn_flood",
            description: format!("{FLOOD} SYNs from one source to port 443"),
            frame: tcp(201, 443, 0x02),
            repeat: FLOOD,
        },
        Case {
            name: "ack_flood",
            description: format!("{FLOOD} ACKs of no connection to port 443"),
            frame: tcp(202, 443, 0x10),
            repeat: FLOOD,
        },
        Case {
            name: "rst_flood",
            description: format!("{FLOOD} RSTs to port 443"),
            frame: tcp(203, 443, 0x04),
            repeat: FLOOD,
        },
        Case {
            name: "xmas",
            description: "A segment with FIN, PSH and URG".to_string(),
            frame: tcp(204, 443, 0x29),
            repeat: 1,
        },
        Case {
            name: "dns_amplification",
            description: format!("{FLOOD} large UDP replies from port 53"),
            frame: udp(205, 53, 40_000, &[0x41; 1200], 0x4000),
            repeat: FLOOD,
        },
        Case {
            name: "memcached_amplification",
            description: "Large UDP replies from port 11211".to_string(),
            frame: udp(206, 11_211, 40_001, &[0x42; 1200], 0x4000),
            repeat: 100,
        },
        Case {
            name: "fragment",
            description: "The first fragment of a UDP datagram".to_string(),
            frame: udp(207, 40_002, 443, &[0x43; 64], 0x2000),
            repeat: 1,
        },
        Case {
            name: "icmp_flood",
            description: format!("{FLOOD} echo requests"),
            frame: icmp_echo(208),
            repeat: FLOOD,
        },
    ];
    if let Some(port) = targets.closed_tcp_port {
        list.push(Case {
            name: "closed_port",
            description: format!("A SYN to port {port}, which the host firewall keeps closed"),
            frame: tcp(209, port, 0x02),
            repeat: 1,
        });
    }
    if let Some(port) = targets.wireguard_port {
        list.push(Case {
            name: "wireguard_malformed",
            description: format!("A datagram to WireGuard port {port} in no WireGuard shape"),
            frame: udp(210, 40_003, port, &[0x09; 10], 0x4000),
            repeat: 1,
        });
    }
    if let Some(port) = targets.dns_port {
        let mut response = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        response.extend_from_slice(&[0x44; 200]);
        list.push(Case {
            name: "dns_reflected_response",
            description: format!("A DNS response sent to the server's port {port}"),
            frame: udp(211, 53, port, &response, 0x4000),
            repeat: 1,
        });
    }
    list
}

fn verdict_name(verdict: u32) -> &'static str {
    match verdict {
        0 => "aborted",
        1 => "drop",
        2 => "pass",
        3 => "tx",
        4 => "redirect",
        _ => "unknown",
    }
}

fn counter_name(slot: u32) -> String {
    PASSED_SLOTS
        .iter()
        .find(|(id, _)| *id == slot)
        .map(|(_, name)| (*name).to_string())
        .or_else(|| {
            DROP_SLOTS
                .iter()
                .find(|(id, _)| u32::from(*id) == slot)
                .map(|(_, name)| (*name).to_string())
        })
        .unwrap_or_else(|| format!("slot {slot}"))
}

/// Whether the attached object has what the self-test needs.
#[must_use]
pub fn available(pin_dir: &Path) -> bool {
    pin_dir.join(PROGRAM_PIN).exists() && pin_dir.join(SCRATCH_PIN).exists()
}

/// Blocks while it runs, which is well under a second; call it from a blocking thread.
///
/// # Errors
/// The program or the counter map cannot be opened, or the kernel refuses the test run.
pub fn run(pin_dir: &Path, targets: Targets) -> Result<Vec<CaseResult>, XdpError> {
    let program = sys::open_pinned(&pin_dir.join(PROGRAM_PIN))?;
    let scratch = Map::open(&pin_dir.join(SCRATCH_PIN))?;
    let cpus = sys::possible_cpus()?;
    let cell = (scratch.info().value_size as usize).next_multiple_of(8);
    let mut values = vec![0u8; cpus * cell];
    // The last counter is per CPU, so every run and its read stay on one.
    let pin = sys::CpuPin::here()?;
    let mut results = Vec::new();
    for case in cases(targets) {
        let verdict = sys::test_run(&program, &case.frame, case.repeat)?;
        scratch.lookup(&0u32.to_ne_bytes(), &mut values)?;
        let at = pin.cpu * cell;
        let slot = u32::from_ne_bytes([values[at], values[at + 1], values[at + 2], values[at + 3]]);
        results.push(CaseResult {
            name: case.name.to_string(),
            description: case.description,
            packets: case.repeat,
            verdict: verdict_name(verdict).to_string(),
            counter: counter_name(slot),
        });
    }
    drop(pin);
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_well_formed() {
        let syn = tcp(1, 443, 0x02);
        assert_eq!(&syn[12..14], &[0x08, 0x00]);
        assert_eq!(syn[14 + 9], 6);
        assert_eq!(&syn[14 + 12..14 + 16], &[192, 0, 2, 1]);
        assert_eq!(
            syn[14 + 20 + 12] >> 4,
            10,
            "a SYN carries 20 bytes of options"
        );
        let header = &syn[14..34];
        let sum: u32 = header
            .chunks(2)
            .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
            .sum();
        assert_eq!(
            (sum & 0xffff) + (sum >> 16),
            0xffff,
            "the IPv4 checksum holds"
        );
        let fragment = udp(2, 1, 2, &[0; 8], 0x2000);
        assert_eq!(&fragment[14 + 6..14 + 8], &[0x20, 0x00]);
        assert!(icmp_echo(3).len() >= 60);
        let all = cases(Targets {
            closed_tcp_port: Some(4444),
            wireguard_port: Some(51820),
            dns_port: Some(53),
        });
        assert_eq!(all.len(), 11);
        assert_eq!(counter_name(0), "passed");
    }
}
