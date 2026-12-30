//! One crafted connection attempt through the live XDP program and its live maps, with
//! `BPF_PROG_TEST_RUN`. Nothing leaves the host; the source is counted as if it had sent one SYN.

use super::XdpError;
use super::maps::{DROP_SLOTS, PASSED_SLOTS};
use super::sys::{self, Map};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

pub const PROGRAM_PIN: &str = "prog_xdp_filter";
const SCRATCH_PIN: &str = "xdp_capture_scratch";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// `drop`, `pass`, `tx`, `redirect` or `aborted`.
    pub verdict: &'static str,
    /// The counter the packet went to, such as `synflood` or `firewall`.
    pub counter: String,
}

/// A SYN with the options a Linux client sends, or `None` for two address families.
fn syn(from: SocketAddr, to: SocketAddr) -> Option<Vec<u8>> {
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&from.port().to_be_bytes());
    segment[2..4].copy_from_slice(&to.port().to_be_bytes());
    segment[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    segment[12] = 0xa0;
    segment[13] = 0x02;
    segment[14..16].copy_from_slice(&64_240u16.to_be_bytes());
    segment.extend_from_slice(&[
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ]);
    let length = u16::try_from(segment.len()).ok()?;

    let mut frame = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&(20 + length).to_be_bytes());
            header[6] = 0x40;
            header[8] = 64;
            header[9] = 6;
            header[12..16].copy_from_slice(&from.octets());
            header[16..20].copy_from_slice(&to.octets());
            let sum = header
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u32::from(u16::from_be_bytes(*pair)))
                .sum::<u32>();
            let folded = (sum & 0xffff) + (sum >> 16);
            let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(0);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            frame.extend_from_slice(&[0x08, 0x00]);
            frame.extend_from_slice(&header);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            frame.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&[6, 64]);
            frame.extend_from_slice(&from.octets());
            frame.extend_from_slice(&to.octets());
        }
        _ => return None,
    }
    frame.extend_from_slice(&segment);
    Some(frame)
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

/// Whether the attached object has what [`connect`] needs.
#[must_use]
pub fn available(pin_dir: &Path) -> bool {
    pin_dir.join(PROGRAM_PIN).exists() && pin_dir.join(SCRATCH_PIN).exists()
}

/// What happens to a connection attempt. `None` when the addresses are of two families. Call it
/// from a blocking thread.
///
/// # Errors
/// The program or the counter map cannot be opened, or the kernel refuses the test run.
pub fn connect(
    pin_dir: &Path,
    from: SocketAddr,
    to: SocketAddr,
) -> Result<Option<Answer>, XdpError> {
    let Some(frame) = syn(from, to) else {
        return Ok(None);
    };
    let program = sys::open_pinned(&pin_dir.join(PROGRAM_PIN))?;
    let scratch = Map::open(&pin_dir.join(SCRATCH_PIN))?;
    let cell = (scratch.info().value_size as usize).next_multiple_of(8);
    let mut values = vec![0u8; sys::possible_cpus()? * cell];
    // The last counter is per CPU, so the run and its read stay on one.
    let pin = sys::CpuPin::here()?;
    let verdict = sys::test_run(&program, &frame, 1)?;
    scratch.lookup(&0u32.to_ne_bytes(), &mut values)?;
    let at = pin.cpu * cell;
    let slot = u32::from_ne_bytes([values[at], values[at + 1], values[at + 2], values[at + 3]]);
    drop(pin);
    Ok(Some(Answer {
        verdict: verdict_name(verdict),
        counter: counter_name(slot),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_well_formed() {
        let v4 = syn(
            "192.0.2.1:40000".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        )
        .expect("one family");
        assert_eq!(v4.len(), 14 + 20 + 40);
        assert_eq!(&v4[14 + 12..14 + 16], &[192, 0, 2, 1]);
        let sum: u32 = v4[14..34]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u32::from(u16::from_be_bytes(*pair)))
            .sum();
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff, "the checksum holds");
        let v6 = syn(
            "[2001:db8::1]:40000".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        )
        .expect("one family");
        assert_eq!(v6.len(), 14 + 40 + 40);
        assert_eq!(&v6[18..20], &[0, 40], "the payload length");
        let mixed = syn(
            "192.0.2.1:1".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        );
        assert!(mixed.is_none());
        assert_eq!(counter_name(0), "passed");
    }
}
