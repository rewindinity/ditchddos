//! What XDP counted for each destination address, before any filter.

use super::XdpMaps;
use super::maps::{BUCKET_KEY_SIZE, DST_CLASSES, DST_TRAFFIC_SIZE, XdpError};
use super::stages::FLAG_DESTINATIONS;
use super::sys::Map;
use crate::defense::carpet::{DestinationTotals, TrafficClass};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

pub const DESTINATION_MAP: &str = "xdp_destinations";

/// Reflected bytes of each destination at the last read, by CPU; those without any are left out.
pub(super) type Reflected = HashMap<[u8; BUCKET_KEY_SIZE], Box<[u64]>>;

fn word(share: &[u8], index: usize) -> u64 {
    share
        .as_chunks::<8>()
        .0
        .get(index)
        .map_or(0, |bytes| u64::from_ne_bytes(*bytes))
}

fn amp_port(share: &[u8]) -> u16 {
    let at = (2 + DST_CLASSES) * 8;
    share
        .get(at..at + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .and_then(|bytes| u16::try_from(u32::from_ne_bytes(bytes)).ok())
        .unwrap_or(0)
}

/// Every CPU's share of one destination, added up, and the reflected bytes of each. A CPU keeps the
/// port of its last reflected packet for good, so the port is that of the CPU which counted most of
/// them since `before`: a DNS reply from long ago must not name the port of a flood.
fn totals(shares: &[u8], before: Option<&[u64]>) -> (DestinationTotals, Box<[u64]>) {
    let mut sum = DestinationTotals::default();
    let mut most = 0;
    let mut reflected = Vec::with_capacity(shares.len() / DST_TRAFFIC_SIZE);
    for (cpu, share) in shares.as_chunks::<DST_TRAFFIC_SIZE>().0.iter().enumerate() {
        sum.packets = sum.packets.saturating_add(word(share, 0));
        sum.bytes = sum.bytes.saturating_add(word(share, 1));
        for (class, bytes) in sum.class_bytes.iter_mut().enumerate() {
            *bytes = bytes.saturating_add(word(share, 2 + class));
        }
        let bytes = word(share, 2 + TrafficClass::UdpReflected as usize);
        let earlier = before
            .and_then(|before| before.get(cpu))
            .copied()
            .unwrap_or(0);
        // Less than before is an entry that was evicted and came back.
        let grown = bytes.checked_sub(earlier).unwrap_or(bytes);
        if grown > most {
            most = grown;
            sum.amp_port = amp_port(share);
        }
        reflected.push(bytes);
    }
    (sum, reflected.into_boxed_slice())
}

fn read(map: &Map, before: &mut Reflected) -> Result<HashMap<IpAddr, DestinationTotals>, XdpError> {
    let mut seen = HashMap::new();
    let mut now = Reflected::new();
    map.for_each(|key, shares| {
        if let Ok(octets) = <[u8; BUCKET_KEY_SIZE]>::try_from(key) {
            let (sum, reflected) = totals(shares, before.get(&octets).map(|cpus| &**cpus));
            seen.insert(Ipv6Addr::from(octets).to_canonical(), sum);
            if sum.class_bytes[TrafficClass::UdpReflected as usize] > 0 {
                now.insert(octets, reflected);
            }
        }
    })?;
    *before = now;
    Ok(seen)
}

impl XdpMaps {
    /// Whether the loaded `ditchddos-l3` can count destinations.
    #[must_use]
    pub fn counts_destinations(&self) -> bool {
        self.stage_maps()
            .is_some_and(|maps| maps.destinations.is_some())
    }

    /// Switches the counting, which costs every packet a map lookup.
    pub fn count_destinations(&self, on: bool) -> Result<bool, XdpError> {
        let Some(maps) = self.stage_maps().filter(|maps| maps.destinations.is_some()) else {
            return Ok(false);
        };
        let flag = if on { FLAG_DESTINATIONS } else { 0 };
        maps.edit_config(FLAG_DESTINATIONS, flag, |_| {})
    }

    /// `None` with an older `ditchddos-l3`. The port of a destination goes by what came since the
    /// last call, so there is to be one caller.
    pub fn destinations(&self) -> Result<Option<HashMap<IpAddr, DestinationTotals>>, XdpError> {
        let Some(maps) = self.stage_maps() else {
            return Ok(None);
        };
        let Some(map) = &maps.destinations else {
            return Ok(None);
        };
        let mut before = maps
            .reflected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read(map, &mut before).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_add_up_across_cpus() {
        let mut shares = Vec::new();
        for (packets, port) in [(3u64, 0u32), (4, 123)] {
            for word in [packets, packets * 100, 0, 0, 0, packets * 100, 0, 0, 0] {
                shares.extend_from_slice(&word.to_ne_bytes());
            }
            shares.extend_from_slice(&port.to_ne_bytes());
            shares.extend_from_slice(&[0; 4]);
        }
        let (sum, _) = totals(&shares, None);
        assert_eq!((sum.packets, sum.bytes, sum.amp_port), (7, 700, 123));
        assert_eq!(sum.class_bytes, [0, 0, 0, 700, 0, 0, 0]);
    }

    #[test]
    fn the_port_is_that_of_the_flood_and_not_of_an_old_reply() {
        let shares = |cpus: &[(u64, u32)]| {
            let mut shares = Vec::new();
            for (bytes, port) in cpus {
                for word in [bytes / 100, *bytes, 0, 0, 0, *bytes, 0, 0, 0] {
                    shares.extend_from_slice(&word.to_ne_bytes());
                }
                shares.extend_from_slice(&port.to_ne_bytes());
                shares.extend_from_slice(&[0; 4]);
            }
            shares
        };
        // Days of DNS replies outweigh the first second of an NTP flood on other CPUs.
        let (_, before) = totals(&shares(&[(0, 0), (50_000, 123), (9_000_000, 53)]), None);
        let flooded = shares(&[(700_000, 123), (850_000, 123), (9_000_200, 53)]);
        let (sum, now) = totals(&flooded, Some(&before));
        assert_eq!(sum.amp_port, 123);
        assert_eq!(sum.class_bytes[3], 10_550_200);
        assert_eq!(totals(&flooded, Some(&now)).0.amp_port, 0, "nothing new");
        let evicted = shares(&[(0, 0), (0, 0), (300, 53)]);
        assert_eq!(totals(&evicted, Some(&now)).0.amp_port, 53);
    }
}
