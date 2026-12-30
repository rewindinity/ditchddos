//! What XDP counted for each destination address, before any filter.

use super::XdpMaps;
use super::maps::{BUCKET_KEY_SIZE, DST_CLASSES, DST_TRAFFIC_SIZE, XdpError};
use super::stages::FLAG_DESTINATIONS;
use super::sys::Map;
use crate::defense::carpet::DestinationTotals;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

pub const DESTINATION_MAP: &str = "xdp_destinations";

/// Every CPU's share of one destination, added up.
fn totals(shares: &[u8]) -> DestinationTotals {
    let mut sum = DestinationTotals::default();
    for share in shares.as_chunks::<DST_TRAFFIC_SIZE>().0 {
        let word = |index: usize| {
            share
                .as_chunks::<8>()
                .0
                .get(index)
                .map_or(0, |bytes| u64::from_ne_bytes(*bytes))
        };
        sum.packets = sum.packets.saturating_add(word(0));
        sum.bytes = sum.bytes.saturating_add(word(1));
        for (class, bytes) in sum.class_bytes.iter_mut().enumerate() {
            *bytes = bytes.saturating_add(word(2 + class));
        }
        let at = (2 + DST_CLASSES) * 8;
        let port = share
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u32::from_ne_bytes);
        if let Ok(port) = u16::try_from(port)
            && port != 0
        {
            sum.amp_port = port;
        }
    }
    sum
}

fn read(map: &Map) -> Result<HashMap<IpAddr, DestinationTotals>, XdpError> {
    let mut seen = HashMap::new();
    map.for_each(|key, shares| {
        if let Ok(octets) = <[u8; BUCKET_KEY_SIZE]>::try_from(key) {
            seen.insert(Ipv6Addr::from(octets).to_canonical(), totals(shares));
        }
    })?;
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

    /// `None` with an older `ditchddos-l3`.
    pub fn destinations(&self) -> Result<Option<HashMap<IpAddr, DestinationTotals>>, XdpError> {
        self.stage_maps()
            .and_then(|maps| maps.destinations.as_ref())
            .map(read)
            .transpose()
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
        let sum = totals(&shares);
        assert_eq!((sum.packets, sum.bytes, sum.amp_port), (7, 700, 123));
        assert_eq!(sum.class_bytes, [0, 0, 0, 700, 0, 0, 0]);
    }
}
