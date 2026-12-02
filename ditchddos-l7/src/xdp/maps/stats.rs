use super::{PRESET_SLOTS, STAT_NON_IP, STAT_PASSED, STAT_WHITELISTED, XdpError, XdpMaps};
use crate::xdp::sys;

impl XdpMaps {
    /// Every packet the filter dropped since its maps were created, by any preset.
    pub fn dropped_packets(&self) -> Result<u64, XdpError> {
        Ok(self
            .stat_counters()?
            .iter()
            .enumerate()
            .filter(|(slot, _)| {
                !matches!(*slot as u32, STAT_PASSED | STAT_WHITELISTED | STAT_NON_IP)
            })
            .fold(0, |total, (_, count)| total.saturating_add(*count)))
    }

    /// `xdp_stats` summed over CPUs, indexed by slot.
    pub fn stat_counters(&self) -> Result<[u64; PRESET_SLOTS as usize], XdpError> {
        let cpus = sys::possible_cpus()?;
        let mut values = vec![0; cpus * size_of::<u64>()];
        let mut totals = [0u64; PRESET_SLOTS as usize];

        for (slot, total) in (0..PRESET_SLOTS).zip(totals.iter_mut()) {
            self.stats.lookup(&slot.to_ne_bytes(), &mut values)?;
            *total = values
                .as_chunks::<{ size_of::<u64>() }>()
                .0
                .iter()
                .map(|cell| u64::from_ne_bytes(*cell))
                .fold(0, u64::saturating_add);
        }
        Ok(totals)
    }
}
