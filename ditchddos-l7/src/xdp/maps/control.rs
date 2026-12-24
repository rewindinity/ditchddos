use super::{DROP_SLOTS, GUARD_MAP, PASSED_SLOTS, XdpError, XdpMaps, preset_from_id};
use crate::waf::BanPreset;
use crate::xdp::{BanList, PresetCount, XdpControl, XdpStatus, sys};
use std::net::IpAddr;
use tracing::warn;

impl XdpControl for XdpMaps {
    fn bans(&self, limit: usize) -> BanList {
        let (interfaces, uncovered) = self.coverage();
        if limit == 0 {
            return BanList {
                total: self.ban_summary().total,
                enforced: self.check_filtering(),
                interfaces,
                uncovered,
                stale_maps: !self.opened_maps_are_current(),
                dropped_total: self.dropped_packets().unwrap_or_else(|err| {
                    warn!(%err, "Failed to read the XDP drop counters");
                    0
                }),
                bans: Vec::new(),
            };
        }
        let now = sys::monotonic_ns();
        let mut total = 0;
        let mut bans = Vec::new();
        self.for_each_ban(|ip, entry| {
            if let Some(preset) = preset_from_id(entry.preset_id)
                && entry.is_live(now)
            {
                total += 1;
                if bans.len() < limit {
                    let creator = self.origins.creator(ip, &entry);
                    bans.push(entry.record(ip, preset, now, creator));
                }
            }
        });

        let dropped_total = self.dropped_packets().unwrap_or_else(|err| {
            warn!(%err, "Failed to read the XDP drop counters");
            0
        });

        BanList {
            total,
            enforced: self.check_filtering(),
            interfaces,
            uncovered,
            stale_maps: !self.opened_maps_are_current(),
            dropped_total,
            bans,
        }
    }

    fn status(&self) -> XdpStatus {
        let attached = self.attached();
        let attached_indexes = self.attached_interfaces();
        let mut status = XdpStatus {
            loaded: true,
            enforced: self.check_filtering(),
            uncovered: if attached_indexes.is_empty() {
                Vec::new()
            } else {
                self.uncovered_interfaces(&attached_indexes)
            },
            stale_maps: !self.opened_maps_are_current(),
            attach_modes: attached.iter().map(|(_, mode)| mode.to_string()).collect(),
            interfaces: attached.into_iter().map(|(name, _)| name).collect(),
            sync: self.sync_status(),
            ..XdpStatus::default()
        };
        let read = || -> Result<_, XdpError> {
            Ok((self.stat_counters()?, self.limits()?, self.amp_ports()?))
        };
        match read() {
            Ok((counters, limits, amp_ports)) => {
                status.passed = PASSED_SLOTS
                    .iter()
                    .map(|(slot, name)| PresetCount::new(name, counters[*slot as usize]))
                    .collect();
                status.dropped = DROP_SLOTS
                    .iter()
                    .map(|(slot, name)| PresetCount::new(name, counters[usize::from(*slot)]))
                    .collect();
                status.limits = Some(limits);
                status.amp_ports = Some(amp_ports);
            }
            Err(err) => status.error = Some(err.to_string()),
        }
        match self.guard() {
            Ok(guard) => status.guard = guard,
            Err(err) => status.error = Some(err.to_string()),
        }
        status.firewall = self.firewall_status();
        match self.shield_status() {
            Ok(shield) => status.shield = shield,
            Err(err) => status.error = Some(err.to_string()),
        }
        status.missing_maps = self.missing_proxy_maps();
        if self.guard.is_none() {
            status.missing_maps.push(GUARD_MAP.to_string());
        }
        if self.has_proxy_maps() {
            match self.synproxy_status() {
                Ok(synproxy) => status.synproxy = Some(synproxy),
                Err(err) => status.error = Some(err.to_string()),
            }
            match self.quic_status() {
                Ok(quic) => status.quic = Some(quic),
                Err(err) => status.error = Some(err.to_string()),
            }
        }
        status
    }

    fn drops(&self) -> Option<Vec<u64>> {
        match self.stat_counters() {
            Ok(counters) => Some(
                DROP_SLOTS
                    .iter()
                    .map(|(slot, _)| counters[usize::from(*slot)])
                    .collect(),
            ),
            Err(err) => {
                warn!(%err, "Failed to read the XDP drop counters");
                None
            }
        }
    }

    fn unban(&self, ip: IpAddr) -> bool {
        crate::threats::ThreatStore::forget_unbanned(ip);
        let mut lifted = false;
        // The address may be banned by itself and with its IPv6 network, and either keeps it out.
        for _ in 0..2 {
            let Some((ip, entry)) = self.find_ban(ip).ok().flatten() else {
                break;
            };
            let live = entry.is_live(sys::monotonic_ns());
            match self.delete_ban(ip) {
                Ok(deleted) => lifted |= deleted && live,
                Err(err) => {
                    warn!(%err, %ip, "Failed to remove an XDP ban");
                    break;
                }
            }
        }
        self.forget_ban_summary();
        lifted
    }

    fn flush_preset(&self, preset: BanPreset) -> u64 {
        let now = sys::monotonic_ns();
        let mut matching = Vec::new();
        self.for_each_ban_in(|ip, entry, in_auto| {
            if entry.preset_id == preset as u8 {
                matching.push((ip, in_auto, entry.is_live(now)));
            }
        });

        let mut removed = 0;
        for (ip, in_auto, live) in matching {
            match self.delete_ban_in(ip, in_auto) {
                Ok(deleted) => removed += u64::from(deleted && live),
                Err(err) => warn!(%err, %ip, "Failed to remove an XDP ban"),
            }
        }
        self.forget_ban_summary();
        removed
    }
}
