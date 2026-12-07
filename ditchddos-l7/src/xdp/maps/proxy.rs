use super::{
    BUCKET_KEY_SIZE, Expected, PORT_SLOTS, PROXY_MAPS, QUIC_CONFIG_SIZE, QuicCell,
    SIPHASH_KEY_SIZE, SYNPROXY_ACK_GRACE_NS, SYNPROXY_CONFIG_SIZE, SYNPROXY_OFF, SYNPROXY_ON,
    SYNPROXY_STAT_ASSIGN_FAILED, SYNPROXY_STAT_BUDGET_DROP, SYNPROXY_STAT_COOKIE_BAD,
    SYNPROXY_STAT_COOKIE_OK, SYNPROXY_STAT_EGRESS_DROP, SYNPROXY_STAT_SHAPE_DROP,
    SYNPROXY_STAT_SLOTS, SYNPROXY_STAT_SYN, SYNPROXY_STAT_SYNACK_SENT,
    SYNPROXY_STAT_VALIDATED_CAPPED, SYNPROXY_STAT_VALIDATED_PASS, SipKey, SynProxyCell, XdpError,
    XdpMaps, key_bytes, key_from_bytes, open_checked, open_if_pinned,
};
use crate::xdp::sys::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, Map};
use crate::xdp::{QuicXdpStatus, SynProxyStatus, sys};
use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;

#[derive(Debug)]
pub(super) struct ProxyMaps {
    synproxy_config: Map,
    synproxy_keys: Map,
    synproxy_ports: Map,
    synproxy_stats: Map,
    syn_validated: Map,
    /// `None` before IPv4 validations got a table of their own.
    syn_validated_v4: Option<Map>,
    quic_config: Map,
    quic_keys: Map,
}

impl ProxyMaps {
    pub(super) fn open(pin_dir: &Path) -> Result<Option<Self>, XdpError> {
        if !PROXY_MAPS.iter().all(|name| pin_dir.join(name).exists()) {
            return Ok(None);
        }
        let array = |name, value_size, min_entries| Expected {
            name,
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size,
            min_entries,
        };
        Ok(Some(Self {
            synproxy_config: open_checked(
                pin_dir,
                &array("xdp_synproxy_config", SYNPROXY_CONFIG_SIZE, 1),
            )?,
            synproxy_keys: open_checked(pin_dir, &array("xdp_synproxy_keys", SIPHASH_KEY_SIZE, 2))?,
            synproxy_ports: open_checked(pin_dir, &array("xdp_synproxy_ports", 1, PORT_SLOTS))?,
            synproxy_stats: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_synproxy_stats",
                    map_type: BPF_MAP_TYPE_PERCPU_ARRAY,
                    key_size: 4,
                    value_size: 8,
                    min_entries: SYNPROXY_STAT_SLOTS as u32,
                },
            )?,
            syn_validated: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_syn_validated",
                    map_type: BPF_MAP_TYPE_LRU_HASH,
                    key_size: BUCKET_KEY_SIZE,
                    value_size: 8,
                    min_entries: 1,
                },
            )?,
            syn_validated_v4: open_if_pinned(
                pin_dir,
                &Expected {
                    name: "xdp_syn_validated_v4",
                    map_type: BPF_MAP_TYPE_LRU_HASH,
                    key_size: BUCKET_KEY_SIZE,
                    value_size: 8,
                    min_entries: 1,
                },
            )?,
            quic_config: open_checked(pin_dir, &array("xdp_quic_config", QUIC_CONFIG_SIZE, 1))?,
            quic_keys: open_checked(pin_dir, &array("xdp_quic_keys", SIPHASH_KEY_SIZE, 2))?,
        }))
    }
}

impl XdpMaps {
    fn proxy_maps(&self) -> Result<&ProxyMaps, XdpError> {
        self.proxy.as_ref().ok_or_else(|| {
            XdpError::Map(io::Error::new(
                io::ErrorKind::NotFound,
                "the loaded ditchddos-l3 has no SYN proxy or QUIC maps",
            ))
        })
    }

    pub fn synproxy(&self) -> Result<SynProxyCell, XdpError> {
        Ok(SynProxyCell::from_bytes(
            &self.proxy_maps()?.synproxy_config.read_slot()?,
        ))
    }

    /// Changes the fields `edit` touches and returns `false` when nothing changed. Switching the
    /// proxy off keeps TC completing the handshakes it already answered.
    pub fn update_synproxy(&self, edit: impl FnOnce(&mut SynProxyCell)) -> Result<bool, XdpError> {
        Ok(self.proxy_maps()?.synproxy_config.edit_slot(|bytes| {
            let before = SynProxyCell::from_bytes(bytes);
            let mut cell = before;
            edit(&mut cell);
            if before.active && !cell.active {
                cell.ack_until_ns = sys::monotonic_ns().saturating_add(SYNPROXY_ACK_GRACE_NS);
            }
            cell.write_into(bytes);
        })?)
    }

    pub fn synproxy_key(&self, slot: u32) -> Result<SipKey, XdpError> {
        let mut bytes = [0; SIPHASH_KEY_SIZE];
        self.proxy_maps()?
            .synproxy_keys
            .lookup(&(slot & 1).to_ne_bytes(), &mut bytes)?;
        Ok(key_from_bytes(&bytes))
    }

    pub fn write_synproxy_key(&self, slot: u32, key: SipKey) -> Result<(), XdpError> {
        self.proxy_maps()?
            .synproxy_keys
            .update(&(slot & 1).to_ne_bytes(), &key_bytes(key))?;
        Ok(())
    }

    /// `xdp_synproxy_stats` summed over CPUs.
    pub fn synproxy_counters(&self) -> Result<[u64; SYNPROXY_STAT_SLOTS], XdpError> {
        let stats = &self.proxy_maps()?.synproxy_stats;
        let cpus = sys::possible_cpus()?;
        let mut values = vec![0; cpus * size_of::<u64>()];
        let mut totals = [0u64; SYNPROXY_STAT_SLOTS];
        for (slot, total) in (0u32..).zip(totals.iter_mut()) {
            stats.lookup(&slot.to_ne_bytes(), &mut values)?;
            *total = values
                .as_chunks::<{ size_of::<u64>() }>()
                .0
                .iter()
                .map(|cell| u64::from_ne_bytes(*cell))
                .fold(0, u64::saturating_add);
        }
        Ok(totals)
    }

    /// Sources whose validation has not expired.
    pub fn validated_sources(&self) -> Result<u64, XdpError> {
        let now = sys::monotonic_ns();
        let mut live = 0;
        let proxy = self.proxy_maps()?;
        for map in std::iter::once(&proxy.syn_validated).chain(&proxy.syn_validated_v4) {
            map.for_each(|_, value| {
                if let Ok(expires) = <[u8; 8]>::try_from(value)
                    && u64::from_ne_bytes(expires) > now
                {
                    live += 1;
                }
            })?;
        }
        Ok(live)
    }

    fn listed_ports(map: &Map) -> Result<Vec<u16>, XdpError> {
        let mut ports = Vec::new();
        map.for_each(|key, value| {
            if value.first().is_some_and(|listed| *listed != 0)
                && let Ok(key) = <[u8; 4]>::try_from(key)
                && let Ok(port) = u16::try_from(u32::from_ne_bytes(key))
            {
                ports.push(port);
            }
        })?;
        ports.sort_unstable();
        Ok(ports)
    }

    pub fn synproxy_ports(&self) -> Result<Vec<u16>, XdpError> {
        Self::listed_ports(&self.proxy_maps()?.synproxy_ports)
    }

    /// Changes only the ports that differ, and returns how many did.
    pub fn write_synproxy_ports(&self, ports: &[u16]) -> Result<usize, XdpError> {
        let map = &self.proxy_maps()?.synproxy_ports;
        let wanted: BTreeSet<u16> = ports.iter().copied().collect();
        let current: BTreeSet<u16> = Self::listed_ports(map)?.into_iter().collect();
        let mut changed = 0;
        for (port, listed) in wanted
            .difference(&current)
            .map(|port| (*port, 1u8))
            .chain(current.difference(&wanted).map(|port| (*port, 0u8)))
        {
            map.update(&u32::from(port).to_ne_bytes(), &[listed])?;
            changed += 1;
        }
        Ok(changed)
    }

    pub fn quic(&self) -> Result<QuicCell, XdpError> {
        Ok(QuicCell::from_bytes(
            &self.proxy_maps()?.quic_config.read_slot()?,
        ))
    }

    /// Returns `false` when the map already held these values.
    pub fn write_quic(&self, cell: &QuicCell) -> Result<bool, XdpError> {
        Ok(self
            .proxy_maps()?
            .quic_config
            .edit_slot(|bytes| cell.write_into(bytes))?)
    }

    pub fn quic_keys(&self) -> Result<[SipKey; 2], XdpError> {
        let map = &self.proxy_maps()?.quic_keys;
        let mut keys = [(0, 0); 2];
        for (slot, key) in (0u32..).zip(keys.iter_mut()) {
            let mut bytes = [0; SIPHASH_KEY_SIZE];
            map.lookup(&slot.to_ne_bytes(), &mut bytes)?;
            *key = key_from_bytes(&bytes);
        }
        Ok(keys)
    }

    /// A zero key empties the slot. With both slots empty XDP checks no connection IDs.
    pub fn write_quic_key(&self, slot: u32, key: SipKey, now_unix: u64) -> Result<(), XdpError> {
        self.proxy_maps()?
            .quic_keys
            .update(&(slot & 1).to_ne_bytes(), &key_bytes(key))?;
        self.quic_key_written_at
            .store(if key == (0, 0) { 0 } else { now_unix }, Ordering::Relaxed);
        Ok(())
    }

    #[must_use]
    pub fn quic_key_written_at(&self) -> Option<u64> {
        let at = self.quic_key_written_at.load(Ordering::Relaxed);
        (at != 0).then_some(at)
    }
}

impl XdpMaps {
    pub(super) fn synproxy_status(&self) -> Result<SynProxyStatus, XdpError> {
        let cell = self.synproxy()?;
        let counters = self.synproxy_counters()?;
        Ok(SynProxyStatus {
            mode: match cell.mode {
                SYNPROXY_OFF => crate::config::SynProxyMode::Off,
                SYNPROXY_ON => crate::config::SynProxyMode::On,
                _ => crate::config::SynProxyMode::Auto,
            },
            active: cell.active,
            kernel_support: cell.handshake_ready,
            ports: self.synproxy_ports()?,
            synack_max_pps: cell.synack_max_pps,
            synack_burst: cell.synack_burst,
            validated_sources: self.validated_sources()?,
            syns: counters[SYNPROXY_STAT_SYN],
            synacks_sent: counters[SYNPROXY_STAT_SYNACK_SENT],
            budget_drops: counters[SYNPROXY_STAT_BUDGET_DROP],
            egress_drops: counters[SYNPROXY_STAT_EGRESS_DROP],
            cookies_ok: counters[SYNPROXY_STAT_COOKIE_OK],
            cookies_bad: counters[SYNPROXY_STAT_COOKIE_BAD],
            validated_passes: counters[SYNPROXY_STAT_VALIDATED_PASS],
            assign_failures: counters[SYNPROXY_STAT_ASSIGN_FAILED],
            shape_drops: counters[SYNPROXY_STAT_SHAPE_DROP],
            validated_capped: counters[SYNPROXY_STAT_VALIDATED_CAPPED],
        })
    }

    pub(super) fn quic_status(&self) -> Result<QuicXdpStatus, XdpError> {
        let cell = self.quic()?;
        let keyed = self.quic_keys()?.iter().any(|key| *key != (0, 0));
        Ok(QuicXdpStatus {
            enabled: cell.enabled,
            ports: cell
                .ports
                .iter()
                .copied()
                .filter(|port| *port != 0)
                .collect(),
            initial_pps: cell.initial_pps,
            initial_burst: cell.initial_burst,
            unknown_version_pps: cell.unknown_version_pps,
            unknown_version_burst: cell.unknown_version_burst,
            keyed,
            key_age_secs: self
                .quic_key_written_at()
                .filter(|_| keyed)
                .map(|at| crate::challenge::unix_now().saturating_sub(at)),
        })
    }
}
