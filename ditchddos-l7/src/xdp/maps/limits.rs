use super::{
    PREFIX_BANS_ONLY_OFFSET, PRESET_ANTI_AMP, PRESET_ASN, PRESET_BYTE_RATE, PRESET_DITCHDDOS,
    PRESET_FRAGMENT, PRESET_GEOBLOCK, PRESET_ICMP, PRESET_L4_ANOMALY, PRESET_MALICIOUS,
    PRESET_MANUAL_BLOCK, PRESET_QUIC_ANOMALY, PRESET_RATELIMIT, PRESET_SYNFLOOD,
    PRESET_TLS_ANOMALY, XDP_LIMITS_SIZE, XdpError, XdpMaps,
};
use crate::config::XdpConfig;
use crate::xdp::{XdpGuardValues, XdpLimitValues};
use std::collections::BTreeSet;

pub(super) fn preset_cells(config: &XdpConfig) -> [(u8, bool); 14] {
    [
        (PRESET_MANUAL_BLOCK, true),
        (PRESET_DITCHDDOS, config.preset_ditchddos),
        (PRESET_RATELIMIT, config.preset_ratelimit),
        (PRESET_GEOBLOCK, config.preset_geoblock),
        (PRESET_MALICIOUS, config.preset_malicious),
        (PRESET_ANTI_AMP, config.preset_anti_amp),
        (PRESET_TLS_ANOMALY, config.preset_tls_anomaly),
        (PRESET_QUIC_ANOMALY, config.preset_quic_anomaly),
        (PRESET_SYNFLOOD, config.preset_synflood),
        (PRESET_ICMP, config.preset_icmp),
        (PRESET_FRAGMENT, config.preset_fragment),
        (PRESET_L4_ANOMALY, config.preset_l4_anomaly),
        (PRESET_BYTE_RATE, config.preset_byte_rate),
        (PRESET_ASN, config.preset_asn),
    ]
}

impl XdpMaps {
    fn write_preset(&self, id: u8, enabled: bool) -> Result<(), XdpError> {
        self.presets.update(
            &u32::from(id).to_ne_bytes(),
            &u32::from(enabled).to_ne_bytes(),
        )?;
        Ok(())
    }

    pub fn apply_presets(&self, config: &XdpConfig) -> Result<(), XdpError> {
        for (id, enabled) in preset_cells(config) {
            self.write_preset(id, enabled)?;
        }
        Ok(())
    }

    pub fn disable_presets(&self, config: &XdpConfig) -> Result<(), XdpError> {
        for (id, enabled) in preset_cells(config) {
            if !enabled {
                self.write_preset(id, false)?;
            }
        }
        Ok(())
    }

    pub fn preset_enabled(&self, id: u8) -> Result<bool, XdpError> {
        let mut value = [0; 4];
        self.presets
            .lookup(&u32::from(id).to_ne_bytes(), &mut value)?;
        Ok(u32::from_ne_bytes(value) != 0)
    }

    pub(super) fn read_limit_bytes(&self) -> Result<[u8; XDP_LIMITS_SIZE], XdpError> {
        Ok(self.limits.read_slot()?)
    }

    pub fn limits(&self) -> Result<XdpLimitValues, XdpError> {
        Ok(XdpLimitValues::from_bytes(&self.read_limit_bytes()?))
    }

    /// Returns `false` when the map already held these values.
    pub fn write_limits(&self, values: &XdpLimitValues) -> Result<bool, XdpError> {
        // The prefix-ban flag shares this cell: a vouch that read it before this write would
        // otherwise write the old limits back.
        let _held = self
            .prefix_bans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.read_limit_bytes()?;
        let mut wanted = current;
        values.write_into(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        // A new ban prefix changes which keys are single addresses, so the next vouch decides.
        wanted[PREFIX_BANS_ONLY_OFFSET..PREFIX_BANS_ONLY_OFFSET + 8].fill(0);
        self.limits.write_slot(&wanted)?;
        Ok(true)
    }

    /// `None` when the loaded `ditchddos-l3` predates the source guard.
    pub fn guard(&self) -> Result<Option<XdpGuardValues>, XdpError> {
        let Some(map) = &self.guard else {
            return Ok(None);
        };
        Ok(Some(XdpGuardValues::from_bytes(&map.read_slot()?)))
    }

    /// Returns `false` when the map already held these values or does not exist.
    pub fn write_guard(&self, values: &XdpGuardValues) -> Result<bool, XdpError> {
        let Some(map) = &self.guard else {
            return Ok(false);
        };
        Ok(map.edit_slot(|bytes| values.write_into(bytes))?)
    }

    pub fn amp_ports(&self) -> Result<Vec<u16>, XdpError> {
        let mut ports = Vec::new();
        self.amp_ports.for_each(|key, value| {
            if value.first().is_some_and(|reflector| *reflector != 0)
                && let Ok(key) = <[u8; 4]>::try_from(key)
                && let Ok(port) = u16::try_from(u32::from_ne_bytes(key))
            {
                ports.push(port);
            }
        })?;
        ports.sort_unstable();
        Ok(ports)
    }

    /// Changes only the ports that differ, and returns how many did.
    pub fn write_amp_ports(&self, ports: &[u16]) -> Result<usize, XdpError> {
        let wanted: BTreeSet<u16> = ports.iter().copied().collect();
        let current: BTreeSet<u16> = self.amp_ports()?.into_iter().collect();
        let mut changed = 0;
        for (port, reflector) in wanted
            .difference(&current)
            .map(|port| (*port, 1u8))
            .chain(current.difference(&wanted).map(|port| (*port, 0u8)))
        {
            self.amp_ports
                .update(&u32::from(port).to_ne_bytes(), &[reflector])?;
            changed += 1;
        }
        Ok(changed)
    }
}
