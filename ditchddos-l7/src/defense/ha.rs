//! High availability: whether this node may take traffic, which of the shared addresses it holds,
//! and the networks it announces. The addresses themselves are moved by keepalived, a process of
//! its own, so that a node whose DitchDDoS is gone still gives them up.

use super::bgp::Route;
use super::{Defense, locked};
use crate::config::{DitchConfig, HaConfig};
use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub(super) const DRAIN_FILE: &str = "ha-drain";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedAddress {
    pub address: IpAddr,
    /// It is on an interface of this node now.
    pub held: bool,
}

/// What one node tells about its part in high availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaReport {
    /// An operator took the node out of service.
    pub draining: bool,
    pub addresses: Vec<SharedAddress>,
    pub networks: Vec<IpNetwork>,
    /// Some router holds the routes to `networks`.
    pub announced: bool,
}

impl HaConfig {
    pub(super) fn routes(&self, config: &DitchConfig) -> Vec<Route> {
        let (Some(anycast), Some(bgp)) = (&self.anycast, &config.defense.upstream.bgp) else {
            return Vec::new();
        };
        let next_hop_v4 = anycast.next_hop_v4.unwrap_or(bgp.router_id);
        anycast
            .networks
            .iter()
            .filter_map(|network| {
                let next_hop = match network {
                    IpNetwork::V4(_) => next_hop_v4.into(),
                    IpNetwork::V6(_) => anycast.next_hop_v6?.into(),
                };
                Some(Route::Serve {
                    network: *network,
                    next_hop,
                })
            })
            .collect()
    }
}

impl Defense {
    fn drain_file(&self) -> Option<PathBuf> {
        Some(self.inner.file.as_ref()?.with_file_name(DRAIN_FILE))
    }

    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.inner.draining.load(Ordering::Acquire)
    }

    /// Whether the node announces its networks: not while it is drained or shuts down.
    pub(super) fn serves(&self) -> bool {
        !self.is_draining() && !self.inner.leaving.load(Ordering::Acquire)
    }

    /// Takes the node out of service or back in. It stays so after a restart. Blocking.
    ///
    /// # Errors
    /// The state directory cannot be written.
    pub fn drain(&self, on: bool) -> std::io::Result<()> {
        if let Some(path) = self.drain_file() {
            if on {
                std::fs::write(&path, b"")?;
            } else if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(err);
            }
        }
        self.inner.draining.store(on, Ordering::Release);
        self.inner.wake.notify_one();
        tracing::info!(on, "Draining of this node changed");
        Ok(())
    }

    /// Withdraws the announced networks ahead of a shutdown, so that routers stop sending new
    /// connections before the listeners close. `false` without any.
    #[must_use]
    pub fn leave(&self) -> bool {
        let announces = self.inner.engine.load().ha.anycast.is_some();
        self.inner.leaving.store(true, Ordering::Release);
        self.inner.wake.notify_one();
        announces
    }

    /// `None` when the node is part of no high availability.
    #[must_use]
    pub fn ha_report(&self) -> Option<HaReport> {
        let config = self.inner.engine.snapshot();
        if config.ha.is_default() {
            return None;
        }
        let own: Vec<IpAddr> = crate::bans::local_addresses()
            .into_iter()
            .map(|address| address.to_canonical())
            .collect();
        let networks = config
            .ha
            .anycast
            .as_ref()
            .map(|anycast| anycast.networks.clone())
            .unwrap_or_default();
        let announced = self.serves()
            && locked(&self.inner.speaker).as_ref().is_some_and(|speaker| {
                config
                    .ha
                    .routes(&config)
                    .iter()
                    .any(|route| speaker.carries(route.family()))
            });
        Some(HaReport {
            draining: self.is_draining(),
            addresses: config
                .ha
                .vrrp
                .iter()
                .flat_map(crate::config::VrrpConfig::parsed)
                .map(|(address, _)| SharedAddress {
                    address,
                    held: own.contains(&address),
                })
                .collect(),
            networks,
            announced,
        })
    }
}

/// keepalived's configuration for this node, or `None` without `ha.vrrp`.
#[must_use]
pub fn keepalived_config(ha: &HaConfig, program: &Path, base_dir: &Path) -> Option<String> {
    let vrrp = ha.vrrp.as_ref()?;
    let mut text = String::new();
    let check = format!(
        "{} --base-dir {} ha check",
        program.display(),
        base_dir.display()
    );
    // keepalived never mixes IP versions among the addresses of an instance, but takes any as
    // excluded from the packets, where they are not needed.
    let ipv4 = vrrp.source.is_ipv4();
    let list = |wanted: bool| -> Vec<String> {
        vrrp.parsed()
            .filter(|(address, _)| (address.is_ipv4() == ipv4) == wanted)
            .map(|(address, length)| format!("{address}/{length}"))
            .collect()
    };
    let (mut main, mut other) = (list(true), list(false));
    if main.is_empty() {
        std::mem::swap(&mut main, &mut other);
    }
    let preempt = if vrrp.preempt { "" } else { "    nopreempt\n" };
    let _ = write!(
        text,
        "# Written by `ditchddos ha keepalived` from ha.vrrp in config.json.\n\
         global_defs {{\n    enable_script_security\n    script_user root\n}}\n\n\
         vrrp_script ditchddos {{\n    script \"{check}\"\n    interval 1\n    timeout 2\n    \
         fall 3\n    rise 3\n}}\n\n\
         vrrp_instance ditchddos {{\n    state BACKUP\n    interface {}\n    \
         virtual_router_id {}\n    priority {}\n    advert_int 1\n{preempt}    \
         garp_master_delay 1\n    garp_master_refresh 60\n    unicast_src_ip {}\n",
        vrrp.interface, vrrp.router_id, vrrp.priority, vrrp.source
    );
    let mut block = |name: &str, lines: &[String]| {
        if !lines.is_empty() {
            let _ = writeln!(text, "    {name} {{");
            for line in lines {
                let _ = writeln!(text, "        {line}");
            }
            text.push_str("    }\n");
        }
    };
    let peers: Vec<String> = vrrp.peers.iter().map(ToString::to_string).collect();
    block("unicast_peer", &peers);
    block("virtual_ipaddress", &main);
    block("virtual_ipaddress_excluded", &other);
    block("track_script", &["ditchddos".to_owned()]);
    text.push_str("}\n");
    Some(text)
}

/// The first part of the path that not only root can change, from which keepalived runs nothing.
#[must_use]
pub fn not_only_roots(program: &Path) -> Option<&Path> {
    use std::os::unix::fs::MetadataExt;
    program.ancestors().find(|part| {
        std::fs::metadata(part).is_ok_and(|meta| meta.uid() != 0 || meta.mode() & 0o022 != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keepalived_gets_both_ip_versions_and_the_check() {
        let ha: HaConfig = serde_json::from_value(json!({ "vrrp": {
            "addresses": ["203.0.113.10/24", "2001:db8::10/64"], "interface": "eth0",
            "router_id": 51, "priority": 150, "peers": ["10.0.0.2"], "source": "10.0.0.1",
        } }))
        .expect("config");
        let text = keepalived_config(&ha, Path::new("/usr/bin/ditchddos"), Path::new("/srv/d"))
            .expect("a configuration");
        for part in [
            "script \"/usr/bin/ditchddos --base-dir /srv/d ha check\"",
            "nopreempt",
            "virtual_router_id 51",
            "    virtual_ipaddress {\n        203.0.113.10/24\n    }\n",
            "    virtual_ipaddress_excluded {\n        2001:db8::10/64\n    }\n",
            "    unicast_peer {\n        10.0.0.2\n    }\n",
        ] {
            assert!(text.contains(part), "{part} in\n{text}");
        }
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn a_program_others_can_change_is_named() {
        assert_eq!(not_only_roots(Path::new("/usr/bin")), None);
        let own = tempfile::tempdir().expect("tempdir");
        let program = own.path().join("ditchddos");
        std::fs::write(&program, "").expect("write");
        assert!(not_only_roots(&program).is_some());
    }
}
