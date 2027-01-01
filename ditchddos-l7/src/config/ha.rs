use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_ADDRESSES: usize = 32;

/// High availability of this node: addresses that move to another node when this one fails, and
/// networks announced to routers for as long as this one works. Local to the node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HaConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrrp: Option<VrrpConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anycast: Option<AnycastConfig>,
}

/// What `ditchddos ha keepalived` writes keepalived's configuration from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VrrpConfig {
    /// With their prefix length: `203.0.113.10/24`. The same on every node.
    pub addresses: Vec<String>,
    pub interface: String,
    /// The same on every node of the group, and no other group's on that network.
    pub router_id: u8,
    /// The working node with the highest one holds the addresses.
    pub priority: u8,
    /// The other nodes' own addresses.
    pub peers: Vec<IpAddr>,
    /// This node's own address, which its peers name.
    pub source: IpAddr,
    /// Whether a node with a higher priority takes the addresses back once it works again, which
    /// breaks the open connections a second time.
    #[serde(default)]
    pub preempt: bool,
}

/// Uses the sessions of `defense.upstream.bgp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnycastConfig {
    pub networks: Vec<IpNetwork>,
    /// Where routers send the traffic. `None` is `defense.upstream.bgp.router_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_v4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_v6: Option<Ipv6Addr>,
}

/// The address and prefix length of `203.0.113.10/24`.
fn address(raw: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = raw.split_once('/')?;
    let (address, length): (IpAddr, u8) = (address.parse().ok()?, length.parse().ok()?);
    let longest = if address.is_ipv4() { 32 } else { 128 };
    (length > 0 && length <= longest && !address.is_unspecified() && !address.is_multicast())
        .then_some((address, length))
}

impl VrrpConfig {
    pub fn parsed(&self) -> impl Iterator<Item = (IpAddr, u8)> + '_ {
        self.addresses.iter().filter_map(|raw| address(raw))
    }

    fn validate(&self) -> Result<(), String> {
        let name = "ha.vrrp";
        if self.addresses.is_empty() || self.addresses.len() > MAX_ADDRESSES {
            return Err(format!(
                "{name}.addresses holds between 1 and {MAX_ADDRESSES} addresses"
            ));
        }
        if let Some(bad) = self.addresses.iter().find(|raw| address(raw).is_none()) {
            return Err(format!(
                "{name}.addresses: `{bad}` is not an address with its prefix length, such as \
                 203.0.113.10/24"
            ));
        }
        // It goes into a file that root's keepalived reads.
        if self.interface.is_empty()
            || self.interface.len() > 15
            || !self
                .interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(format!("{name}.interface is not an interface name"));
        }
        if self.router_id == 0 {
            return Err(format!("{name}.router_id must be 1 to 255"));
        }
        if matches!(self.priority, 0 | 255) {
            return Err(format!("{name}.priority must be 1 to 254"));
        }
        if self.peers.is_empty() || self.peers.len() > MAX_ADDRESSES {
            return Err(format!("{name}.peers names the other nodes' addresses"));
        }
        for peer in &self.peers {
            if peer.is_ipv4() != self.source.is_ipv4() || *peer == self.source {
                return Err(format!(
                    "{name}.peers: {peer} must be another node, of the same IP version as `source`"
                ));
            }
        }
        if self
            .parsed()
            .any(|(address, _)| address == self.source || self.peers.contains(&address))
        {
            return Err(format!(
                "{name}: `source` and `peers` are the nodes' own addresses, not the ones that move"
            ));
        }
        Ok(())
    }
}

impl HaConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// # Errors
    /// Says which setting cannot work.
    pub fn validate(&self, bgp: Option<&super::BgpConfig>) -> Result<(), String> {
        if let Some(vrrp) = &self.vrrp {
            vrrp.validate()?;
        }
        let Some(anycast) = &self.anycast else {
            return Ok(());
        };
        let name = "ha.anycast";
        if bgp.is_none() {
            return Err(format!(
                "{name} needs a BGP session in defense.upstream.bgp"
            ));
        }
        if anycast.networks.is_empty() || anycast.networks.len() > MAX_ADDRESSES {
            return Err(format!(
                "{name}.networks holds between 1 and {MAX_ADDRESSES} networks"
            ));
        }
        for network in &anycast.networks {
            let shortest = if network.is_ipv4() { 8 } else { 19 };
            if network.netmask() < shortest {
                return Err(format!(
                    "{name}.networks: `{network}` is too broad to be yours"
                ));
            }
            if network.is_ipv6() && anycast.next_hop_v6.is_none() {
                return Err(format!("{name}.next_hop_v6 is needed for `{network}`"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vrrp(extra: serde_json::Value) -> Result<(), String> {
        let mut raw = json!({
            "addresses": ["203.0.113.10/24", "2001:db8::10/64"], "interface": "eth0",
            "router_id": 51, "priority": 150, "peers": ["10.0.0.2"], "source": "10.0.0.1",
        });
        raw.as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        serde_json::from_value::<HaConfig>(json!({ "vrrp": raw }))
            .map_err(|err| err.to_string())?
            .validate(None)
    }

    #[test]
    fn only_settings_that_can_work_are_taken() {
        assert_eq!(vrrp(json!({})), Ok(()));
        for bad in [
            json!({ "addresses": [] }),
            json!({ "addresses": ["203.0.113.10"] }),
            json!({ "addresses": ["10.0.0.1/24"] }),
            json!({ "interface": "eth0 }\nx" }),
            json!({ "priority": 255 }),
            json!({ "router_id": 0 }),
            json!({ "peers": [] }),
            json!({ "peers": ["2001:db8::2"] }),
            json!({ "peers": ["10.0.0.1"] }),
        ] {
            assert!(vrrp(bad.clone()).is_err(), "{bad}");
        }
        let anycast: HaConfig =
            serde_json::from_value(json!({ "anycast": { "networks": ["203.0.113.0/24"] } }))
                .expect("config");
        assert!(anycast.validate(None).is_err(), "no session to announce on");
    }
}
