use super::{ApiState, Done};
use crate::config::{ClusterConfig, SyncScope};
use crate::notify::NodeReport;
use crate::server::admin::{Refusal, read_body};
use http::StatusCode;
use hyper::body::Incoming;
use std::net::{IpAddr, SocketAddr};

/// Whether a source connecting from `peer` may have this node attack `target`. Never this host:
/// checks over loopback start from its own panel. A source limited to some scopes gets no say
/// over other machines either, only over itself and the nodes named here by address.
fn may_target(cluster: &ClusterConfig, peer: IpAddr, target: SocketAddr) -> bool {
    let ip = target.ip().to_canonical();
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || link_local
        || crate::net::is_admin_listener(target)
    {
        return false;
    }
    let everything = cluster
        .accept
        .as_ref()
        .is_none_or(|accept| SyncScope::ALL.iter().all(|scope| accept.contains(scope)));
    everything || peer.to_canonical() == ip || crate::cluster::names_address(cluster, ip)
}

impl ApiState {
    /// Refuses a request about what `scope` covers on a node that does not take it: that part is
    /// the node's own, not its source's.
    pub(super) fn takes(&self, scope: SyncScope) -> Result<(), Refusal> {
        let config = self.context.engine.load();
        if crate::cluster::scopes::accepted(&config).contains(&scope) {
            return Ok(());
        }
        Err(Refusal::new(
            StatusCode::FORBIDDEN,
            format!("this node does not take {scope}"),
        ))
    }

    pub(super) async fn purge_cache(&self, domain: &str, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 64 * 1024).await?;
        if bytes.is_empty() {
            self.context
                .cache
                .invalidate_domain_off_reactor(domain)
                .await;
        } else {
            let target: crate::optimization::PurgeRequest =
                serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
            self.context.cache.purge_off_reactor(domain, &target).await;
        }
        Ok(Done {})
    }

    /// Only checks against another node; the L3 self-test and loopback checks start from the
    /// node's own panel.
    pub(super) async fn start_simulation(
        &self,
        body: Incoming,
        peer: IpAddr,
    ) -> Result<(), Refusal> {
        let bytes = read_body(body, 16 * 1024).await?;
        let request: crate::simulation::RemoteRequest =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let config = self.context.engine.snapshot();
        if let Some(refused) = std::iter::once(request.http)
            .chain(request.https)
            .find(|target| !may_target(&config.cluster, peer, *target))
        {
            return Err(Refusal::unprocessable(format!(
                "this node runs no protection check against {}",
                refused.ip()
            )));
        }
        request
            .start()
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    pub(super) fn report(&self) -> NodeReport {
        let config = self.context.engine.load();
        self.context.watch.report(
            &config,
            self.context.acme.as_deref(),
            Some(&self.context.certs),
            self.context.xdp_active,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_reaches_other_nodes_and_never_this_host() {
        let peer: IpAddr = "10.8.0.1".parse().expect("peer");
        let allowed = |cluster: &ClusterConfig, target: &str| {
            may_target(
                cluster,
                peer,
                SocketAddr::new(target.parse().expect("ip"), 80),
            )
        };
        let mut cluster = ClusterConfig::default();
        for whole in [None, Some(SyncScope::ALL.to_vec())] {
            cluster.accept = whole;
            assert!(allowed(&cluster, "10.8.0.1"));
            assert!(allowed(&cluster, "192.168.1.7"), "a node on the LAN");
            for local in [
                "127.0.0.1",
                "::1",
                "::ffff:127.0.0.1",
                "0.0.0.0",
                "169.254.169.254",
                "fe80::1",
                "224.0.0.1",
            ] {
                assert!(!allowed(&cluster, local), "{local}");
            }
        }

        cluster.accept = Some(vec![SyncScope::Waf]);
        cluster.worker_nodes = vec!["https://10.8.0.9:9443".into()];
        assert!(allowed(&cluster, "10.8.0.1"), "the source itself");
        assert!(allowed(&cluster, "10.8.0.9"), "a node named here");
        assert!(!allowed(&cluster, "192.168.1.7"));
        assert!(!allowed(&cluster, "203.0.113.9"));
    }
}
