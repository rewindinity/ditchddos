use super::{ApiState, Done};
use crate::config::SyncScope;
use crate::notify::NodeReport;
use crate::server::admin::{Refusal, read_body};
use http::StatusCode;
use hyper::body::Incoming;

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
