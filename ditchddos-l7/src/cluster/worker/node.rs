use super::{ApiState, Done};
use crate::notify::NodeReport;
use crate::server::admin::{Refusal, read_body};
use http::StatusCode;
use hyper::body::Incoming;

impl ApiState {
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
    pub(super) async fn start_simulation(&self, body: Incoming) -> Result<(), Refusal> {
        let bytes = read_body(body, 16 * 1024).await?;
        let request: crate::simulation::RemoteRequest =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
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
