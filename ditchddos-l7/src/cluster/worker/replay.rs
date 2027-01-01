use super::ApiState;
use crate::config::normalize_domain;
use crate::replay::{ReplayReport, ReplayRequest};
use crate::server::admin::{Refusal, read_body};
use hyper::body::Incoming;

impl ApiState {
    pub(super) async fn replay(&self, body: Incoming) -> Result<ReplayReport, Refusal> {
        let bytes = read_body(body, super::MAX_CONFIG_BYTES).await?;
        let request: ReplayRequest =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let name = normalize_domain(&request.current).into_owned();
        crate::replay::run_off_reactor(
            &self.context.engine,
            &self.context.watch.under_attack,
            self.context.ip_sets.clone(),
            name,
            request.proposed,
        )
        .await
        .map_err(Refusal::unprocessable)
    }
}
