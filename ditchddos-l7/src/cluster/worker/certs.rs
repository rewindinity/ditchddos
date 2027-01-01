use super::ApiState;
use crate::config::SyncScope;
use crate::server::admin::Refusal;
use crate::tls::{AcmeError, AcmeManager, RenewalStatus};
use http::StatusCode;

impl ApiState {
    fn acme(&self) -> Result<&AcmeManager, Refusal> {
        self.context
            .acme
            .as_deref()
            .ok_or_else(|| Refusal::new(StatusCode::CONFLICT, "this node orders no certificates"))
    }

    pub(super) fn certificates(&self) -> Result<Vec<RenewalStatus>, Refusal> {
        Ok(self.acme()?.renewal_statuses())
    }

    pub(super) async fn renew_certificate(&self, domain: &str) -> Result<RenewalStatus, Refusal> {
        self.takes(SyncScope::Certificates)?;
        self.acme()?
            .renew_now(domain)
            .await
            .map_err(|err| match err {
                AcmeError::NotAcmeDomain { .. } => Refusal::unprocessable(err),
                err => Refusal::new(StatusCode::BAD_GATEWAY, err.to_string()),
            })
    }
}
