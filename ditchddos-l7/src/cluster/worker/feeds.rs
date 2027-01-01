use super::ApiState;
use crate::config::SyncScope;
use crate::server::admin::{Refusal, read_body};
use http::StatusCode;
use hyper::body::Incoming;

impl ApiState {
    pub(super) fn feeds(&self) -> Result<&crate::feeds::Feeds, Refusal> {
        self.context
            .watch
            .feeds
            .as_ref()
            .ok_or_else(|| Refusal::new(StatusCode::CONFLICT, "this node runs no feeds"))
    }

    pub(super) async fn update_feed(
        &self,
        name: &str,
    ) -> Result<Vec<crate::feeds::RunSummary>, Refusal> {
        self.takes(SyncScope::SetsFeeds)?;
        self.feeds()?
            .update_now(Some(name))
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    pub(super) async fn apply_held_feed(
        &self,
        name: &str,
    ) -> Result<crate::feeds::RunRecord, Refusal> {
        self.takes(SyncScope::SetsFeeds)?;
        self.feeds()?
            .apply_held(name)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    pub(super) async fn update_countries(
        &self,
        body: Incoming,
    ) -> Result<crate::feeds::CountriesReport, Refusal> {
        self.takes(SyncScope::SetsGeoAsn)?;
        let bytes = read_body(body, 64 * 1024).await?;
        let codes: Vec<String> = if bytes.is_empty() {
            Vec::new()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };
        let feeds = self.feeds()?;
        feeds
            .start_countries((!codes.is_empty()).then_some(codes))
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
        Ok(feeds.countries_report())
    }

    pub(super) async fn update_asns(
        &self,
        body: Incoming,
    ) -> Result<crate::feeds::AsnsReport, Refusal> {
        self.takes(SyncScope::SetsGeoAsn)?;
        let bytes = read_body(body, 64 * 1024).await?;
        let numbers: Vec<String> = if bytes.is_empty() {
            Vec::new()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };
        let feeds = self.feeds()?;
        feeds
            .start_asns((!numbers.is_empty()).then_some(numbers))
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))?;
        Ok(feeds.asns_report())
    }

    pub(super) async fn apply_held_asn(
        &self,
        name: &str,
    ) -> Result<crate::feeds::RunRecord, Refusal> {
        self.takes(SyncScope::SetsGeoAsn)?;
        self.feeds()?
            .apply_held_asn(name)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    pub(super) async fn apply_held_country(
        &self,
        iso: &str,
    ) -> Result<crate::feeds::RunRecord, Refusal> {
        self.takes(SyncScope::SetsGeoAsn)?;
        self.feeds()?
            .apply_held_country(iso)
            .await
            .map_err(|err| Refusal::new(StatusCode::CONFLICT, err))
    }

    pub(super) fn feed_history(&self, name: &str) -> Result<Vec<crate::feeds::RunRecord>, Refusal> {
        self.feeds()?
            .history(name)
            .ok_or_else(|| Refusal::not_found(format!("no history for `{name}`")))
    }
}
