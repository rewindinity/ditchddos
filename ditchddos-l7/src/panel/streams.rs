//! TCP and UDP streams.

use super::Panel;
use super::api::json_body;
use crate::config::{StreamConfig, StreamProtocol};
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StreamsUpdate {
    streams: Vec<StreamConfig>,
}

impl Panel {
    pub(super) async fn streams_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["streams"]) => reply(Ok(self.streams_view())),
            (&Method::PUT, ["streams"]) => match json_body(req).await {
                Ok(update) => reply(self.update_streams(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    pub(super) fn streams_view(&self) -> serde_json::Value {
        let config = self.context.engine.snapshot();
        let idle = |protocol| {
            StreamConfig {
                protocol,
                ..StreamConfig::default()
            }
            .idle_timeout()
            .as_secs()
        };
        json!({
            "node_id": config.node_id,
            "streams": config.streams,
            "status": crate::streams::status(&config),
            "defaults": StreamConfig::default(),
            "idle_timeout_secs": {
                "tcp": idle(StreamProtocol::Tcp),
                "udp": idle(StreamProtocol::Udp),
            },
        })
    }

    pub(super) async fn update_streams(
        &self,
        update: StreamsUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            let before = std::mem::replace(&mut config.streams, update.streams);
            crate::config::check_added_streams(config, &before).map_err(Refusal::unprocessable)
        })
        .await?;
        Ok(self.streams_view())
    }
}
