use super::Panel;
use super::tokens::TokenGrant;
use crate::cluster::FileKind;
use crate::server::admin::{ApiResponse, Refusal, read_body, reply};
use http::{Method, Request};
use hyper::body::Incoming;
use serde_json::json;
use std::net::SocketAddr;

impl Panel {
    pub(super) async fn templates_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["templates", name @ ..]) => reply(self.read_template(name).await),
            (&Method::PUT, ["templates", name @ ..]) => reply(self.write_template(name, req).await),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn read_template(&self, name: &[&str]) -> Result<serde_json::Value, Refusal> {
        let name = name.join("/");
        let shown = name.clone();
        let bytes = self
            .on_files(move |files| files.read(FileKind::Template, &name))
            .await
            .map_err(|_| Refusal::not_found(format!("no template named {shown}")))?;
        Ok(json!({ "html": String::from_utf8_lossy(&bytes) }))
    }

    async fn write_template(
        &self,
        name: &[&str],
        req: Request<Incoming>,
    ) -> Result<serde_json::Value, Refusal> {
        let name = name.join("/");
        let bytes = read_body(req.into_body(), FileKind::Template.max_bytes()).await?;
        self.on_files(move |files| files.write(FileKind::Template, &name, &bytes))
            .await?;

        if let Some(local) = &self.context.local {
            local
                .refresh
                .error_pages
                .reload(self.context.engine.snapshot())
                .await;
        }
        self.context.manager.request_sync();
        Ok(json!({}))
    }
}
