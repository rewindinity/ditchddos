use super::{ACME_CHALLENGE_PREFIX, AcmeChallengeStore};
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const MAX_CONNECTIONS: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Answers `/.well-known/acme-challenge/` and nothing else, for as long as it is held.
pub(super) struct Responder {
    task: JoinHandle<()>,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn answer(req: &Request<Incoming>, store: &AcmeChallengeStore) -> Response<Full<Bytes>> {
    let key_auth = req
        .uri()
        .path()
        .strip_prefix(ACME_CHALLENGE_PREFIX)
        .filter(|_| matches!(*req.method(), Method::GET | Method::HEAD))
        .and_then(|token| store.get(token));
    let (status, body) = match key_auth {
        Some(key_auth) => (StatusCode::OK, key_auth),
        None => (StatusCode::NOT_FOUND, Bytes::from_static(b"Not Found\n")),
    };
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

impl Responder {
    pub(super) async fn bind(
        addr: SocketAddr,
        store: Arc<AcmeChallengeStore>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    let _permit = permit;
                    let service = service_fn(move |req: Request<Incoming>| {
                        let response = answer(&req, &store);
                        async move { Ok::<_, Infallible>(response) }
                    });
                    let serve = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service);
                    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, serve).await;
                });
            }
        });
        Ok(Self { task })
    }
}
