use super::{ACME_CHALLENGE_PREFIX, AcmeChallengeStore};
use crate::server::admin::{AdminLimits, Slots};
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
/// A certificate authority asks from several addresses, once or twice from each.
const MAX_PER_ADDRESS: usize = 4;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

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
        let slots = Arc::new(Slots::new(AdminLimits {
            per_address: MAX_PER_ADDRESS,
            ..AdminLimits::shared(MAX_CONNECTIONS, false)
        }));
        let task = tokio::spawn(async move {
            let mut accept_errors = crate::net::AcceptErrors::default();
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        accept_errors.handle(&err, "ACME HTTP-01").await;
                        continue;
                    }
                };
                let Some(slot) = slots.take(peer.ip(), false) else {
                    continue;
                };
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    let _slot = slot;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpSocket, TcpStream};

    #[tokio::test]
    async fn one_address_cannot_keep_the_authority_out() {
        let store = Arc::new(AcmeChallengeStore::default());
        store.insert("token", "token.thumbprint");
        let free = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = free.local_addr().expect("address");
        drop(free);
        let _responder = Responder::bind(addr, store).await.expect("responder");

        let mut idle = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            idle.push(TcpStream::connect(addr).await.expect("connect"));
        }
        let socket = TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.2:0".parse().expect("address"))
            .expect("bind");
        let mut authority = socket.connect(addr).await.expect("connect");
        authority
            .write_all(b"GET /.well-known/acme-challenge/token HTTP/1.1\r\nhost: a\r\n\r\n")
            .await
            .expect("send");
        let mut answer = String::new();
        authority.read_to_string(&mut answer).await.expect("answer");
        assert!(answer.ends_with("token.thumbprint"), "{answer}");
    }
}
