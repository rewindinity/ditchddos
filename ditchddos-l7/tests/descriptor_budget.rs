use bytes::Bytes;
use ditchddos_l7::config::{ConfigEngine, DitchConfig, DomainConfig};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;

const HOST: &str = "files.example.com";
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0";

/// Soft limit 640: 192 client connections, and 192 descriptors for streamed files and backends.
fn lower_nofile() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only read or write the struct they are given.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit), 0);
        limit.rlim_cur = 640.min(limit.rlim_max);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_past_the_descriptor_budget_are_refused_without_opening_one() {
    lower_nofile();
    let tmp = tempfile::tempdir().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");
    let root = tmp.path().join("www");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(root.join("big.bin"), vec![1u8; 1024 * 1024]).expect("big");
    std::fs::write(root.join("small.txt"), "small").expect("small");
    let domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": HOST,
        "mode": { "type": "static", "root_dir": root },
    }))
    .expect("domain");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = DitchConfig::default();
    config.domains.push(domain);
    engine.save_local(config).expect("save");
    let server = L7Server::builder(engine)
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("server");
    let addr = server.http_addr();

    let mut held = Vec::new();
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(0)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
            .await
            .expect("h2");
        tokio::spawn(conn);
        let requests = (0..100).map(|_| {
            let mut sender = sender.clone();
            async move {
                let req = Request::get(format!("http://{HOST}/big.bin"))
                    .header("user-agent", UA)
                    .body(Empty::new())
                    .expect("request");
                sender.send_request(req).await.expect("response")
            }
        });
        for response in futures_util::future::join_all(requests).await {
            statuses.push(response.status());
            held.push(response);
        }
    }
    let ok = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    let busy = statuses
        .iter()
        .filter(|s| **s == StatusCode::SERVICE_UNAVAILABLE)
        .count();
    assert_eq!(ok + busy, 300, "{statuses:?}");
    assert!(busy > 0 && ok <= 192, "ok {ok}, busy {busy}");

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(conn);
    let req = Request::get("/small.txt")
        .header("host", HOST)
        .header("user-agent", UA)
        .body(Empty::<Bytes>::new())
        .expect("request");
    let response = sender.send_request(req).await.expect("small");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(body, "small");
    drop(held);
}
