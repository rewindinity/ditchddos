//! Mutated HTTP/1.1 requests through the whole edge to a backend that reads them strictly. What
//! reaches the backend has to be one well-formed request with one length, since anything else is
//! how a request gets smuggled past the WAF. `DITCHDDOS_FUZZ_ROUNDS` sends more.

use ditchddos_l7::config::{ConfigEngine, DitchConfig};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::server::L7Server;
use ditchddos_l7::waf::WafEngine;
use futures_util::StreamExt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

mod common;

/// How long an unfinished request is waited for.
const QUIET: Duration = Duration::from_millis(200);

const SEEDS: &[&str] = &[
    "GET / HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\n\r\n",
    "GET /a/%2e%2e/b?x=1&y=%00 HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nCookie: a=b; c=d\r\nRange: bytes=0-4\r\n\r\n",
    "GET http://fuzz.test/abs HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nConnection: keep-alive, x-a\r\nX-A: 1\r\n\r\nGET /second HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\n\r\n",
    "POST /form HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\na=1&b=hello",
    "POST /chunks HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nTrailer: x\r\n\r\n",
    "POST /both HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "POST /twice HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
    "POST /spaced HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nTransfer-Encoding : chunked\r\nTransfer-Encoding:\tchunked, identity\r\nContent-Length: +5\r\n\r\nhello",
    "POST /multi HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 63\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--b--\r\n",
    "POST /json HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: 13\r\n\r\n{\"a\":[1,\"b\"]}",
    "GET /ws HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\u{81}\u{85}",
    "OPTIONS * HTTP/1.1\r\nHost: fuzz.test\r\nUser-Agent: a\r\nX-Forwarded-For: 192.0.2.1\r\nForwarded: for=\"[2001:db8::1]\"\r\n\r\n",
];

/// Bytes that separate, end or hide things in HTTP.
const TOKENS: &[&str] = &[
    "\r\n",
    "\n",
    "\r",
    "\r\n\r\n",
    " ",
    "\t",
    ":",
    ";",
    ",",
    "\0",
    "\u{b}",
    "%0d%0a",
    "0\r\n\r\n",
    "Content-Length: 0\r\n",
    "Transfer-Encoding: chunked\r\n",
    "ffffffffffffffff",
    "GET /x HTTP/1.1\r\n",
    " HTTP/1.0",
    "chunked",
    "-1",
    "0x5",
    "Host: other\r\n",
];

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits") % limit.max(1)
    }
}

fn mutated(random: &mut Random) -> Vec<u8> {
    let mut input = SEEDS[random.below(SEEDS.len())].as_bytes().to_vec();
    for _ in 0..random.below(4) {
        let at = random.below(input.len());
        match random.below(6) {
            0 if !input.is_empty() => input[at] = u8::try_from(random.below(256)).expect("a byte"),
            1 => input.truncate(at),
            2 => {
                let end = (at + 1 + random.below(24)).min(input.len());
                input.drain(at..end);
            }
            3 => {
                let end = (at + 1 + random.below(40)).min(input.len());
                let again = input[at..end].to_vec();
                input.splice(at..at, again);
            }
            _ => {
                let token = TOKENS[random.below(TOKENS.len())];
                input.splice(at..at, token.bytes());
            }
        }
    }
    input
}

#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    broken: Mutex<Vec<String>>,
}

/// Reads requests as strictly as the RFC allows. `Err` names what a lenient server could have
/// read in another way.
async fn read_request(input: &mut BufReader<TcpStream>) -> Result<bool, String> {
    async fn line(input: &mut BufReader<TcpStream>) -> Result<String, String> {
        let mut raw = Vec::new();
        input
            .read_until(b'\n', &mut raw)
            .await
            .map_err(|err| format!("closed: {err}"))?;
        if raw.is_empty() {
            return Ok(String::new());
        }
        let text = raw.strip_suffix(b"\r\n").ok_or_else(|| {
            format!(
                "closed: a line without CRLF: {:?}",
                raw.escape_ascii().to_string()
            )
        })?;
        if text.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            return Err(format!(
                "a control character in {:?}",
                text.escape_ascii().to_string()
            ));
        }
        Ok(String::from_utf8_lossy(text).into_owned() + "\n")
    }

    let first = line(input).await?;
    if first.is_empty() {
        return Ok(false);
    }
    let parts: Vec<&str> = first.trim_end_matches('\n').split(' ').collect();
    if parts.len() != 3
        || parts[2] != "HTTP/1.1"
        || !parts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(format!("not a request line: {first:?}"));
    }
    if !(parts[1].starts_with('/') || parts[1] == "*") {
        return Err(format!("a target that is no path: {first:?}"));
    }
    let (mut lengths, mut encodings, mut hosts) = (Vec::new(), Vec::new(), 0);
    loop {
        let header = line(input).await?;
        let header = header.trim_end_matches('\n');
        if header.is_empty() {
            break;
        }
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| format!("no header: {header:?}"))?;
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(format!("a header name with a blank: {header:?}"));
        }
        match name.to_ascii_lowercase().as_str() {
            "content-length" => lengths.push(value.trim().to_string()),
            "transfer-encoding" => encodings.push(value.trim().to_ascii_lowercase()),
            "host" => hosts += 1,
            _ => {}
        }
    }
    if hosts != 1 {
        return Err(format!("{hosts} Host headers after {first:?}"));
    }
    match (lengths.as_slice(), encodings.as_slice()) {
        ([], []) => {}
        ([length], []) => {
            let length: usize = Some(length)
                .filter(|raw| raw.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|raw| raw.parse().ok())
                .ok_or_else(|| format!("the length {length:?}"))?;
            let mut body = vec![0; length];
            input
                .read_exact(&mut body)
                .await
                .map_err(|err| format!("closed: {err}"))?;
        }
        ([], [encoding]) if encoding == "chunked" => loop {
            let size = line(input).await?;
            let size = usize::from_str_radix(size.trim(), 16)
                .map_err(|_| format!("the chunk size {size:?}"))?;
            if size == 0 {
                // Trailers, if any.
                while line(input).await?.len() > 1 {}
                break;
            }
            let mut chunk = vec![0; size + 2];
            input
                .read_exact(&mut chunk)
                .await
                .map_err(|err| format!("closed: {err}"))?;
            if !chunk.ends_with(b"\r\n") {
                return Err("a chunk longer than its size".to_string());
            }
        },
        other => return Err(format!("two lengths: {other:?}")),
    }
    Ok(true)
}

async fn strict_backend() -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Seen::default());
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&shared);
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                loop {
                    match read_request(&mut stream).await {
                        Ok(true) => {
                            seen.requests.fetch_add(1, Ordering::Relaxed);
                            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                            if stream.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                        // The edge gives up a request whose client went away halfway.
                        Ok(false) => return,
                        Err(why) if why.starts_with("closed") => return,
                        Err(why) => {
                            seen.broken.lock().expect("lock").push(why);
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// Closing the sending half would give up the request, so the connection stays open for as long as
/// answers come.
async fn exchange(edge: SocketAddr, client: usize, input: &[u8]) -> Vec<u8> {
    // One client sending all of this would soon be refused before anything is parsed.
    let source = format!("127.1.{}.{}", client / 200 % 250, client % 200 + 1);
    let mut stream = common::connect_from(&source, edge).await;
    let mut reply = Vec::new();
    let _ = stream.write_all(input).await;
    let mut chunk = [0; 4096];
    while let Ok(Ok(read @ 1..)) = tokio::time::timeout(QUIET, stream.read(&mut chunk)).await {
        reply.extend_from_slice(&chunk[..read]);
    }
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_but_whole_requests_reaches_the_backend() {
    let rounds: usize = std::env::var("DITCHDDOS_FUZZ_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(1500);
    let (backend, seen) = strict_backend().await;
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("directories");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let domain = serde_json::from_value(serde_json::json!({
        "domain": "fuzz.test",
        "tls": { "mode": "none" },
        "mode": { "type": "proxy", "backend_url": format!("http://{backend}") },
        "optimization": { "cache_enabled": false },
        // Everything is parsed and nothing stops a request on the way, or bans its sender.
        "waf": {
            "anti_bot": { "enabled": false },
            "rate_limit": { "enabled": false },
            "crs": { "mode": "log" },
            "path_filter": { "enabled": false },
        },
    }))
    .expect("domain");
    let mut config = DitchConfig {
        domains: vec![domain],
        ..DitchConfig::default()
    };
    // This looks like an attack, and a challenge would end the test.
    config.under_attack.auto = false;
    engine.save_local(config).expect("save config");
    let ip_sets = IpSetManager::load_from_layout(&layout)
        .await
        .expect("load IP sets");
    let server = L7Server::builder(engine)
        .ip_sets(ip_sets.clone())
        .waf_engine(WafEngine::standard(ip_sets))
        .http_bind("127.0.0.1:0".parse().expect("addr"))
        .https_bind("127.0.0.1:0".parse().expect("addr"))
        .bind_and_spawn()
        .await
        .expect("bind edge");
    let edge = server.http_addr();

    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let inputs: Vec<Vec<u8>> = SEEDS
        .iter()
        .map(|seed| seed.as_bytes().to_vec())
        .chain((0..rounds).map(|_| mutated(&mut random)))
        .collect();
    let answered = futures_util::stream::iter(&inputs)
        .enumerate()
        .map(|(client, input)| async move {
            let reply = exchange(edge, client, input).await;
            assert!(
                reply.is_empty() || reply.starts_with(b"HTTP/1."),
                "{:?} answered with {:?}",
                input.escape_ascii().to_string(),
                reply.escape_ascii().to_string()
            );
            usize::from(!reply.is_empty())
        })
        .buffer_unordered(96)
        .fold(0, |sum, answered| async move { sum + answered })
        .await;

    let broken = seen.broken.lock().expect("lock").clone();
    assert!(broken.is_empty(), "{broken:#?}");
    let reached = seen.requests.load(Ordering::Relaxed);
    eprintln!(
        "{} sent, {answered} answered, {reached} requests reached the backend",
        inputs.len()
    );
    assert!(reached > rounds / 5, "only {reached} got through");
    let last = exchange(edge, inputs.len(), SEEDS[0].as_bytes()).await;
    assert!(last.starts_with(b"HTTP/1.1 200"), "{}", last.escape_ascii());
    server.shutdown().await;
}
