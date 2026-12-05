//! Short attacks against a node's own listeners: slowloris, a slow body, HTTP/2 rapid reset and
//! a scripted bot. Each says whether the limit meant for it acted.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;

pub const MAX_SECS: u64 = 30;
pub const MAX_RATE: u32 = 500;
pub const MAX_CONNECTIONS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Slowloris,
    SlowBody,
    H2RapidReset,
    Bot,
}

impl Check {
    pub const ALL: [Self; 4] = [
        Self::Slowloris,
        Self::SlowBody,
        Self::H2RapidReset,
        Self::Bot,
    ];

    const fn index(self) -> u8 {
        match self {
            Self::Slowloris => 1,
            Self::SlowBody => 2,
            Self::H2RapidReset => 3,
            Self::Bot => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The limit stopped the attack.
    Acted,
    /// The attack ran to its cap untouched.
    NotActed,
    /// The check could not run, or was stopped.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: Check,
    pub outcome: Outcome,
    pub detail: String,
    pub millis: u64,
}

/// Where the checks aim. `loopback` sends each check from its own 127.77.0.0/16 address, so
/// that what one check earns, a ban included, never lands on another or on 127.0.0.1.
#[derive(Debug, Clone)]
pub struct Target {
    pub http: SocketAddr,
    pub https: Option<SocketAddr>,
    pub host: String,
    pub loopback: bool,
}

fn source(target: &Target, addr: SocketAddr, check: Check, connection: usize) -> Option<IpAddr> {
    if !target.loopback || !addr.is_ipv4() || !addr.ip().is_loopback() {
        return None;
    }
    let low = u8::try_from(connection % 250 + 2).unwrap_or(2);
    Some(IpAddr::V4(Ipv4Addr::new(127, 77, check.index(), low)))
}

async fn connect(
    target: &Target,
    addr: SocketAddr,
    check: Check,
    connection: usize,
) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(ip) = source(target, addr, check, connection) {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    tokio::time::timeout(Duration::from_secs(5), socket.connect(addr))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

fn stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow()
}

/// Keeps `connections` sockets open, each writing `line` every `every`, and counts how many the
/// server closed within the cap.
async fn trickle(
    target: &Target,
    check: Check,
    opening: String,
    line: &'static [u8],
    connections: usize,
    stop: &watch::Receiver<bool>,
) -> (Outcome, String) {
    let deadline = Instant::now() + Duration::from_secs(MAX_SECS - 5);
    let mut tasks = Vec::new();
    for index in 0..connections.min(MAX_CONNECTIONS) {
        let Ok(mut stream) = connect(target, target.http, check, index).await else {
            continue;
        };
        let opening = opening.clone();
        let mut stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            if stream.write_all(opening.as_bytes()).await.is_err() {
                return Some(Instant::now());
            }
            let mut buffer = [0u8; 512];
            loop {
                let wait = tokio::time::sleep(Duration::from_secs(2));
                tokio::select! {
                    () = wait => {
                        if Instant::now() >= deadline {
                            return None;
                        }
                        if stream.write_all(line).await.is_err() {
                            return Some(Instant::now());
                        }
                    }
                    read = stream.read(&mut buffer) => {
                        // Any answer to an unfinished request, or a close, is the server giving up.
                        if matches!(read, Ok(_) | Err(_)) {
                            return Some(Instant::now());
                        }
                    }
                    _ = stop.changed() => return None,
                }
            }
        }));
    }
    if tasks.is_empty() {
        return (
            Outcome::Skipped,
            "no connection could be opened".to_string(),
        );
    }
    let opened = tasks.len();
    let mut closed = 0;
    for task in tasks {
        if matches!(task.await, Ok(Some(_))) {
            closed += 1;
        }
    }
    if stopped(stop) {
        return (Outcome::Skipped, "stopped".to_string());
    }
    let detail = format!(
        "{closed} of {opened} connections closed by the server within {} s",
        MAX_SECS - 5
    );
    if closed * 2 > opened {
        (Outcome::Acted, detail)
    } else {
        (Outcome::NotActed, detail)
    }
}

async fn slowloris(target: &Target, stop: &watch::Receiver<bool>) -> (Outcome, String) {
    let opening = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\n",
        target.host
    );
    trickle(
        target,
        Check::Slowloris,
        opening,
        b"X-Wait: 1\r\n",
        50,
        stop,
    )
    .await
}

async fn slow_body(target: &Target, stop: &watch::Receiver<bool>) -> (Outcome, String) {
    let opening = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000\r\n\r\n",
        target.host
    );
    trickle(target, Check::SlowBody, opening, b"a", 50, stop).await
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = u32::try_from(payload.len()).unwrap_or(0);
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn reset_burst(out: &mut Vec<u8>, stream_id: u32, block: &[u8]) {
    out.clear();
    frame(out, 1, 0x05, stream_id, block);
    frame(out, 3, 0, stream_id, &8u32.to_be_bytes());
}

/// `GET /` with a literal `:authority`, none of it indexed.
fn request_block(host: &str) -> Vec<u8> {
    let mut out = vec![0x82, 0x87, 0x84, 0x01];
    let length = u8::try_from(host.len().min(126)).unwrap_or(0);
    out.push(length);
    out.extend_from_slice(&host.as_bytes()[..usize::from(length)]);
    out
}

async fn tls(
    target: &Target,
    addr: SocketAddr,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut config =
        rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::AcceptAnyServerCert))
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let stream = connect(target, addr, Check::H2RapidReset, 0)
        .await
        .map_err(|err| err.to_string())?;
    let name = rustls_pki_types::ServerName::try_from(target.host.clone())
        .map_err(|err| err.to_string())?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|err| err.to_string())?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err("the listener did not offer HTTP/2".to_string());
    }
    Ok(stream)
}

/// Reads frames until a GOAWAY or a close; `true` for either.
async fn ended(reader: &mut (impl AsyncRead + Unpin)) -> bool {
    let mut header = [0u8; 9];
    loop {
        if reader.read_exact(&mut header).await.is_err() {
            return true;
        }
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        if header[3] == 7 {
            return true;
        }
        let mut skip = vec![0u8; length.min(1 << 20)];
        if reader.read_exact(&mut skip).await.is_err() {
            return true;
        }
    }
}

async fn rapid_reset(target: &Target, stop: &watch::Receiver<bool>) -> (Outcome, String) {
    let Some(addr) = target.https else {
        return (Outcome::Skipped, "no HTTPS listener".to_string());
    };
    let stream = match tls(target, addr).await {
        Ok(stream) => stream,
        Err(err) => return (Outcome::Skipped, format!("no HTTP/2 connection: {err}")),
    };
    let (mut reader, mut writer) = tokio::io::split(stream);
    let watcher = tokio::spawn(async move { ended(&mut reader).await });
    let mut opening = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut opening, 4, 0, 0, &[]);
    if writer.write_all(&opening).await.is_err() {
        return (
            Outcome::Skipped,
            "the connection closed at once".to_string(),
        );
    }
    let block = request_block(&target.host);
    let start = Instant::now();
    let mut sent = 0u32;
    let mut stream_id = 1u32;
    let pace = Duration::from_secs(1) / MAX_RATE;
    let mut burst = Vec::with_capacity(2 * 9 + block.len() + 4);
    while start.elapsed() < Duration::from_secs(MAX_SECS - 10) && !stopped(stop) {
        if watcher.is_finished() {
            break;
        }
        reset_burst(&mut burst, stream_id, &block);
        if writer.write_all(&burst).await.is_err() {
            break;
        }
        sent += 1;
        stream_id += 2;
        tokio::time::sleep(pace).await;
    }
    let closed = watcher.is_finished()
        || tokio::time::timeout(Duration::from_secs(2), watcher)
            .await
            .is_ok_and(|ended| ended.unwrap_or(true));
    if stopped(stop) {
        return (Outcome::Skipped, "stopped".to_string());
    }
    let detail = format!(
        "{sent} streams opened and reset in {:.1} s",
        start.elapsed().as_secs_f64()
    );
    if closed {
        (
            Outcome::Acted,
            format!("{detail}; the server ended the connection"),
        )
    } else {
        (
            Outcome::NotActed,
            format!("{detail}; the connection stayed open"),
        )
    }
}

async fn bot(target: &Target, stop: &watch::Receiver<bool>) -> (Outcome, String) {
    let request = format!(
        "GET /?q=bot HTTP/1.1\r\nHost: {}\r\nUser-Agent: python-requests/2.31.0\r\nAccept: */*\r\n\r\n",
        target.host
    );
    let mut statuses = std::collections::BTreeMap::<u16, u32>::new();
    let mut refused = 0u32;
    let pace = Duration::from_millis(20);
    for index in 0..200usize {
        if stopped(stop) {
            return (Outcome::Skipped, "stopped".to_string());
        }
        let answer = async {
            let mut stream = connect(target, target.http, Check::Bot, 0).await?;
            stream.write_all(request.as_bytes()).await?;
            let mut head = [0u8; 16];
            stream.read_exact(&mut head[..12]).await?;
            Ok::<_, std::io::Error>(
                std::str::from_utf8(&head[9..12])
                    .ok()
                    .and_then(|code| code.parse::<u16>().ok()),
            )
        };
        match tokio::time::timeout(Duration::from_secs(5), answer).await {
            Ok(Ok(Some(status))) => *statuses.entry(status).or_default() += 1,
            _ => refused += 1,
        }
        if index % 10 == 9 && (refused > 0 || statuses.keys().any(|status| *status >= 400)) {
            break;
        }
        tokio::time::sleep(pace).await;
    }
    let stopped_by = statuses
        .iter()
        .filter(|(status, _)| matches!(**status, 403 | 429 | 503))
        .map(|(_, count)| count)
        .sum::<u32>()
        + refused;
    let detail = format!(
        "answers {}{}",
        statuses
            .iter()
            .map(|(status, count)| format!("{status}×{count}"))
            .collect::<Vec<_>>()
            .join(", "),
        if refused > 0 {
            format!(", {refused} refused or reset")
        } else {
            String::new()
        }
    );
    if stopped_by > 0 {
        (Outcome::Acted, detail)
    } else {
        (Outcome::NotActed, detail)
    }
}

/// Runs `checks` one after another, never longer than [`MAX_SECS`] each, until `stop` is set.
pub async fn run(
    target: &Target,
    checks: &[Check],
    stop: watch::Receiver<bool>,
    progress: impl Fn(CheckResult),
) {
    for &check in checks {
        let start = Instant::now();
        let (outcome, detail) = if stopped(&stop) {
            (Outcome::Skipped, "stopped".to_string())
        } else {
            let run = async {
                match check {
                    Check::Slowloris => slowloris(target, &stop).await,
                    Check::SlowBody => slow_body(target, &stop).await,
                    Check::H2RapidReset => rapid_reset(target, &stop).await,
                    Check::Bot => bot(target, &stop).await,
                }
            };
            tokio::time::timeout(Duration::from_secs(MAX_SECS), run)
                .await
                .unwrap_or((
                    Outcome::NotActed,
                    format!("still running after {MAX_SECS} s"),
                ))
        };
        progress(CheckResult {
            check,
            outcome,
            detail,
            millis: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }
}

/// Sends a plain request every second, and sets `stop` after three without an answer.
pub fn spawn_watchdog(target: Target, stop: watch::Sender<bool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: ditchddos-check\r\nConnection: close\r\n\r\n",
            target.host
        );
        let mut misses = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if *stop.borrow() {
                return;
            }
            let probe = async {
                let mut stream = TcpStream::connect(target.http).await?;
                stream.write_all(request.as_bytes()).await?;
                let mut head = [0u8; 12];
                stream.read_exact(&mut head).await.map(|_| ())
            };
            match tokio::time::timeout(Duration::from_secs(3), probe).await {
                Ok(Ok(())) => misses = 0,
                _ => misses += 1,
            }
            if misses >= 3 {
                tracing::warn!(
                    "The protection check stopped: the node stopped answering its own probes"
                );
                let _ = stop.send(true);
                return;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_checks_use_their_own_sources() {
        let target = Target {
            http: "127.0.0.1:80".parse().unwrap(),
            https: None,
            host: "a.test".into(),
            loopback: true,
        };
        let http = target.http;
        assert_eq!(
            source(&target, http, Check::Bot, 3),
            Some("127.77.4.5".parse().unwrap())
        );
        assert_ne!(
            source(&target, http, Check::Slowloris, 0),
            source(&target, http, Check::SlowBody, 0)
        );
        let v6 = "[::1]:443".parse().unwrap();
        assert_eq!(source(&target, v6, Check::Bot, 3), None);
        let remote = Target {
            http: "192.0.2.1:80".parse().unwrap(),
            ..target
        };
        assert_eq!(source(&remote, remote.http, Check::Bot, 3), None);
        let mut out = Vec::new();
        frame(&mut out, 3, 0, 5, &8u32.to_be_bytes());
        assert_eq!(out, [0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 8]);
    }

    #[test]
    fn a_reused_reset_burst_matches_a_fresh_one() {
        let block = request_block("a.test");
        let mut fresh = Vec::new();
        frame(&mut fresh, 1, 0x05, 7, &block);
        frame(&mut fresh, 3, 0, 7, &8u32.to_be_bytes());
        let mut reused = Vec::new();
        reset_burst(&mut reused, 5, &block);
        reset_burst(&mut reused, 7, &block);
        assert_eq!(reused, fresh);
    }

    #[tokio::test]
    async fn an_ipv6_loopback_listener_is_reached() {
        // Hosts without IPv6 loopback have nothing to check.
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let addr = listener.local_addr().unwrap();
        let target = Target {
            http: addr,
            https: None,
            host: "a.test".into(),
            loopback: true,
        };
        assert!(connect(&target, addr, Check::Bot, 0).await.is_ok());
    }
}
