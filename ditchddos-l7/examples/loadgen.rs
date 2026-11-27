use bytes::Bytes;
use clap::{Parser, ValueEnum};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use ip_network::Ipv4Network;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    Http,
    Https,
    TlsHandshake,
}

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, value_enum)]
    mode: Mode,
    #[arg(long)]
    target: SocketAddr,
    /// `Host` header and SNI.
    #[arg(long, default_value = "localhost")]
    host: String,
    #[arg(long, default_value = "/")]
    path: String,
    #[arg(long, default_value_t = 64)]
    connections: usize,
    #[arg(long, default_value_t = 10)]
    duration: u64,
    /// Binds each connection to the next address of this IPv4 range, which must be routed to
    /// this host, for example with `ip route add local RANGE dev lo`.
    #[arg(long)]
    sources: Option<Ipv4Network>,
    /// A new connection for every request instead of keep-alive.
    #[arg(long)]
    fresh: bool,
    /// Pause between requests of one connection.
    #[arg(long, default_value_t = 0)]
    interval_ms: u64,
    #[arg(long, default_value_t = 2000)]
    timeout_ms: u64,
}

#[derive(Default)]
struct Tally {
    statuses: BTreeMap<u16, u64>,
    latencies_us: Vec<u32>,
    connects: u64,
    errors: u64,
}

impl Tally {
    fn merge(&mut self, other: Self) {
        for (status, count) in other.statuses {
            *self.statuses.entry(status).or_default() += count;
        }
        self.latencies_us.extend(other.latencies_us);
        self.connects += other.connects;
        self.errors += other.errors;
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

struct Context {
    args: Args,
    tls: TlsConnector,
    server_name: ServerName<'static>,
    next_source: AtomicUsize,
    deadline: Instant,
    step: Duration,
}

impl Context {
    fn source(&self) -> Option<IpAddr> {
        let range = self.args.sources?;
        let size = 1u64 << (32 - range.netmask());
        let base = u32::from(range.network_address());
        loop {
            let index = self.next_source.fetch_add(1, Ordering::Relaxed) as u64 % size;
            let address = Ipv4Addr::from(base + index as u32);
            let last = address.octets()[3];
            if size < 4 || (last != 0 && last != 255) {
                return Some(IpAddr::V4(address));
            }
        }
    }

    async fn connect(&self) -> std::io::Result<TcpStream> {
        let socket = match self.args.target {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if let Some(source) = self.source() {
            socket.bind(SocketAddr::new(source, 0))?;
        }
        let stream = timeout(self.step, socket.connect(self.args.target))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn open(&self) -> std::io::Result<Box<dyn Stream>> {
        let tcp = self.connect().await?;
        if self.args.mode == Mode::Http {
            return Ok(Box::new(tcp));
        }
        let tls = timeout(self.step, self.tls.connect(self.server_name.clone(), tcp))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        Ok(Box::new(tls))
    }
}

async fn handshakes(ctx: Arc<Context>) -> Tally {
    let mut tally = Tally::default();
    while Instant::now() < ctx.deadline {
        let started = Instant::now();
        match ctx.open().await {
            Ok(_) => {
                tally.connects += 1;
                *tally.statuses.entry(0).or_default() += 1;
                tally
                    .latencies_us
                    .push(u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX));
            }
            Err(_) => tally.errors += 1,
        }
    }
    tally
}

async fn requests(ctx: Arc<Context>) -> Tally {
    let mut tally = Tally::default();
    'connections: while Instant::now() < ctx.deadline {
        let Ok(stream) = ctx.open().await else {
            tally.errors += 1;
            continue;
        };
        tally.connects += 1;
        let Ok((mut sender, connection)) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
        else {
            tally.errors += 1;
            continue;
        };
        tokio::spawn(connection);
        while Instant::now() < ctx.deadline {
            // A server that closed an idle connection has not failed a request.
            if sender.ready().await.is_err() {
                continue 'connections;
            }
            let request = http::Request::get(ctx.args.path.as_str())
                .header(http::header::HOST, ctx.args.host.as_str())
                .header(http::header::USER_AGENT, "ditchddos-loadgen")
                .body(Empty::<Bytes>::new())
                .expect("valid request");
            let started = Instant::now();
            let answered = timeout(ctx.step, async {
                let response = sender.send_request(request).await?;
                let status = response.status().as_u16();
                response.into_body().collect().await?;
                Ok::<_, hyper::Error>(status)
            })
            .await;
            match answered {
                Ok(Ok(status)) => {
                    *tally.statuses.entry(status).or_default() += 1;
                    tally
                        .latencies_us
                        .push(u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX));
                }
                _ => {
                    tally.errors += 1;
                    continue 'connections;
                }
            }
            if ctx.args.interval_ms > 0 {
                tokio::time::sleep(Duration::from_millis(ctx.args.interval_ms)).await;
            }
            if ctx.args.fresh {
                continue 'connections;
            }
        }
    }
    tally
}

fn percentile(sorted: &[u32], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    f64::from(sorted[index]) / 1000.0
}

#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let server_name = ServerName::try_from(args.host.clone()).expect("valid host name");
    let started = Instant::now();
    let ctx = Arc::new(Context {
        deadline: started + Duration::from_secs(args.duration),
        step: Duration::from_millis(args.timeout_ms),
        tls: TlsConnector::from(Arc::new(tls)),
        server_name,
        next_source: AtomicUsize::new(0),
        args,
    });

    let workers: Vec<_> = (0..ctx.args.connections)
        .map(|_| {
            let ctx = Arc::clone(&ctx);
            tokio::spawn(async move {
                match ctx.args.mode {
                    Mode::TlsHandshake => handshakes(ctx).await,
                    Mode::Http | Mode::Https => requests(ctx).await,
                }
            })
        })
        .collect();
    let mut tally = Tally::default();
    for worker in workers {
        tally.merge(worker.await.expect("worker"));
    }
    let elapsed = started.elapsed().as_secs_f64();
    tally.latencies_us.sort_unstable();
    let answered: u64 = tally.statuses.values().sum();
    let statuses: Vec<String> = tally
        .statuses
        .iter()
        .map(|(status, count)| format!("s{status}={count}"))
        .collect();
    println!(
        "seconds={elapsed:.1} answered={answered} per_second={:.0} connects={} errors={} \
         p50_ms={:.2} p99_ms={:.2} {}",
        answered as f64 / elapsed,
        tally.connects,
        tally.errors,
        percentile(&tally.latencies_us, 0.5),
        percentile(&tally.latencies_us, 0.99),
        statuses.join(" ")
    );
}
