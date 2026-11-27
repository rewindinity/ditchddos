use super::discord::Message;
use super::outbox::{Attempt, Outbox};
use crate::config::{EmailConfig, SmtpTls};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::ServerName;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// RFC 5321 4.5.3.2 allows a server minutes per reply; this is enough for any working relay.
const REPLY_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REPLY_LINE: u64 = 2048;
const MAX_REPLY_LINES: usize = 64;
pub(crate) const DEFAULT_SPACING: Duration = Duration::from_secs(2);
const CLIENT_NAME: &str = concat!("DitchDDoS/", env!("CARGO_PKG_VERSION"));

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type Session = BufReader<Box<dyn Io>>;

#[derive(Debug)]
enum SmtpError {
    /// A 4xx reply, or the connection failing: worth another try.
    Transient(String),
    Permanent(String),
}

impl From<std::io::Error> for SmtpError {
    fn from(err: std::io::Error) -> Self {
        Self::Transient(err.to_string())
    }
}

#[derive(Clone)]
struct Job {
    config: EmailConfig,
    subject: String,
    body: String,
}

static SYSTEM_ROOTS: LazyLock<Result<Arc<rustls::ClientConfig>, String>> = LazyLock::new(|| {
    rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map(|builder| {
            Arc::new(
                builder
                    .with_root_certificates(crate::tls::system_root_store())
                    .with_no_client_auth(),
            )
        })
        .map_err(|err| err.to_string())
});

/// Sends each email channel's messages from its own queue.
#[derive(Clone)]
pub struct Mailer {
    outbox: Outbox<Job>,
}

impl Default for Mailer {
    fn default() -> Self {
        Self::new(DEFAULT_SPACING, None)
    }
}

impl std::fmt::Debug for Mailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mailer").finish_non_exhaustive()
    }
}

impl Mailer {
    /// `tls` replaces the host's trust store; only tests set it.
    #[must_use]
    pub fn new(spacing: Duration, tls: Option<Arc<rustls::ClientConfig>>) -> Self {
        Self {
            outbox: Outbox::new(
                "email",
                spacing,
                Arc::new(move |job: Job| {
                    let tls = tls.clone();
                    Box::pin(async move {
                        let tls = match tls {
                            Some(tls) => tls,
                            None => match &*SYSTEM_ROOTS {
                                Ok(tls) => Arc::clone(tls),
                                Err(err) => return Attempt::Failed(err.clone()),
                            },
                        };
                        let message = compose(&job, OffsetDateTime::now_utc());
                        match deliver(&job.config, &message, tls).await {
                            Ok(()) => Attempt::Sent,
                            Err(SmtpError::Transient(reason)) => {
                                Attempt::Retry(Duration::ZERO, reason)
                            }
                            Err(SmtpError::Permanent(reason)) => Attempt::Failed(reason),
                        }
                    })
                }),
            ),
        }
    }

    pub fn retain(&self, configured: &[EmailConfig]) {
        self.outbox
            .retain(|name| configured.iter().any(|email| email.name == name));
    }

    pub fn send(&self, config: &EmailConfig, message: &Message) -> bool {
        self.outbox.send(&config.name, job(config, message))
    }

    pub async fn send_and_wait(
        &self,
        config: &EmailConfig,
        message: &Message,
    ) -> Result<(), String> {
        self.outbox
            .send_and_wait(&config.name, job(config, message))
            .await
    }
}

fn job(config: &EmailConfig, message: &Message) -> Job {
    let (subject, body) = message.plain_text();
    Job {
        config: config.clone(),
        subject: format!("[DitchDDoS] {subject}"),
        body: format!("{subject}\n\n{body}\n\n-- \nSent by {CLIENT_NAME}\n"),
    }
}

/// RFC 2047, for a header that holds anything but printable ASCII.
fn encoded_word(text: &str) -> String {
    if text.bytes().all(|b| (0x20..0x7f).contains(&b)) && text.len() <= 60 {
        return text.to_owned();
    }
    // Each word stays under 76 characters and never splits a character.
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in text.chars().filter(|ch| !ch.is_control()) {
        if chunk.len() + ch.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(&chunk)));
    }
    words.join("\r\n ")
}

fn mailbox(display: Option<&str>, address: &str) -> String {
    match display {
        Some(name) if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ') => {
            format!("\"{name}\" <{address}>")
        }
        Some(name) => format!("{} <{address}>", encoded_word(name)),
        None => address.to_owned(),
    }
}

fn rfc5322_date(at: OffsetDateTime) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {} {} {:04} {:02}:{:02}:{:02} +0000",
        DAYS[usize::from(at.weekday().number_days_from_monday())],
        at.day(),
        MONTHS[usize::from(u8::from(at.month()) - 1)],
        at.year(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

fn compose(job: &Job, now: OffsetDateTime) -> String {
    let (display, from) = job.config.sender();
    let domain = from
        .rsplit_once('@')
        .map_or("localhost", |(_, domain)| domain);
    let mut id = [0u8; 12];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id);
    let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();

    let mut message = String::new();
    let _ = write!(
        message,
        "Date: {}\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: <{id}@{domain}>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\n\
         X-Mailer: {CLIENT_NAME}\r\n\r\n",
        rfc5322_date(now),
        mailbox(display.or(Some("DitchDDoS")), from),
        job.config.to.join(", "),
        encoded_word(&job.subject),
    );
    let body = job.body.replace("\r\n", "\n").replace('\n', "\r\n");
    let encoded = BASE64.encode(body);
    for line in encoded.as_bytes().chunks(76) {
        message.push_str(std::str::from_utf8(line).unwrap_or_default());
        message.push_str("\r\n");
    }
    message
}

fn helo_name(local: Option<SocketAddr>) -> String {
    match local.map(|addr| addr.ip().to_canonical()) {
        Some(IpAddr::V4(ip)) => format!("[{ip}]"),
        Some(IpAddr::V6(ip)) => format!("[IPv6:{ip}]"),
        None => "[127.0.0.1]".to_string(),
    }
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(200)
        .collect::<String>()
        .trim()
        .to_owned()
}

async fn reply(session: &mut Session) -> Result<(u16, String), SmtpError> {
    let read = async {
        let mut text = String::new();
        let mut line = Vec::new();
        for _ in 0..MAX_REPLY_LINES {
            line.clear();
            let read = (&mut *session)
                .take(MAX_REPLY_LINE)
                .read_until(b'\n', &mut line)
                .await?;
            if read == 0 {
                return Err(SmtpError::Transient(
                    "the server closed the connection".into(),
                ));
            }
            let code = line
                .get(..3)
                .and_then(|code| std::str::from_utf8(code).ok())
                .and_then(|code| code.parse::<u16>().ok())
                .filter(|code| (200..600).contains(code))
                .ok_or_else(|| SmtpError::Transient("the server sent a malformed reply".into()))?;
            let rest = String::from_utf8_lossy(line.get(4..).unwrap_or_default());
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(rest.trim_end());
            if line.get(3) != Some(&b'-') {
                return Ok((code, text));
            }
        }
        Err(SmtpError::Transient(
            "the server sent an endless reply".into(),
        ))
    };
    timeout(REPLY_TIMEOUT, read).await.unwrap_or_else(|_| {
        Err(SmtpError::Transient(
            "the server did not answer in time".into(),
        ))
    })
}

async fn expect(session: &mut Session, wanted: &[u16], step: &str) -> Result<String, SmtpError> {
    let (code, text) = reply(session).await?;
    if wanted.contains(&code) {
        return Ok(text);
    }
    let reason = format!("{step}: {code} {}", clean(&text));
    Err(if code >= 500 {
        SmtpError::Permanent(reason)
    } else {
        SmtpError::Transient(reason)
    })
}

async fn command(
    session: &mut Session,
    line: &str,
    wanted: &[u16],
    step: &str,
) -> Result<String, SmtpError> {
    let stream = session.get_mut();
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await?;
    expect(session, wanted, step).await
}

struct Capabilities {
    starttls: bool,
    plain: bool,
    login: bool,
}

async fn ehlo(session: &mut Session, helo: &str) -> Result<Capabilities, SmtpError> {
    let text = command(session, &format!("EHLO {helo}"), &[250], "EHLO").await?;
    let mut capabilities = Capabilities {
        starttls: false,
        plain: false,
        login: false,
    };
    for line in text.lines().skip(1) {
        let upper = line.to_ascii_uppercase();
        let mut words = upper.split([' ', '=']);
        match words.next() {
            Some("STARTTLS") => capabilities.starttls = true,
            Some("AUTH") => {
                for mechanism in words {
                    capabilities.plain |= mechanism == "PLAIN";
                    capabilities.login |= mechanism == "LOGIN";
                }
            }
            _ => {}
        }
    }
    Ok(capabilities)
}

async fn upgrade(
    io: Box<dyn Io>,
    host: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<Box<dyn Io>, SmtpError> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| {
        SmtpError::Permanent(format!("`{host}` cannot be checked against a certificate"))
    })?;
    let stream = timeout(CONNECT_TIMEOUT, TlsConnector::from(tls).connect(name, io))
        .await
        .map_err(|_| SmtpError::Transient("the TLS handshake timed out".into()))?
        .map_err(|err| SmtpError::Transient(format!("TLS: {err}")))?;
    Ok(Box::new(stream))
}

async fn deliver(
    config: &EmailConfig,
    message: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<(), SmtpError> {
    let host = config
        .smtp_host
        .trim_start_matches('[')
        .trim_end_matches(']');
    let tcp = timeout(
        CONNECT_TIMEOUT,
        crate::net::connect_tcp_outbound(host, config.smtp_port),
    )
    .await
    .map_err(|_| SmtpError::Transient(format!("connecting to {host} timed out")))??;
    let helo = helo_name(tcp.local_addr().ok());
    let mut io: Box<dyn Io> = Box::new(tcp);
    if config.tls == SmtpTls::Tls {
        io = upgrade(io, host, Arc::clone(&tls)).await?;
    }
    let mut session = BufReader::new(io);
    expect(&mut session, &[220], "greeting").await?;
    let mut capabilities = ehlo(&mut session, &helo).await?;

    if config.tls == SmtpTls::Starttls {
        if !capabilities.starttls {
            return Err(SmtpError::Permanent(
                "the server does not offer STARTTLS".into(),
            ));
        }
        command(&mut session, "STARTTLS", &[220], "STARTTLS").await?;
        // Anything read past the reply was sent in clear and could be an injected command reply.
        if !session.buffer().is_empty() {
            return Err(SmtpError::Permanent(
                "the server sent data before the TLS handshake".into(),
            ));
        }
        session = BufReader::new(upgrade(session.into_inner(), host, tls).await?);
        capabilities = ehlo(&mut session, &helo).await?;
    }

    if let (Some(user), Some(password)) = (&config.username, &config.password) {
        if capabilities.plain {
            let token = BASE64.encode(format!("\0{user}\0{password}"));
            command(&mut session, &format!("AUTH PLAIN {token}"), &[235], "AUTH").await?;
        } else if capabilities.login {
            command(&mut session, "AUTH LOGIN", &[334], "AUTH").await?;
            command(&mut session, &BASE64.encode(user), &[334], "AUTH").await?;
            command(&mut session, &BASE64.encode(password), &[235], "AUTH").await?;
        } else {
            return Err(SmtpError::Permanent(
                "the server offers neither AUTH PLAIN nor AUTH LOGIN".into(),
            ));
        }
    }

    let (_, from) = config.sender();
    command(
        &mut session,
        &format!("MAIL FROM:<{from}>"),
        &[250],
        "MAIL FROM",
    )
    .await?;
    let mut accepted = 0;
    let mut refused = None;
    for to in &config.to {
        match command(
            &mut session,
            &format!("RCPT TO:<{to}>"),
            &[250, 251],
            "RCPT TO",
        )
        .await
        {
            Ok(_) => accepted += 1,
            Err(SmtpError::Permanent(reason)) => refused = Some(reason),
            Err(err) => return Err(err),
        }
    }
    if accepted == 0 {
        return Err(SmtpError::Permanent(
            refused.unwrap_or_else(|| "no recipient was accepted".into()),
        ));
    }
    command(&mut session, "DATA", &[354], "DATA").await?;
    let stream = session.get_mut();
    for line in message.split_inclusive("\r\n") {
        if line.starts_with('.') {
            stream.write_all(b".").await?;
        }
        stream.write_all(line.as_bytes()).await?;
    }
    command(&mut session, ".", &[250], "message").await?;
    let _ = command(&mut session, "QUIT", &[221], "QUIT").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::escape_markdown;
    use serde_json::json;
    use tokio::net::TcpListener;

    fn config(port: u16, tls: &str) -> EmailConfig {
        serde_json::from_value(json!({
            "name": "ops",
            "smtp_host": "127.0.0.1",
            "smtp_port": port,
            "tls": tls,
            "username": "alerts",
            "password": "s3cret",
            "from": "Ditch Alerts <alerts@example.com>",
            "to": ["oncall@example.com", "nobody@example.com"],
        }))
        .expect("config")
    }

    fn test_job(port: u16, tls: &str) -> Job {
        let message = Message {
            title: format!("Attack on {}", escape_markdown("zażółć.example", 100)),
            description: "Started <t:1762858800:R>.\n.hidden".to_string(),
            mention: true,
            ..Message::default()
        };
        job(&config(port, tls), &message)
    }

    /// A relay that offers `extensions`, takes any login, refuses `nobody@` and records the session.
    async fn relay(extensions: &'static str) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
        crate::net::allow_private_outbound_in_tests();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let mut seen = Vec::new();
            write
                .write_all(b"220 relay.test ESMTP\r\n")
                .await
                .expect("greet");
            let mut in_data = false;
            while let Ok(Some(line)) = lines.next_line().await {
                seen.push(line.clone());
                if in_data {
                    if line == "." {
                        in_data = false;
                        write.write_all(b"250 queued\r\n").await.expect("write");
                    }
                    continue;
                }
                let answer = match line.split(' ').next().unwrap_or_default() {
                    "EHLO" => format!("250-relay.test\r\n{extensions}250 8BITMIME\r\n"),
                    "AUTH" => "235 ok\r\n".to_string(),
                    "MAIL" => "250 ok\r\n".to_string(),
                    "RCPT" if line.contains("nobody@") => "550 no such user\r\n".to_string(),
                    "RCPT" => "250 ok\r\n".to_string(),
                    "DATA" => {
                        in_data = true;
                        "354 go ahead\r\n".to_string()
                    }
                    "QUIT" => {
                        write.write_all(b"221 bye\r\n").await.expect("write");
                        break;
                    }
                    _ => "502 unknown\r\n".to_string(),
                };
                write.write_all(answer.as_bytes()).await.expect("write");
            }
            seen
        });
        (port, task)
    }

    #[tokio::test]
    async fn a_message_reaches_a_local_relay_with_login_and_dot_stuffing() {
        let (port, transcript) = relay("250-AUTH LOGIN PLAIN\r\n").await;
        let job = test_job(port, "none");
        let message = compose(
            &job,
            OffsetDateTime::from_unix_timestamp(1_762_858_800).expect("time"),
        );

        let roots = Arc::new(
            rustls::ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        deliver(&job.config, &message, roots)
            .await
            .expect("delivered");
        let seen = transcript.await.expect("relay");

        assert!(seen[0].starts_with("EHLO [127.0.0.1]"), "{seen:?}");
        assert_eq!(
            seen[1],
            format!("AUTH PLAIN {}", BASE64.encode("\0alerts\0s3cret"))
        );
        assert_eq!(seen[2], "MAIL FROM:<alerts@example.com>");
        assert_eq!(
            &seen[3..6],
            [
                "RCPT TO:<oncall@example.com>",
                "RCPT TO:<nobody@example.com>",
                "DATA"
            ]
        );
        let data = &seen[6..seen.len() - 2];
        assert!(
            data.contains(&"Date: Tue, 11 Nov 2025 11:00:00 +0000".to_string()),
            "{data:?}"
        );
        assert!(data.contains(&"From: \"Ditch Alerts\" <alerts@example.com>".to_string()));
        assert!(data.contains(&"To: oncall@example.com, nobody@example.com".to_string()));
        let subject = data
            .iter()
            .position(|line| line.starts_with("Subject: =?UTF-8?B?"))
            .expect("encoded subject");
        let decoded: String = data[subject..]
            .iter()
            .take_while(|line| line.starts_with("Subject:") || line.starts_with(' '))
            .map(|line| {
                let word = line.trim_start_matches("Subject:").trim();
                let inner = word.trim_start_matches("=?UTF-8?B?").trim_end_matches("?=");
                String::from_utf8(BASE64.decode(inner).expect("base64")).expect("utf-8")
            })
            .collect();
        assert_eq!(decoded, "[DitchDDoS] Attack on zażółć.example");

        let blank = data.iter().position(String::is_empty).expect("headers end");
        let body = BASE64
            .decode(data[blank + 1..].concat())
            .expect("body base64");
        let body = String::from_utf8(body).expect("utf-8");
        assert!(
            body.contains("Started 2025-11-11 11:00 UTC.\r\n.hidden"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn starttls_is_required_when_configured() {
        let (port, _transcript) = relay("250-AUTH PLAIN\r\n").await;
        let job = test_job(port, "starttls");
        let message = compose(&job, OffsetDateTime::now_utc());

        let err = deliver(
            &job.config,
            &message,
            Arc::clone(SYSTEM_ROOTS.as_ref().expect("roots")),
        )
        .await
        .expect_err("refused");

        assert!(
            matches!(&err, SmtpError::Permanent(reason) if reason.contains("STARTTLS")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_relay_that_refuses_every_recipient_is_a_permanent_failure() {
        let (port, _transcript) = relay("").await;
        let mut job = test_job(port, "none");
        job.config.username = None;
        job.config.password = None;
        job.config.to = vec!["nobody@example.com".into()];
        let message = compose(&job, OffsetDateTime::now_utc());

        let err = deliver(
            &job.config,
            &message,
            Arc::clone(SYSTEM_ROOTS.as_ref().expect("roots")),
        )
        .await
        .expect_err("refused");

        assert!(
            matches!(&err, SmtpError::Permanent(reason) if reason.contains("550")),
            "{err:?}"
        );
    }

    #[test]
    fn headers_never_carry_raw_non_ascii_or_line_breaks() {
        assert_eq!(encoded_word("Plain subject"), "Plain subject");
        let encoded = encoded_word(&"ż".repeat(60));
        assert!(encoded.is_ascii());
        assert!(
            encoded.split("\r\n ").all(|word| word.len() <= 75),
            "{encoded}"
        );
        assert_eq!(
            mailbox(Some("Żaneta"), "a@example.com"),
            "=?UTF-8?B?xbthbmV0YQ==?= <a@example.com>"
        );
        assert_eq!(
            helo_name(Some("[::ffff:10.0.0.1]:25".parse().expect("addr"))),
            "[10.0.0.1]"
        );
        assert_eq!(
            helo_name(Some("[2001:db8::1]:25".parse().expect("addr"))),
            "[IPv6:2001:db8::1]"
        );
    }
}
