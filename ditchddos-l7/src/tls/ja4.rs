use quinn_proto::ConnectionId;
use quinn_proto::Side;
use quinn_proto::TransportError;
use quinn_proto::crypto::rustls::{HandshakeData as QuinnRustlsHandshakeData, QuicServerConfig};
use quinn_proto::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const MAX_CLIENT_HELLO_CAPTURE_BYTES: usize = 64 * 1024;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_PADDING: u16 = 0x0015;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_EARLY_DATA: u16 = 0x002a;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

pub const TLS_VERSION_1_2_WIRE: u16 = 0x0303;
pub const TLS_VERSION_1_3_WIRE: u16 = 0x0304;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Ja4Error {
    #[error("unexpected end of TLS buffer while reading {context}")]
    UnexpectedEof { context: &'static str },

    #[error("expected TLS Handshake record (0x16), got 0x{0:02x}")]
    NotHandshakeRecord(u8),

    #[error("expected TLS ClientHello message (0x01), got 0x{0:02x}")]
    NotClientHello(u8),

    #[error("malformed ClientHello field: {0}")]
    MalformedField(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ja4Transport {
    Tcp,
    Quic,
    Dtls,
}

impl Ja4Transport {
    #[must_use]
    pub const fn code(self) -> char {
        match self {
            Self::Tcp => 't',
            Self::Quic => 'q',
            Self::Dtls => 'd',
        }
    }
}

/// FoxIO JA4 TLS client fingerprint (`{a}_{b}_{c}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct Ja4Fingerprint {
    value: String,
    client_stack: String,
    resumed: Option<Resumed>,
}

/// What the stacks of the full handshakes a resumed hello may follow are hashed from. Only tool
/// fingerprint rules read them, so they are hashed on first use.
#[derive(Debug, Clone)]
struct Resumed {
    stable_extensions: Vec<u16>,
    signature_algorithms: Vec<u16>,
    stacks: std::sync::OnceLock<[String; 3]>,
}

impl Resumed {
    fn stacks(&self, ja4_b: &str) -> &[String; 3] {
        self.stacks.get_or_init(|| {
            [
                &[EXT_SESSION_TICKET][..],
                &[EXT_PADDING],
                &[EXT_PADDING, EXT_SESSION_TICKET],
            ]
            .map(|added| {
                let mut extensions = [self.stable_extensions.as_slice(), added].concat();
                extensions.sort_unstable();
                let c = hash_extensions(&extensions, &self.signature_algorithms);
                format!("{ja4_b}_{c}")
            })
        })
    }
}

impl PartialEq for Resumed {
    fn eq(&self, other: &Self) -> bool {
        self.stable_extensions == other.stable_extensions
            && self.signature_algorithms == other.signature_algorithms
    }
}

impl Eq for Resumed {}

impl std::hash::Hash for Resumed {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.stable_extensions.hash(state);
        self.signature_algorithms.hash(state);
    }
}

impl Ja4Fingerprint {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub fn section_a(&self) -> &str {
        self.value.split('_').next().unwrap_or(&self.value)
    }

    #[must_use]
    pub fn section_b(&self) -> Option<&str> {
        self.value.split('_').nth(1)
    }

    #[must_use]
    pub fn section_c(&self) -> Option<&str> {
        self.value.split('_').nth(2)
    }

    /// `{b}_{c}` with `c` hashed without the extensions that depend on session state, so that it
    /// stays the same across a client's connections on one transport. A resuming browser adds
    /// `pre_shared_key`, and Firefox also drops `session_ticket`, which leaves the count unchanged.
    #[must_use]
    pub fn client_stack(&self) -> &str {
        &self.client_stack
    }

    /// Every `{b}_{c}` under which this client may be listed: the one it sent, the
    /// [`Self::client_stack`], and for a resumed hello the stacks of the full handshakes it may
    /// follow. Published fingerprints come from full handshakes, which lack `pre_shared_key` and
    /// `early_data` but may carry `padding` or `session_ticket`, depending on the hello's length and
    /// on the client dropping the ticket extension when it resumes TLS 1.3.
    pub fn listed_stacks(&self) -> impl Iterator<Item = &str> {
        let sent = self
            .value
            .split_once('_')
            .map_or(self.value.as_str(), |(_, stack)| stack);
        let ja4_b = self
            .client_stack
            .split_once('_')
            .map_or("", |(ja4_b, _)| ja4_b);
        let resumed = self
            .resumed
            .iter()
            .flat_map(move |resumed| resumed.stacks(ja4_b))
            .map(String::as_str);
        [sent, self.client_stack.as_str()]
            .into_iter()
            .chain(resumed)
    }
}

impl From<String> for Ja4Fingerprint {
    fn from(value: String) -> Self {
        let client_stack = value
            .split_once('_')
            .map_or(value.as_str(), |(_, stack)| stack)
            .to_owned();
        Self {
            value,
            client_stack,
            resumed: None,
        }
    }
}

impl From<Ja4Fingerprint> for String {
    fn from(fingerprint: Ja4Fingerprint) -> Self {
        fingerprint.value
    }
}

impl AsRef<str> for Ja4Fingerprint {
    fn as_ref(&self) -> &str {
        &self.value
    }
}

impl fmt::Display for Ja4Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

/// RFC 8701 TLS GREASE placeholder check (`0x?a?a`).
#[inline]
#[must_use]
pub const fn is_grease_u16(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0x00ff)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub effective_version: u16,
    pub sni: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub signature_algorithms: Vec<u16>,
    /// Key exchange groups in the client's order of preference; JA4 does not use them.
    pub supported_groups: Vec<u16>,
}

impl ParsedClientHello {
    #[must_use]
    pub fn offers_tls12(&self) -> bool {
        if self.supported_versions.is_empty() {
            self.legacy_version == TLS_VERSION_1_2_WIRE
        } else {
            self.supported_versions.contains(&TLS_VERSION_1_2_WIRE)
        }
    }

    #[must_use]
    pub fn offers_tls13(&self) -> bool {
        self.supported_versions.contains(&TLS_VERSION_1_3_WIRE)
    }

    #[must_use]
    pub fn compute_ja4(&self, transport: Ja4Transport) -> Ja4Fingerprint {
        let mut non_grease_ciphers: Vec<u16> = self
            .cipher_suites
            .iter()
            .copied()
            .filter(|&c| !is_grease_u16(c))
            .collect();

        let mut filtered_extensions: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|&e| !is_grease_u16(e))
            .collect();

        let cipher_count = non_grease_ciphers.len().min(99);
        let extension_count = filtered_extensions.len().min(99);

        let version_code = ja4_version_code(self.effective_version);
        let sni_code = match self.sni.as_deref() {
            Some(host) if !host.is_empty() && host.parse::<IpAddr>().is_err() => 'd',
            _ => 'i',
        };
        let alpn_code = ja4_alpn_code(self.alpn_protocols.first().map(Vec::as_slice));

        non_grease_ciphers.sort_unstable();
        let ja4_b = if non_grease_ciphers.is_empty() {
            "000000000000".to_string()
        } else {
            hash_lists(&[&non_grease_ciphers])
        };

        // JA4_c excludes SNI (0x0000) and ALPN (0x0010), sorts remaining extensions,
        // and appends signature_algorithms in wire order.
        filtered_extensions.retain(|&ext| ext != EXT_SERVER_NAME && ext != EXT_ALPN);
        filtered_extensions.sort_unstable();

        let non_grease_sig_algs: Vec<u16> = self
            .signature_algorithms
            .iter()
            .copied()
            .filter(|&s| !is_grease_u16(s))
            .collect();

        let ja4_c = hash_extensions(&filtered_extensions, &non_grease_sig_algs);

        filtered_extensions.retain(|ext| {
            !matches!(
                *ext,
                EXT_PADDING | EXT_SESSION_TICKET | EXT_PRE_SHARED_KEY | EXT_EARLY_DATA
            )
        });
        let stable_c = hash_extensions(&filtered_extensions, &non_grease_sig_algs);

        let resumed = self
            .extensions
            .contains(&EXT_PRE_SHARED_KEY)
            .then(|| Resumed {
                stable_extensions: filtered_extensions,
                signature_algorithms: non_grease_sig_algs,
                stacks: std::sync::OnceLock::new(),
            });

        Ja4Fingerprint {
            value: format!(
                "{}{version_code}{sni_code}{cipher_count:02}{extension_count:02}{}{}_{ja4_b}_{ja4_c}",
                transport.code(),
                alpn_code[0],
                alpn_code[1],
            ),
            client_stack: format!("{ja4_b}_{stable_c}"),
            resumed,
        }
    }
}

fn hash_extensions(extensions: &[u16], signature_algorithms: &[u16]) -> String {
    if extensions.is_empty() && signature_algorithms.is_empty() {
        return "000000000000".to_string();
    }

    hash_lists(&[extensions, signature_algorithms])
}

pub fn parse_client_hello_records(record_bytes: &[u8]) -> Result<ParsedClientHello, Ja4Error> {
    let mut cursor = ByteCursor::new(record_bytes);

    let first_type = cursor.read_u8("TLS record content_type")?;
    if first_type != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(Ja4Error::NotHandshakeRecord(first_type));
    }
    let _legacy_record_ver = cursor.read_u16("TLS record version")?;
    let first_len = usize::from(cursor.read_u16("TLS record length")?);
    let first_fragment = cursor.read_slice(first_len, "TLS record payload")?;

    if first_fragment.len() >= 4 {
        let hs_len = read_u24_slice(&first_fragment[1..4]);
        if let Some(total_hs_bytes) = hs_len.checked_add(4)
            && first_fragment.len() >= total_hs_bytes
        {
            return parse_client_hello_handshake(&first_fragment[..total_hs_bytes]);
        }
    }

    let mut assembled = Vec::with_capacity(first_fragment.len() + 512);
    assembled.extend_from_slice(first_fragment);

    loop {
        if assembled.len() >= 4 {
            let hs_len = read_u24_slice(&assembled[1..4]);
            if let Some(total_hs_bytes) = hs_len.checked_add(4)
                && assembled.len() >= total_hs_bytes
            {
                return parse_client_hello_handshake(&assembled[..total_hs_bytes]);
            }
        }

        let rec_type = cursor.read_u8("continuation TLS record content_type")?;
        if rec_type != TLS_CONTENT_TYPE_HANDSHAKE {
            return Err(Ja4Error::NotHandshakeRecord(rec_type));
        }
        let _ver = cursor.read_u16("continuation TLS record version")?;
        let rec_len = usize::from(cursor.read_u16("continuation TLS record length")?);
        let fragment = cursor.read_slice(rec_len, "continuation TLS record payload")?;

        if assembled.len().saturating_add(fragment.len()) > MAX_CLIENT_HELLO_CAPTURE_BYTES {
            return Err(Ja4Error::MalformedField(
                "ClientHello exceeds maximum capture size",
            ));
        }
        assembled.extend_from_slice(fragment);
    }
}

pub fn parse_client_hello_handshake(handshake_bytes: &[u8]) -> Result<ParsedClientHello, Ja4Error> {
    let mut outer = ByteCursor::new(handshake_bytes);
    let msg_type = outer.read_u8("handshake msg_type")?;
    if msg_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(Ja4Error::NotClientHello(msg_type));
    }

    let body_len = outer.read_u24("ClientHello length")?;
    let body_bytes = outer.read_slice(body_len, "ClientHello body")?;
    let mut body = ByteCursor::new(body_bytes);

    let legacy_version = body.read_u16("ClientHello.legacy_version")?;
    let _random = body.read_slice(32, "ClientHello.random")?;

    let session_id_len = usize::from(body.read_u8("ClientHello.session_id length")?);
    if session_id_len > 32 {
        return Err(Ja4Error::MalformedField("session_id length > 32"));
    }
    let _session_id = body.read_slice(session_id_len, "ClientHello.session_id")?;

    let cipher_bytes_len = usize::from(body.read_u16("ClientHello.cipher_suites length")?);
    if cipher_bytes_len < 2 || !cipher_bytes_len.is_multiple_of(2) {
        return Err(Ja4Error::MalformedField(
            "invalid cipher_suites byte length",
        ));
    }
    let mut cipher_cursor =
        ByteCursor::new(body.read_slice(cipher_bytes_len, "ClientHello.cipher_suites")?);
    let mut cipher_suites = Vec::with_capacity(cipher_bytes_len / 2);
    while !cipher_cursor.is_empty() {
        cipher_suites.push(cipher_cursor.read_u16("cipher_suite")?);
    }

    let compression_len = usize::from(body.read_u8("ClientHello.compression_methods length")?);
    if compression_len == 0 {
        return Err(Ja4Error::MalformedField("empty compression_methods"));
    }
    let _compression = body.read_slice(compression_len, "ClientHello.compression_methods")?;

    let mut extensions = Vec::new();
    let mut sni = None;
    let mut supported_versions = Vec::new();
    let mut alpn_protocols = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut supported_groups = Vec::new();

    if !body.is_empty() {
        let ext_total_len = usize::from(body.read_u16("ClientHello.extensions length")?);
        let ext_block = body.read_slice(ext_total_len, "ClientHello.extensions")?;
        let mut ext_cursor = ByteCursor::new(ext_block);

        while !ext_cursor.is_empty() {
            let ext_type = ext_cursor.read_u16("extension type")?;
            let ext_len = usize::from(ext_cursor.read_u16("extension length")?);
            let ext_data = ext_cursor.read_slice(ext_len, "extension payload")?;

            extensions.push(ext_type);

            match ext_type {
                EXT_SERVER_NAME => {
                    if let Some(host) = parse_sni_extension(ext_data) {
                        sni = Some(host.into_owned());
                    }
                }
                EXT_SUPPORTED_VERSIONS => {
                    supported_versions = parse_supported_versions_extension(ext_data)?;
                }
                EXT_ALPN => {
                    alpn_protocols = parse_alpn_extension(ext_data)?;
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    signature_algorithms = parse_signature_algorithms_extension(ext_data)?;
                }
                // Only the metrics read it, so a malformed list must not cost the fingerprint.
                EXT_SUPPORTED_GROUPS => {
                    supported_groups = parse_signature_algorithms_extension(ext_data)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|group| !is_grease_u16(*group))
                        .collect();
                }
                _ => {}
            }
        }
    }

    let effective_version = supported_versions
        .iter()
        .copied()
        .max()
        .unwrap_or(legacy_version);

    Ok(ParsedClientHello {
        legacy_version,
        supported_versions,
        effective_version,
        sni,
        cipher_suites,
        extensions,
        alpn_protocols,
        signature_algorithms,
        supported_groups,
    })
}

fn parse_sni_extension(data: &[u8]) -> Option<Cow<'_, str>> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16("SNI list length").ok()?);
    let mut list = ByteCursor::new(cur.read_slice(list_len, "SNI list").ok()?);

    while !list.is_empty() {
        let name_type = list.read_u8("SNI name_type").ok()?;
        let name_len = usize::from(list.read_u16("SNI name_len").ok()?);
        let raw_name = list.read_slice(name_len, "SNI host_name").ok()?;
        if name_type == 0
            && let Ok(host) = std::str::from_utf8(raw_name)
        {
            return Some(Cow::Borrowed(host));
        }
    }
    None
}

fn parse_supported_versions_extension(data: &[u8]) -> Result<Vec<u16>, Ja4Error> {
    let mut cur = ByteCursor::new(data);
    let bytes_len = usize::from(cur.read_u8("supported_versions length")?);
    if bytes_len == 0 || !bytes_len.is_multiple_of(2) {
        return Err(Ja4Error::MalformedField(
            "invalid supported_versions length",
        ));
    }
    let mut list = ByteCursor::new(cur.read_slice(bytes_len, "supported_versions list")?);
    let mut versions = Vec::with_capacity(bytes_len / 2);
    while !list.is_empty() {
        let ver = list.read_u16("supported_version")?;
        if !is_grease_u16(ver) {
            versions.push(ver);
        }
    }
    Ok(versions)
}

fn parse_alpn_extension(data: &[u8]) -> Result<Vec<Vec<u8>>, Ja4Error> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16("ALPN list length")?);
    let mut list = ByteCursor::new(cur.read_slice(list_len, "ALPN list")?);
    let mut protos = Vec::new();
    while !list.is_empty() {
        let proto_len = usize::from(list.read_u8("ALPN protocol length")?);
        if proto_len == 0 {
            return Err(Ja4Error::MalformedField("empty ALPN protocol entry"));
        }
        let proto = list.read_slice(proto_len, "ALPN protocol")?;
        protos.push(proto.to_vec());
    }
    Ok(protos)
}

fn parse_signature_algorithms_extension(data: &[u8]) -> Result<Vec<u16>, Ja4Error> {
    let mut cur = ByteCursor::new(data);
    let list_len = usize::from(cur.read_u16("signature_algorithms length")?);
    if list_len == 0 || !list_len.is_multiple_of(2) {
        return Err(Ja4Error::MalformedField(
            "invalid signature_algorithms length",
        ));
    }
    let mut list = ByteCursor::new(cur.read_slice(list_len, "signature_algorithms list")?);
    let mut schemes = Vec::with_capacity(list_len / 2);
    while !list.is_empty() {
        schemes.push(list.read_u16("signature_scheme")?);
    }
    Ok(schemes)
}

const fn ja4_version_code(version: u16) -> &'static str {
    match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfefc => "d3",
        0xfefd => "d2",
        0xfeff => "d1",
        _ => "00",
    }
}

fn ja4_alpn_code(first_alpn: Option<&[u8]>) -> [char; 2] {
    let Some(proto) = first_alpn.filter(|p| !p.is_empty()) else {
        return ['0', '0'];
    };

    let first = proto[0];
    let last = proto[proto.len() - 1];

    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [char::from(first), char::from(last)]
    } else {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        [
            char::from(HEX[usize::from(first >> 4)]),
            char::from(HEX[usize::from(last & 0x0f)]),
        ]
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The first 12 hex digits of the SHA-256 of the lists as JA4 writes them: each value as four hex
/// digits, `,` between values and `_` between the lists that are not empty.
fn hash_lists(lists: &[&[u16]]) -> String {
    let mut sha = Sha256::new();
    for (index, list) in lists.iter().filter(|list| !list.is_empty()).enumerate() {
        if index > 0 {
            sha.update(b"_");
        }
        for (position, value) in list.iter().enumerate() {
            if position > 0 {
                sha.update(b",");
            }
            let [high, low] = value.to_be_bytes();
            sha.update([
                HEX[usize::from(high >> 4)],
                HEX[usize::from(high & 0xf)],
                HEX[usize::from(low >> 4)],
                HEX[usize::from(low & 0xf)],
            ]);
        }
    }
    sha.finalize()[..6]
        .iter()
        .flat_map(|byte| [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]])
        .map(char::from)
        .collect()
}

#[inline]
const fn read_u24_slice(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}

struct ByteCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    fn read_slice(&mut self, len: usize, context: &'static str) -> Result<&'a [u8], Ja4Error> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(Ja4Error::UnexpectedEof { context })?;
        if end > self.data.len() {
            return Err(Ja4Error::UnexpectedEof { context });
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self, context: &'static str) -> Result<u8, Ja4Error> {
        let slice = self.read_slice(1, context)?;
        Ok(slice[0])
    }

    fn read_u16(&mut self, context: &'static str) -> Result<u16, Ja4Error> {
        let slice = self.read_slice(2, context)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn read_u24(&mut self, context: &'static str) -> Result<usize, Ja4Error> {
        let slice = self.read_slice(3, context)?;
        Ok(read_u24_slice(slice))
    }
}

/// Captures raw `ClientHello` record bytes during [`tokio_rustls::LazyConfigAcceptor`],
/// then acts as a pass-through stream once stopped.
#[derive(Debug)]
pub struct RecordingStream<IO> {
    inner: IO,
    recorded: Vec<u8>,
    recording: bool,
}

impl<IO> RecordingStream<IO> {
    #[must_use]
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            recorded: Vec::with_capacity(2048),
            recording: true,
        }
    }

    pub fn stop_recording_and_take(&mut self) -> Vec<u8> {
        self.recording = false;
        std::mem::take(&mut self.recorded)
    }
}

impl<IO> AsyncRead for RecordingStream<IO>
where
    IO: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll
            && self.recording
        {
            let newly_read = &buf.filled()[before..];
            let available = MAX_CLIENT_HELLO_CAPTURE_BYTES.saturating_sub(self.recorded.len());
            let to_copy = newly_read.len().min(available);
            if to_copy > 0 {
                self.recorded.extend_from_slice(&newly_read[..to_copy]);
            }
        }
        poll
    }
}

impl<IO> AsyncWrite for RecordingStream<IO>
where
    IO: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone)]
pub struct QuicHandshakeMetadata {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub ja4: Option<Ja4Fingerprint>,
    /// The key exchange group the handshake used, read from the client's list as rustls picks it.
    pub key_exchange: Option<u16>,
}

/// Intercepts QUIC `CRYPTO` frames prior to handshake completion to extract [`Ja4Fingerprint`].
pub struct Ja4QuicServerConfig {
    inner: Arc<QuicServerConfig>,
}

impl Ja4QuicServerConfig {
    #[must_use]
    pub fn new(inner: Arc<QuicServerConfig>) -> Self {
        Self { inner }
    }
}

impl crypto::ServerConfig for Ja4QuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let inner_session = Arc::clone(&self.inner).start_session(version, params);
        Box::new(Ja4QuicSession {
            inner: inner_session,
            hs_buf: Vec::with_capacity(1536),
            capturing: true,
            ja4: None,
            key_exchange: None,
        })
    }
}

struct Ja4QuicSession {
    inner: Box<dyn crypto::Session>,
    hs_buf: Vec<u8>,
    capturing: bool,
    ja4: Option<Ja4Fingerprint>,
    key_exchange: Option<u16>,
}

impl crypto::Session for Ja4QuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let raw = self.inner.handshake_data()?;
        let (protocol, server_name) = match raw.downcast::<QuinnRustlsHandshakeData>() {
            Ok(hs) => (hs.protocol, hs.server_name),
            Err(_) => (None, None),
        };
        Some(Box::new(QuicHandshakeMetadata {
            protocol,
            server_name,
            ja4: self.ja4.clone(),
            key_exchange: self.key_exchange,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.capturing && !buf.is_empty() {
            let room = MAX_CLIENT_HELLO_CAPTURE_BYTES.saturating_sub(self.hs_buf.len());
            let take = buf.len().min(room);
            self.hs_buf.extend_from_slice(&buf[..take]);

            if self.hs_buf.len() >= 4 {
                let hs_len = read_u24_slice(&self.hs_buf[1..4]);
                if let Some(total) = hs_len.checked_add(4)
                    && self.hs_buf.len() >= total
                {
                    if let Ok(parsed) = parse_client_hello_handshake(&self.hs_buf[..total]) {
                        self.ja4 = Some(parsed.compute_ja4(Ja4Transport::Quic));
                        self.key_exchange = super::chosen_key_exchange(&parsed.supported_groups);
                    }
                    self.capturing = false;
                    self.hs_buf = Vec::new();
                } else if self.hs_buf.len() >= MAX_CLIENT_HELLO_CAPTURE_BYTES {
                    self.capturing = false;
                    self.hs_buf = Vec::new();
                }
            }
        }

        self.inner.read_handshake(buf)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_canonical_foxio_client_hello_handshake() -> Vec<u8> {
        // FoxIO reference vector: t13d1516h2_8daaf6152771_e5627efa2ab1
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]);
        body.push(32);
        body.extend_from_slice(&[0x11; 32]);

        let ciphers: &[u16] = &[
            0x2a2a, // GREASE
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ];
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for &c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }

        body.extend_from_slice(&[1, 0x00]);

        let mut exts = Vec::new();
        let push_ext = |buf: &mut Vec<u8>, ext_id: u16, payload: &[u8]| {
            buf.extend_from_slice(&ext_id.to_be_bytes());
            buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            buf.extend_from_slice(payload);
        };

        push_ext(&mut exts, 0x1a1a, &[]);

        let host = b"example.com";
        let mut sni_payload = Vec::new();
        sni_payload.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_payload.push(0x00);
        sni_payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(host);
        push_ext(&mut exts, EXT_SERVER_NAME, &sni_payload);

        push_ext(&mut exts, 0x0017, &[]);
        push_ext(&mut exts, 0xff01, &[0x00]);
        push_ext(&mut exts, 0x000a, &[0x00, 0x02, 0x00, 0x1d]);
        push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
        push_ext(&mut exts, 0x0023, &[]);

        let alpn_payload: &[u8] = &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];
        push_ext(&mut exts, EXT_ALPN, alpn_payload);
        push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

        let sig_algs: &[u16] = &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut sig_payload = Vec::new();
        sig_payload.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
        for &s in sig_algs {
            sig_payload.extend_from_slice(&s.to_be_bytes());
        }
        push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &sig_payload);

        push_ext(&mut exts, 0x0012, &[]);
        push_ext(&mut exts, 0x0033, &[0x00, 0x00]);
        push_ext(&mut exts, 0x002d, &[0x01, 0x01]);
        push_ext(
            &mut exts,
            EXT_SUPPORTED_VERSIONS,
            &[0x06, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03],
        );
        push_ext(&mut exts, 0x001b, &[0x02, 0x00, 0x02]);
        push_ext(&mut exts, 0x4469, &[]);
        push_ext(&mut exts, 0x0015, &[0x00; 16]);
        push_ext(&mut exts, 0xbaba, &[0x00]);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut handshake = Vec::with_capacity(4 + body.len());
        handshake.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len = body.len();
        handshake.push(((len >> 16) & 0xff) as u8);
        handshake.push(((len >> 8) & 0xff) as u8);
        handshake.push((len & 0xff) as u8);
        handshake.extend_from_slice(&body);
        handshake
    }

    fn wrap_in_tls_records(handshake: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut records = Vec::new();
        for chunk in handshake.chunks(chunk_size) {
            records.push(TLS_CONTENT_TYPE_HANDSHAKE);
            records.extend_from_slice(&0x0301u16.to_be_bytes());
            records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            records.extend_from_slice(chunk);
        }
        records
    }

    fn canonical_hello() -> ParsedClientHello {
        parse_client_hello_handshake(&build_canonical_foxio_client_hello_handshake())
            .expect("canonical hello")
    }

    #[test]
    fn the_client_stack_ignores_extensions_that_depend_on_session_state() {
        let fresh = canonical_hello();

        for extension in [
            EXT_PRE_SHARED_KEY,
            EXT_EARLY_DATA,
            EXT_PADDING,
            EXT_SESSION_TICKET,
        ] {
            let mut resumed = fresh.clone();
            resumed.extensions.push(extension);

            let (before, after) = (
                fresh.compute_ja4(Ja4Transport::Tcp),
                resumed.compute_ja4(Ja4Transport::Tcp),
            );

            assert_ne!(before.as_str(), after.as_str());
            assert_eq!(before.client_stack(), after.client_stack());
        }
    }

    #[test]
    fn browsers_keep_their_client_stack_when_they_resume() {
        const CHROMIUM: &[u16] = &[
            0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023, 0x002b,
            0x002d, 0x0033, 0x44cd, 0xca34, 0xfe0d, 0xff01,
        ];
        const FIREFOX: &[u16] = &[
            0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x001c, 0x0022,
            0x0023, 0x002b, 0x002d, 0x0033, 0xfe0d, 0xff01,
        ];
        let hello_with = |extensions: Vec<u16>| ParsedClientHello {
            extensions,
            ..canonical_hello()
        };

        let chromium_resumed = [CHROMIUM, &[EXT_PRE_SHARED_KEY]].concat();
        let firefox_resumed: Vec<u16> = FIREFOX
            .iter()
            .map(|&ext| {
                if ext == EXT_SESSION_TICKET {
                    EXT_PRE_SHARED_KEY
                } else {
                    ext
                }
            })
            .collect();

        for (fresh, resumed) in [
            (CHROMIUM.to_vec(), chromium_resumed),
            (FIREFOX.to_vec(), firefox_resumed),
        ] {
            let fresh = hello_with(fresh).compute_ja4(Ja4Transport::Tcp);
            let resumed = hello_with(resumed).compute_ja4(Ja4Transport::Tcp);

            assert_ne!(fresh.as_str(), resumed.as_str());
            assert_eq!(fresh.client_stack(), resumed.client_stack());
        }
    }

    #[test]
    fn a_resumed_hello_is_listed_under_the_stack_of_its_full_handshake() {
        let fresh = canonical_hello();
        let without = |hello: &ParsedClientHello, dropped: u16| ParsedClientHello {
            extensions: hello
                .extensions
                .iter()
                .copied()
                .filter(|&ext| ext != dropped)
                .collect(),
            ..hello.clone()
        };
        let with = |hello: &ParsedClientHello, added: &[u16]| ParsedClientHello {
            extensions: [hello.extensions.as_slice(), added].concat(),
            ..hello.clone()
        };

        let openssl = with(&fresh, &[EXT_PRE_SHARED_KEY]);
        let firefox = with(&without(&fresh, EXT_SESSION_TICKET), &[EXT_PRE_SHARED_KEY]);
        let boringssl = with(
            &without(&fresh, EXT_PADDING),
            &[EXT_EARLY_DATA, EXT_PRE_SHARED_KEY],
        );
        let full = fresh.compute_ja4(Ja4Transport::Tcp);
        let published = full.as_str().split_once('_').expect("sections").1;

        for resumed in [openssl, firefox, boringssl] {
            let resumed = resumed.compute_ja4(Ja4Transport::Tcp);

            assert!(!resumed.as_str().ends_with(published), "{resumed}");
            assert!(resumed.listed_stacks().any(|stack| stack == published));
        }
        assert_eq!(
            full.listed_stacks().count(),
            2,
            "a full handshake sent its own"
        );
    }

    #[test]
    fn the_client_stack_still_tells_clients_apart() {
        let baseline = canonical_hello();

        let mut other_extension = baseline.clone();
        other_extension.extensions.push(0x0031);
        let mut other_ciphers = baseline.clone();
        other_ciphers.cipher_suites.pop();
        let mut other_signatures = baseline.clone();
        other_signatures.signature_algorithms.reverse();

        let stack = |hello: &ParsedClientHello| {
            hello
                .compute_ja4(Ja4Transport::Tcp)
                .client_stack()
                .to_owned()
        };
        for other in [other_extension, other_ciphers, other_signatures] {
            assert_ne!(stack(&baseline), stack(&other), "{other:?}");
        }
    }

    #[test]
    fn a_fingerprint_keeps_its_wire_form_through_serde() {
        let fingerprint = canonical_hello().compute_ja4(Ja4Transport::Tcp);

        let saved = serde_json::to_string(&fingerprint).expect("serialize");
        let loaded: Ja4Fingerprint = serde_json::from_str(&saved).expect("deserialize");

        assert_eq!(saved, format!("\"{fingerprint}\""));
        assert_eq!(loaded.as_str(), fingerprint.as_str());
        assert_eq!(loaded.client_stack(), "8daaf6152771_e5627efa2ab1");
    }

    #[test]
    fn computes_exact_foxio_canonical_ja4_vector_for_tcp_and_quic() {
        let hs = build_canonical_foxio_client_hello_handshake();
        let single_record = wrap_in_tls_records(&hs, 16_384);

        let parsed = parse_client_hello_records(&single_record).expect("valid ClientHello");
        assert_eq!(parsed.sni.as_deref(), Some("example.com"));
        assert!(parsed.offers_tls13());
        assert!(parsed.offers_tls12());
        assert_eq!(parsed.effective_version, TLS_VERSION_1_3_WIRE);

        let tcp_ja4 = parsed.compute_ja4(Ja4Transport::Tcp);
        assert_eq!(tcp_ja4.as_str(), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(tcp_ja4.section_a(), "t13d1516h2");
        assert_eq!(tcp_ja4.section_b(), Some("8daaf6152771"));
        assert_eq!(tcp_ja4.section_c(), Some("e5627efa2ab1"));

        let quic_ja4 = parsed.compute_ja4(Ja4Transport::Quic);
        assert_eq!(quic_ja4.as_str(), "q13d1516h2_8daaf6152771_e5627efa2ab1");
    }

    #[test]
    fn reassembles_client_hello_split_across_multiple_tls_records() {
        let hs = build_canonical_foxio_client_hello_handshake();
        let multi_records = wrap_in_tls_records(&hs, 37);

        let parsed = parse_client_hello_records(&multi_records).expect("reassembled ClientHello");
        assert_eq!(
            parsed.compute_ja4(Ja4Transport::Tcp).as_str(),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
    }

    #[test]
    fn handles_no_sni_no_extensions_tls12_client_hello() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x002fu16.to_be_bytes());
        body.extend_from_slice(&[1, 0x00]);

        let mut hs = vec![TLS_HANDSHAKE_CLIENT_HELLO, 0, 0, body.len() as u8];
        hs.extend_from_slice(&body);
        let rec = wrap_in_tls_records(&hs, 1024);

        let parsed = parse_client_hello_records(&rec).expect("minimal TLS 1.2 ClientHello");
        assert!(parsed.sni.is_none());
        assert!(parsed.offers_tls12());
        assert!(!parsed.offers_tls13());

        let ja4 = parsed.compute_ja4(Ja4Transport::Tcp);
        assert_eq!(ja4.section_a(), "t12i010000");
        assert_eq!(ja4.section_c(), Some("000000000000"));
    }

    #[test]
    fn rejects_truncated_or_non_handshake_records_without_panicking() {
        assert_eq!(
            parse_client_hello_records(&[]),
            Err(Ja4Error::UnexpectedEof {
                context: "TLS record content_type"
            })
        );
        assert_eq!(
            parse_client_hello_records(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]),
            Err(Ja4Error::NotHandshakeRecord(0x17))
        );
    }
    fn golden_cases() -> Vec<(&'static str, ParsedClientHello, Ja4Transport)> {
        let fresh = canonical_hello();
        let with = |added: &[u16]| ParsedClientHello {
            extensions: [fresh.extensions.as_slice(), added].concat(),
            ..fresh.clone()
        };
        let without = |removed: u16| ParsedClientHello {
            extensions: fresh
                .extensions
                .iter()
                .copied()
                .filter(|&e| e != removed)
                .collect(),
            ..fresh.clone()
        };
        let grease = ParsedClientHello {
            cipher_suites: [&[0x0a0a][..], &fresh.cipher_suites, &[0xfafa]].concat(),
            extensions: [
                &[0x1a1a][..],
                &fresh.extensions,
                &[0x2a2a, EXT_PRE_SHARED_KEY],
            ]
            .concat(),
            signature_algorithms: [&[0x3a3a][..], &fresh.signature_algorithms].concat(),
            ..fresh.clone()
        };
        let empty = ParsedClientHello {
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            signature_algorithms: Vec::new(),
            alpn_protocols: Vec::new(),
            sni: None,
            ..fresh.clone()
        };
        let sig_only = ParsedClientHello {
            extensions: vec![EXT_SERVER_NAME, EXT_ALPN],
            ..fresh.clone()
        };
        let ext_only = ParsedClientHello {
            signature_algorithms: Vec::new(),
            extensions: [fresh.extensions.as_slice(), &[EXT_PRE_SHARED_KEY]].concat(),
            ..fresh.clone()
        };
        let ip = ParsedClientHello {
            sni: Some("192.0.2.1".into()),
            alpn_protocols: vec![b"http/1.1".to_vec()],
            ..fresh.clone()
        };
        let psk_only = ParsedClientHello {
            extensions: vec![EXT_PRE_SHARED_KEY],
            signature_algorithms: Vec::new(),
            ..fresh.clone()
        };
        vec![
            ("fresh", fresh.clone(), Ja4Transport::Tcp),
            ("fresh quic", fresh.clone(), Ja4Transport::Quic),
            (
                "openssl resumed",
                with(&[EXT_PRE_SHARED_KEY]),
                Ja4Transport::Tcp,
            ),
            (
                "firefox resumed",
                ParsedClientHello {
                    extensions: [
                        without(EXT_SESSION_TICKET).extensions.as_slice(),
                        &[EXT_PRE_SHARED_KEY],
                    ]
                    .concat(),
                    ..fresh.clone()
                },
                Ja4Transport::Tcp,
            ),
            (
                "boringssl resumed",
                ParsedClientHello {
                    extensions: [
                        without(EXT_PADDING).extensions.as_slice(),
                        &[EXT_EARLY_DATA, EXT_PRE_SHARED_KEY],
                    ]
                    .concat(),
                    ..fresh.clone()
                },
                Ja4Transport::Tcp,
            ),
            ("grease resumed", grease, Ja4Transport::Tcp),
            ("empty", empty, Ja4Transport::Tcp),
            ("sig algs only", sig_only, Ja4Transport::Tcp),
            ("extensions only resumed", ext_only, Ja4Transport::Quic),
            ("ip sni http1", ip, Ja4Transport::Tcp),
            ("psk only", psk_only, Ja4Transport::Tcp),
        ]
    }

    fn golden_line(hello: &ParsedClientHello, transport: Ja4Transport) -> String {
        let ja4 = hello.compute_ja4(transport);
        let stacks: Vec<&str> = ja4.listed_stacks().collect();
        format!(
            "{} {} {}",
            ja4.as_str(),
            ja4.client_stack(),
            stacks.join(" ")
        )
    }

    /// Fingerprints are stored in telemetry, operator rules and clearance cookies, so they must
    /// not change by a byte.
    #[test]
    fn fingerprints_and_listed_stacks_keep_their_exact_values() {
        let expected: &[(&str, &str)] = &[
            (
                "fresh",
                "t13d1516h2_8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c 8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c",
            ),
            (
                "fresh quic",
                "q13d1516h2_8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c 8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c",
            ),
            (
                "openssl resumed",
                "t13d1517h2_8daaf6152771_6cdcb247c39b 8daaf6152771_59204b37da4c 8daaf6152771_6cdcb247c39b 8daaf6152771_59204b37da4c 8daaf6152771_f37e75b10bcc 8daaf6152771_f0f44c5491a0 8daaf6152771_e5627efa2ab1",
            ),
            (
                "firefox resumed",
                "t13d1516h2_8daaf6152771_44962037cb13 8daaf6152771_59204b37da4c 8daaf6152771_44962037cb13 8daaf6152771_59204b37da4c 8daaf6152771_f37e75b10bcc 8daaf6152771_f0f44c5491a0 8daaf6152771_e5627efa2ab1",
            ),
            (
                "boringssl resumed",
                "t13d1517h2_8daaf6152771_e4c362a1b069 8daaf6152771_59204b37da4c 8daaf6152771_e4c362a1b069 8daaf6152771_59204b37da4c 8daaf6152771_f37e75b10bcc 8daaf6152771_f0f44c5491a0 8daaf6152771_e5627efa2ab1",
            ),
            (
                "grease resumed",
                "t13d1517h2_8daaf6152771_6cdcb247c39b 8daaf6152771_59204b37da4c 8daaf6152771_6cdcb247c39b 8daaf6152771_59204b37da4c 8daaf6152771_f37e75b10bcc 8daaf6152771_f0f44c5491a0 8daaf6152771_e5627efa2ab1",
            ),
            (
                "empty",
                "t13i000000_000000000000_000000000000 000000000000_000000000000 000000000000_000000000000 000000000000_000000000000",
            ),
            (
                "sig algs only",
                "t13d1502h2_8daaf6152771_0761a685b1fa 8daaf6152771_0761a685b1fa 8daaf6152771_0761a685b1fa 8daaf6152771_0761a685b1fa",
            ),
            (
                "extensions only resumed",
                "q13d1517h2_8daaf6152771_7123b0d0b2c3 8daaf6152771_c59976f09241 8daaf6152771_7123b0d0b2c3 8daaf6152771_c59976f09241 8daaf6152771_7c297624205a 8daaf6152771_fe059a4bc117 8daaf6152771_6d807ffa2a79",
            ),
            (
                "ip sni http1",
                "t13i1516h1_8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c 8daaf6152771_e5627efa2ab1 8daaf6152771_59204b37da4c",
            ),
            (
                "psk only",
                "t13d1501h2_8daaf6152771_d5d54e22bb3e 8daaf6152771_000000000000 8daaf6152771_d5d54e22bb3e 8daaf6152771_000000000000 8daaf6152771_e78b541c01a9 8daaf6152771_4298e3b3ed58 8daaf6152771_abe4a087cb22",
            ),
        ];
        let cases = golden_cases();
        assert_eq!(cases.len(), expected.len());
        for ((name, hello, transport), (expected_name, line)) in cases.iter().zip(expected) {
            assert_eq!(name, expected_name);
            assert_eq!(golden_line(hello, *transport), *line, "{name}");
        }
    }

    #[test]
    fn fingerprints_are_equal_exactly_when_they_list_the_same_stacks() {
        use std::hash::{BuildHasher, RandomState};
        let state = RandomState::new();
        let cases = golden_cases();
        for (name, hello, transport) in &cases {
            let (one, two) = (hello.compute_ja4(*transport), hello.compute_ja4(*transport));
            assert_eq!(one, two, "{name}");
            assert_eq!(one.clone(), two, "{name}");
            assert_eq!(state.hash_one(&one), state.hash_one(&two), "{name}");
            let parsed = Ja4Fingerprint::from(one.as_str().to_owned());
            assert_eq!(
                parsed == one,
                one.listed_stacks().eq(parsed.listed_stacks()),
                "{name}"
            );
        }
        for (a, (name_a, hello_a, transport_a)) in cases.iter().enumerate() {
            for (name_b, hello_b, transport_b) in &cases[a + 1..] {
                let (x, y) = (
                    hello_a.compute_ja4(*transport_a),
                    hello_b.compute_ja4(*transport_b),
                );
                let same = x.as_str() == y.as_str() && x.listed_stacks().eq(y.listed_stacks());
                assert_eq!(x == y, same, "{name_a} vs {name_b}");
            }
        }
    }

    #[test]
    fn list_hashes_match_hashing_the_joined_hex_text() {
        fn joined(values: &[u16]) -> String {
            values
                .iter()
                .map(|value| format!("{value:04x}"))
                .collect::<Vec<_>>()
                .join(",")
        }
        fn oracle(extensions: &[u16], signature_algorithms: &[u16]) -> String {
            if extensions.is_empty() && signature_algorithms.is_empty() {
                return "000000000000".to_string();
            }
            let text = [joined(extensions), joined(signature_algorithms)]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("_");
            Sha256::digest(text.as_bytes())[..6]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        }
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..3000 {
            let list = |next: &mut dyn FnMut() -> u64| -> Vec<u16> {
                let len = usize::try_from(next() % 24).unwrap_or(0);
                (0..len).map(|_| (next() & 0xffff) as u16).collect()
            };
            let (extensions, signature_algorithms) = (list(&mut next), list(&mut next));
            assert_eq!(
                hash_extensions(&extensions, &signature_algorithms),
                oracle(&extensions, &signature_algorithms),
                "{extensions:?} {signature_algorithms:?}"
            );
        }
    }

    fn client_hello_handshake(provider: rustls::crypto::CryptoProvider) -> Vec<u8> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("pq.example").expect("name");
        let mut client = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
        let mut records = Vec::new();
        client.write_tls(&mut records).expect("write");
        // One record from rustls; its payload is the handshake message.
        records[5..].to_vec()
    }

    #[test]
    fn a_post_quantum_client_hello_split_over_records_still_parses() {
        let handshake = client_hello_handshake(crate::tls::crypto_provider().as_ref().clone());
        assert!(
            handshake.len() > 1200,
            "an ML-KEM share does not fit one packet"
        );
        let (first, second) = handshake.split_at(300);
        let mut records = Vec::new();
        for fragment in [first, second] {
            records.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
            records.extend_from_slice(&u16::try_from(fragment.len()).expect("len").to_be_bytes());
            records.extend_from_slice(fragment);
        }
        let parsed = parse_client_hello_records(&records).expect("parsed");
        assert_eq!(parsed.sni.as_deref(), Some("pq.example"));
        assert_eq!(parsed.supported_groups[0], crate::tls::X25519_MLKEM768);
        assert_eq!(
            parsed.compute_ja4(Ja4Transport::Tcp),
            parse_client_hello_handshake(&handshake)
                .expect("whole")
                .compute_ja4(Ja4Transport::Tcp)
        );
    }
}
