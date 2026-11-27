//! Packet captures from `xdp_capture`, written as pcapng under `state/captures/`.

use super::XdpMaps;
use super::maps::{DROP_SLOTS, Expected, PASSED_SLOTS, XdpError, open_checked};
use super::sys::{self, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_RINGBUF, Map};
use crate::config::ConfigEngine;
use crate::layout::DirectoryLayout;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

const CONFIG_SIZE: usize = 64;
const RECORD_SIZE: usize = 152;
const RECORD_HEADER: usize = 24;
pub const CAPTURE_BYTES: u32 = 128;
const CAPTURE_DROPPED: u32 = 0x1;
const CAPTURE_PASSED: u32 = 0x2;
pub const MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SECONDS: u64 = 600;
pub const INCIDENT_SECONDS: u64 = 60;
pub const DEFAULT_MAX_PPS: u64 = 2_000;
const POLL: Duration = Duration::from_millis(50);
const SUFFIX: &str = ".pcapng";
const LINKTYPE_ETHERNET: u16 = 1;

#[derive(Debug)]
pub(super) struct CaptureMaps {
    config: Map,
    ring: Map,
}

impl CaptureMaps {
    pub(super) fn open(pin_dir: &Path) -> Result<Option<Self>, XdpError> {
        if !pin_dir.join("xdp_capture_config").exists() || !pin_dir.join("xdp_capture").exists() {
            return Ok(None);
        }
        Ok(Some(Self {
            config: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_capture_config",
                    map_type: BPF_MAP_TYPE_ARRAY,
                    key_size: 4,
                    value_size: CONFIG_SIZE,
                    min_entries: 1,
                },
            )?,
            ring: open_checked(
                pin_dir,
                &Expected {
                    name: "xdp_capture",
                    map_type: BPF_MAP_TYPE_RINGBUF,
                    key_size: 0,
                    value_size: 0,
                    min_entries: 4_096,
                },
            )?,
        }))
    }

    fn write(&self, cell: &CaptureCell) -> Result<(), XdpError> {
        self.config
            .update(&0u32.to_ne_bytes(), &cell.to_bytes())
            .map_err(XdpError::Map)
    }
}

/// `struct xdp_capture_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CaptureCell {
    enabled: bool,
    which: u32,
    preset: u32,
    port: u16,
    proto: u8,
    sample_one_in: u32,
    max_pps: u64,
    until_ns: u64,
}

impl CaptureCell {
    fn to_bytes(self) -> [u8; CONFIG_SIZE] {
        let mut bytes = [0u8; CONFIG_SIZE];
        bytes[0..4].copy_from_slice(&u32::from(self.enabled).to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.which.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.preset.to_ne_bytes());
        bytes[12..14].copy_from_slice(&self.port.to_ne_bytes());
        bytes[14] = self.proto;
        bytes[16..20].copy_from_slice(&self.sample_one_in.to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.max_pps.to_ne_bytes());
        bytes[32..40].copy_from_slice(&self.until_ns.to_ne_bytes());
        bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureWhich {
    #[default]
    Dropped,
    Passed,
    Both,
}

/// What to capture and for how long. Every filter left out takes all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureRequest {
    pub seconds: u64,
    pub which: CaptureWhich,
    /// A drop counter's name, such as `geoblock` or `synflood`.
    pub preset: Option<String>,
    pub proto: Option<String>,
    pub port: Option<u16>,
    pub sample_one_in: u32,
    pub max_pps: u64,
}

impl Default for CaptureRequest {
    fn default() -> Self {
        Self {
            seconds: 10,
            which: CaptureWhich::Dropped,
            preset: None,
            proto: None,
            port: None,
            sample_one_in: 1,
            max_pps: DEFAULT_MAX_PPS,
        }
    }
}

fn slot_of(name: &str) -> Option<u32> {
    DROP_SLOTS
        .iter()
        .map(|(slot, name)| (u32::from(*slot), *name))
        .chain(PASSED_SLOTS.iter().copied())
        .find(|(_, known)| *known == name)
        .map(|(slot, _)| slot)
}

fn slot_name(slot: u16) -> &'static str {
    let slot = u32::from(slot);
    DROP_SLOTS
        .iter()
        .map(|(known, name)| (u32::from(*known), *name))
        .chain(PASSED_SLOTS.iter().copied())
        .find(|(known, _)| *known == slot)
        .map_or("unknown", |(_, name)| name)
}

fn proto_number(name: &str) -> Option<u8> {
    match name.to_ascii_lowercase().as_str() {
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmp" => Some(1),
        "icmpv6" => Some(58),
        "gre" => Some(47),
        "esp" => Some(50),
        other => other.parse().ok(),
    }
}

impl CaptureRequest {
    fn cell(&self, until_ns: u64) -> Result<CaptureCell, String> {
        if self.seconds == 0 || self.seconds > MAX_SECONDS {
            return Err(format!("a capture lasts from 1 to {MAX_SECONDS} seconds"));
        }
        if self.sample_one_in == 0 || self.max_pps == 0 || self.max_pps > 1_000_000 {
            return Err(
                "sample_one_in and max_pps must be at least 1, max_pps at most 1000000".to_string(),
            );
        }
        let preset = match &self.preset {
            Some(name) => {
                slot_of(name).ok_or_else(|| format!("no drop counter is called {name}"))?
            }
            None => 0,
        };
        let proto = match &self.proto {
            Some(name) => proto_number(name).ok_or_else(|| format!("{name} is no IP protocol"))?,
            None => 0,
        };
        Ok(CaptureCell {
            enabled: true,
            which: match self.which {
                CaptureWhich::Dropped => CAPTURE_DROPPED,
                CaptureWhich::Passed => CAPTURE_PASSED,
                CaptureWhich::Both => CAPTURE_DROPPED | CAPTURE_PASSED,
            },
            preset,
            port: self.port.unwrap_or(0),
            proto,
            sample_one_in: self.sample_one_in,
            max_pps: self.max_pps,
            until_ns,
        })
    }
}

/// One record of the ring, as `struct capture_record` lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPacket {
    pub ts_ns: u64,
    pub len: u32,
    pub ifindex: u32,
    pub slot: u16,
    pub dropped: bool,
    pub data: Vec<u8>,
}

impl CapturedPacket {
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RECORD_SIZE {
            return None;
        }
        let u32_at = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4"));
        let caplen = (u32_at(12) as usize).min(CAPTURE_BYTES as usize);
        Some(Self {
            ts_ns: u64::from_ne_bytes(bytes[0..8].try_into().expect("8")),
            len: u32_at(8),
            ifindex: u32_at(16),
            slot: u16::from_ne_bytes([bytes[20], bytes[21]]),
            dropped: bytes[22] != 0,
            data: bytes[RECORD_HEADER..RECORD_HEADER + caplen].to_vec(),
        })
    }
}

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

fn option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend_from_slice(&code.to_ne_bytes());
    out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_ne_bytes());
    out.extend_from_slice(value);
    pad4(out);
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(12 + body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(length as usize);
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&length.to_ne_bytes());
    out
}

/// pcapng in this host's byte order, with nanosecond timestamps and one interface per ifindex.
pub struct PcapngWriter<W: std::io::Write> {
    out: W,
    interfaces: HashMap<u32, u32>,
    /// Realtime minus monotonic, which turns BPF timestamps into wall-clock time.
    clock_offset_ns: i128,
    written: u64,
}

impl<W: std::io::Write> PcapngWriter<W> {
    /// # Errors
    /// The section header could not be written.
    pub fn new(mut out: W, clock_offset_ns: i128) -> std::io::Result<Self> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&(-1i64).to_ne_bytes());
        option(&mut body, 4, b"DitchDDoS");
        option(&mut body, 0, &[]);
        let header = block(0x0A0D_0D0A, &body);
        out.write_all(&header)?;
        Ok(Self {
            out,
            interfaces: HashMap::new(),
            clock_offset_ns,
            written: header.len() as u64,
        })
    }

    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    fn interface(&mut self, ifindex: u32) -> std::io::Result<u32> {
        if let Some(id) = self.interfaces.get(&ifindex) {
            return Ok(*id);
        }
        let id = u32::try_from(self.interfaces.len()).unwrap_or(u32::MAX);
        let mut body = Vec::new();
        body.extend_from_slice(&LINKTYPE_ETHERNET.to_ne_bytes());
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&CAPTURE_BYTES.to_ne_bytes());
        let name = sys::interface_name(ifindex);
        option(&mut body, 2, name.as_bytes());
        option(&mut body, 9, &[9]);
        option(&mut body, 0, &[]);
        let idb = block(1, &body);
        self.out.write_all(&idb)?;
        self.written += idb.len() as u64;
        self.interfaces.insert(ifindex, id);
        Ok(id)
    }

    /// Writes one packet with a comment that names its verdict and the counter it went to.
    ///
    /// # Errors
    /// Writing failed.
    pub fn packet(&mut self, packet: &CapturedPacket) -> std::io::Result<()> {
        let interface = self.interface(packet.ifindex)?;
        let wall = u64::try_from(i128::from(packet.ts_ns) + self.clock_offset_ns).unwrap_or(0);
        let mut body = Vec::with_capacity(64 + packet.data.len());
        body.extend_from_slice(&interface.to_ne_bytes());
        body.extend_from_slice(&((wall >> 32) as u32).to_ne_bytes());
        body.extend_from_slice(&(wall as u32).to_ne_bytes());
        body.extend_from_slice(&u32::try_from(packet.data.len()).unwrap_or(0).to_ne_bytes());
        body.extend_from_slice(&packet.len.to_ne_bytes());
        body.extend_from_slice(&packet.data);
        pad4(&mut body);
        let comment = format!(
            "{} {}",
            if packet.dropped { "dropped" } else { "passed" },
            slot_name(packet.slot)
        );
        option(&mut body, 1, comment.as_bytes());
        option(&mut body, 0, &[]);
        let epb = block(6, &body);
        self.out.write_all(&epb)?;
        self.written += epb.len() as u64;
        Ok(())
    }

    /// # Errors
    /// Flushing failed.
    pub fn finish(mut self) -> std::io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

/// A capture file under `state/captures/`, named `<unix>-<reason>.pcapng`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureFile {
    pub name: String,
    pub started_unix: u64,
    pub reason: String,
    pub bytes: u64,
}

fn parse_name(name: &str) -> Option<(u64, String)> {
    let stem = name.strip_suffix(SUFFIX)?;
    let (started, reason) = stem.split_once('-')?;
    let started = started.parse().ok()?;
    let safe = !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    safe.then(|| (started, reason.to_string()))
}

fn clean_reason(reason: &str) -> String {
    let cleaned: String = reason
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "manual".to_string()
    } else {
        cleaned
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RunningCapture {
    pub name: String,
    pub until_unix: u64,
    pub request: CaptureRequest,
}

struct Inner {
    maps: Option<Arc<XdpMaps>>,
    dir: PathBuf,
    engine: Option<ConfigEngine>,
}

/// Process-wide, as the ring has one reader whichever handle started it.
static RUNNING: Mutex<Option<RunningCapture>> = Mutex::new(None);
/// Set on shutdown: a running capture ends early and no new one starts, since the process cannot
/// exit, and so no new node can bind the ports, while a capture's blocking loop runs.
static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Starts, lists and removes captures. One runs at a time, since the ring has one reader.
#[derive(Clone)]
pub struct Captures {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Captures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captures")
            .field("dir", &self.inner.dir)
            .finish_non_exhaustive()
    }
}

fn wall_minus_monotonic() -> i128 {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| i128::try_from(since.as_nanos()).unwrap_or(0));
    wall - i128::from(sys::monotonic_ns())
}

impl Captures {
    #[must_use]
    pub fn new(
        maps: Option<Arc<XdpMaps>>,
        layout: &DirectoryLayout,
        engine: Option<ConfigEngine>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                maps,
                dir: layout.captures_dir(),
                engine,
            }),
        }
    }

    /// `false` without XDP, or with a `ditchddos-l3` from before captures.
    #[must_use]
    pub fn available(&self) -> bool {
        self.inner
            .maps
            .as_ref()
            .is_some_and(|maps| maps.capture_maps().is_some())
    }

    #[must_use]
    pub fn running(&self) -> Option<RunningCapture> {
        RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn list(&self) -> Vec<CaptureFile> {
        let mut files: Vec<CaptureFile> = std::fs::read_dir(&self.inner.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                let (started_unix, reason) = parse_name(&name)?;
                let bytes = entry.metadata().ok()?.len();
                Some(CaptureFile {
                    name,
                    started_unix,
                    reason,
                    bytes,
                })
            })
            .collect();
        files.sort_by(|a, b| {
            b.started_unix
                .cmp(&a.started_unix)
                .then(b.name.cmp(&a.name))
        });
        files
    }

    /// The file of a capture, for a download. `None` for any name this module did not write.
    #[must_use]
    pub fn path(&self, name: &str) -> Option<PathBuf> {
        parse_name(name)?;
        let path = self.inner.dir.join(name);
        path.is_file().then_some(path)
    }

    pub fn delete(&self, name: &str) -> bool {
        if self.running().is_some_and(|running| running.name == name) {
            return false;
        }
        self.path(name)
            .is_some_and(|path| std::fs::remove_file(path).is_ok())
    }

    /// Removes captures older than the report retention, then the oldest past the total cap.
    pub fn enforce_retention(&self, retention_days: u64) {
        let now = crate::challenge::unix_now();
        let running = self.running().map(|running| running.name);
        let mut files = self.list();
        files.retain(|file| Some(&file.name) != running.as_ref());
        let mut total: u64 = files.iter().map(|file| file.bytes).sum();
        for file in files.iter().rev() {
            let expired = retention_days > 0
                && now.saturating_sub(file.started_unix) > retention_days.saturating_mul(86_400);
            if (expired || total > MAX_TOTAL_BYTES)
                && std::fs::remove_file(self.inner.dir.join(&file.name)).is_ok()
            {
                total = total.saturating_sub(file.bytes);
            }
        }
    }

    /// Captures overlapping `from..=to`, for an attack report.
    #[must_use]
    pub fn between(&self, from: u64, to: u64) -> Vec<CaptureFile> {
        self.list()
            .into_iter()
            .filter(|file| file.started_unix <= to && file.started_unix + MAX_SECONDS >= from)
            .collect()
    }

    /// Ends a running capture within one poll, keeping what it wrote, and refuses new ones.
    pub fn stop_for_shutdown(&self) {
        STOPPING.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Starts a capture of `request.seconds`.
    ///
    /// # Errors
    /// No capture maps, one running already, a bad filter, or the file or map refused.
    pub fn start(&self, request: CaptureRequest, reason: &str) -> Result<RunningCapture, String> {
        if STOPPING.load(std::sync::atomic::Ordering::Acquire) {
            return Err("the node is shutting down".to_string());
        }
        let maps = self
            .inner
            .maps
            .clone()
            .filter(|maps| maps.capture_maps().is_some())
            .ok_or("this node has no capture maps: attach a current ditchddos-l3")?;
        let until_ns =
            sys::monotonic_ns().saturating_add(request.seconds.saturating_mul(1_000_000_000));
        let cell = request.cell(until_ns)?;
        let mut running = RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if running.is_some() {
            return Err("a capture is running already".to_string());
        }
        std::fs::create_dir_all(&self.inner.dir).map_err(|err| err.to_string())?;
        let started = crate::challenge::unix_now();
        let name = format!("{started}-{}{SUFFIX}", clean_reason(reason));
        let path = self.inner.dir.join(&name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).map_err(|err| err.to_string())?;
        let reader = maps
            .capture_maps()
            .expect("checked")
            .ring
            .ring_reader()
            .map_err(|err| err.to_string())?;
        let stale = reader.drain(|_| {});
        if stale > 0 {
            tracing::debug!(stale, "Discarded records of an earlier capture");
        }
        let writer = PcapngWriter::new(std::io::BufWriter::new(file), wall_minus_monotonic())
            .map_err(|err| err.to_string())?;
        maps.capture_maps()
            .expect("checked")
            .write(&cell)
            .map_err(|err| err.to_string())?;
        let info = RunningCapture {
            name: name.clone(),
            until_unix: started + request.seconds,
            request: request.clone(),
        };
        *running = Some(info.clone());
        drop(running);
        info!(capture = %name, seconds = request.seconds, "Started a packet capture");

        let captures = self.clone();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(request.seconds);
        tokio::task::spawn_blocking(move || {
            let mut writer = writer;
            let mut failed = None;
            while tokio::time::Instant::now() < deadline
                && writer.written() < MAX_CAPTURE_BYTES
                && !STOPPING.load(std::sync::atomic::Ordering::Acquire)
            {
                reader.drain(|bytes| {
                    if failed.is_none()
                        && let Some(packet) = CapturedPacket::parse(bytes)
                        && let Err(err) = writer.packet(&packet)
                    {
                        failed = Some(err);
                    }
                });
                if failed.is_some() {
                    break;
                }
                std::thread::sleep(POLL);
            }
            if let Some(maps) = maps.capture_maps()
                && let Err(err) = maps.write(&CaptureCell::default())
            {
                warn!(%err, "Could not stop the XDP capture");
            }
            reader.drain(|bytes| {
                if failed.is_none()
                    && writer.written() < MAX_CAPTURE_BYTES
                    && let Some(packet) = CapturedPacket::parse(bytes)
                    && let Err(err) = writer.packet(&packet)
                {
                    failed = Some(err);
                }
            });
            let bytes = writer.written();
            if let Err(err) = writer.finish() {
                failed.get_or_insert(err);
            }
            match failed {
                Some(err) => warn!(capture = %name, %err, "A packet capture failed"),
                None => info!(capture = %name, bytes, "Finished a packet capture"),
            }
            *RUNNING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            let retention = captures
                .inner
                .engine
                .as_ref()
                .map_or(0, |engine| u64::from(engine.load().reports.retention_days));
            captures.enforce_retention(retention);
        });
        Ok(info)
    }

    /// Captures 60 seconds of every packet at the start of each attack this node detects.
    pub fn spawn_incident_trigger(
        &self,
        detector: crate::notify::AttackDetector,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self.available() {
            return None;
        }
        let captures = self.clone();
        Some(tokio::spawn(async move {
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut ticks = tokio::time::interval(Duration::from_secs(2));
            loop {
                ticks.tick().await;
                let open: Vec<_> = detector
                    .incidents(crate::challenge::unix_now())
                    .into_iter()
                    .filter(|incident| incident.ended_at.is_none())
                    .collect();
                for incident in &open {
                    if !seen.insert(incident.id.clone()) || captures.running().is_some() {
                        continue;
                    }
                    let request = CaptureRequest {
                        seconds: INCIDENT_SECONDS,
                        which: CaptureWhich::Both,
                        ..CaptureRequest::default()
                    };
                    if let Err(err) = captures.start(request, &format!("incident-{}", incident.id))
                    {
                        warn!(%err, "Could not capture packets for an incident");
                    }
                }
                seen.retain(|id| open.iter().any(|incident| incident.id == *id));
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(slot: u16, dropped: bool) -> CapturedPacket {
        CapturedPacket {
            ts_ns: 1_000_000_000,
            len: 60,
            ifindex: 1,
            slot,
            dropped,
            data: vec![0xab; 60],
        }
    }

    /// Walks the blocks of a pcapng file and returns their types and EPB comments.
    fn blocks(bytes: &[u8]) -> Vec<(u32, String)> {
        let mut at = 0;
        let mut out = Vec::new();
        while at + 12 <= bytes.len() {
            let kind = u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
            let length = u32::from_ne_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
            assert_eq!(length % 4, 0);
            let trailer =
                u32::from_ne_bytes(bytes[at + length - 4..at + length].try_into().unwrap())
                    as usize;
            assert_eq!(length, trailer);
            let comment = if kind == 6 {
                let caplen =
                    u32::from_ne_bytes(bytes[at + 20..at + 24].try_into().unwrap()) as usize;
                let options = at + 28 + caplen.next_multiple_of(4);
                let len = u16::from_ne_bytes(bytes[options + 2..options + 4].try_into().unwrap())
                    as usize;
                String::from_utf8_lossy(&bytes[options + 4..options + 4 + len]).into_owned()
            } else {
                String::new()
            };
            out.push((kind, comment));
            at += length;
        }
        assert_eq!(at, bytes.len());
        out
    }

    #[test]
    fn pcapng_blocks_are_well_formed_and_named() {
        let mut writer = PcapngWriter::new(Vec::new(), 0).unwrap();
        writer
            .packet(&packet(u16::from(super::super::PRESET_GEOBLOCK), true))
            .unwrap();
        writer.packet(&packet(0, false)).unwrap();
        let bytes = writer.finish().unwrap();
        let blocks = blocks(&bytes);
        assert_eq!(
            blocks.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
            [0x0A0D_0D0A, 1, 6, 6]
        );
        assert_eq!(blocks[2].1, "dropped geoblock");
        assert_eq!(blocks[3].1, "passed passed");
    }

    #[test]
    fn a_record_reads_back_from_the_ring_layout() {
        let mut raw = vec![0u8; RECORD_SIZE];
        raw[0..8].copy_from_slice(&7u64.to_ne_bytes());
        raw[8..12].copy_from_slice(&1500u32.to_ne_bytes());
        raw[12..16].copy_from_slice(&128u32.to_ne_bytes());
        raw[16..20].copy_from_slice(&3u32.to_ne_bytes());
        raw[20..22].copy_from_slice(&15u16.to_ne_bytes());
        raw[22] = 1;
        let packet = CapturedPacket::parse(&raw).unwrap();
        assert_eq!(
            (
                packet.ts_ns,
                packet.len,
                packet.ifindex,
                packet.slot,
                packet.dropped
            ),
            (7, 1500, 3, 15, true)
        );
        assert_eq!(packet.data.len(), 128);
        assert!(CapturedPacket::parse(&raw[..100]).is_none());
    }

    #[test]
    fn requests_name_presets_and_protocols() {
        let request = CaptureRequest {
            preset: Some("synflood".into()),
            proto: Some("udp".into()),
            port: Some(53),
            which: CaptureWhich::Both,
            ..CaptureRequest::default()
        };
        let cell = request.cell(9).unwrap();
        assert_eq!(
            (cell.preset, cell.proto, cell.port, cell.which),
            (15, 17, 53, 3)
        );
        let bytes = cell.to_bytes();
        assert_eq!(&bytes[32..40], &9u64.to_ne_bytes());
        for bad in [
            CaptureRequest {
                seconds: 0,
                ..CaptureRequest::default()
            },
            CaptureRequest {
                seconds: MAX_SECONDS + 1,
                ..CaptureRequest::default()
            },
            CaptureRequest {
                preset: Some("nothing".into()),
                ..CaptureRequest::default()
            },
            CaptureRequest {
                proto: Some("smoke".into()),
                ..CaptureRequest::default()
            },
        ] {
            assert!(bad.cell(0).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn retention_and_the_total_cap_remove_the_oldest_first() {
        let tmp = tempfile::TempDir::new().unwrap();
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().unwrap();
        let captures = Captures::new(None, &layout, None);
        std::fs::create_dir_all(layout.captures_dir()).unwrap();
        let now = crate::challenge::unix_now();
        for (age, name) in [(10 * 86_400, "old"), (3_600, "recent"), (60, "fresh")] {
            std::fs::write(
                layout
                    .captures_dir()
                    .join(format!("{}-{name}.pcapng", now - age)),
                b"x",
            )
            .unwrap();
        }
        std::fs::write(layout.captures_dir().join("notes.txt"), b"x").unwrap();
        assert_eq!(captures.list().len(), 3);
        captures.enforce_retention(7);
        let names: Vec<String> = captures
            .list()
            .into_iter()
            .map(|file| file.reason)
            .collect();
        assert_eq!(names, ["fresh", "recent"]);
        assert!(captures.path("../config.json").is_none());
        assert!(captures.path("notes.txt").is_none());
        assert!(captures.delete(&format!("{}-fresh.pcapng", now - 60)));
        assert_eq!(captures.list().len(), 1);
    }
}
