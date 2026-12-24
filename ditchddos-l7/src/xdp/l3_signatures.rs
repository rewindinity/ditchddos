//! Signatures of a packet flood that keeps every source under the limits: header fields and first
//! payload bytes that most of one kind of packet shares during an attack and normal traffic of
//! that kind almost never has.

use super::XdpMaps;
use super::maps::XdpError;
use super::stages::{FLAG_SAMPLES, FLAG_SIGNATURES, StageMaps};
use super::sys;
use crate::config::{ConfigEngine, L3SignatureConfig, L3SignatureMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tracing::warn;

pub(super) const SIGNATURE_SLOTS: usize = 8;
pub(super) const SIGNATURE_SIZE: usize = 64;
const SAMPLE_SIZE: usize = 64;
const ACTION_OFF: u32 = 0;
const ACTION_DROP: u32 = 1;
const ACTION_OBSERVE: u32 = 2;

/// A search goes over every combination of fields.
const MINE_EVERY_NS: u64 = 5_000_000_000;
const POLL: Duration = Duration::from_millis(500);
/// How far ahead the filter may sample without hearing from this process again.
const SAMPLE_LEASE_NS: u64 = 10_000_000_000;
const NORMAL_ONE_IN: u32 = 64;
const NORMAL_MAX_PPS: u64 = 200;
const INCIDENT_ONE_IN: u32 = 4;
const INCIDENT_MAX_PPS: u64 = 2_000;

const RESERVOIR: usize = 2_000;
/// The kinds of packet kept apart, past which a new one takes the place of the rarest.
const MAX_CLASSES: usize = 256;
const MIN_INCIDENT_SAMPLES: usize = 500;
/// Fewer normal packets of a kind than this say nothing about what a signature would hit.
const MIN_NORMAL_SAMPLES: usize = 100;
/// One source is what the per-source limits are for, and could be a single large transfer.
const MIN_SOURCES: usize = 32;
const MIN_COVERAGE: f64 = 0.8;
const MAX_NORMAL_RATE: f64 = 0.01;
const MAX_FIELDS: usize = 3;

/// A packet as the filter describes it, in the byte order of `struct xdp_signature`.
type Words = [[u8; 8]; 3];

/// Fields a signature is made of: their name, word, first byte and length. `payload` and
/// `payload8` overlap, so only one is used at a time.
const FIELDS: [(&str, usize, usize, usize); 7] = [
    ("ttl", 0, 2, 1),
    ("length", 0, 4, 2),
    ("window", 0, 6, 2),
    ("source_port", 1, 0, 2),
    ("dest_port", 1, 2, 2),
    ("payload", 2, 0, 4),
    ("payload8", 2, 0, 8),
];
const FIELD_WINDOW: usize = 2;
const FIELD_DEST_PORT: usize = 4;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn field(words: &Words, index: usize) -> u64 {
    let (_, word, at, len) = FIELDS[index];
    words[word][at..at + len]
        .iter()
        .fold(0, |value, byte| value << 8 | u64::from(*byte))
}

/// `struct xdp_signature`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct SignatureCell {
    value: Words,
    mask: Words,
    until_ns: u64,
    action: u32,
    profile: u32,
}

impl SignatureCell {
    pub(super) fn from_bytes(bytes: &[u8; SIGNATURE_SIZE]) -> Self {
        let words = |at: usize| -> Words {
            std::array::from_fn(|index| {
                bytes[at + index * 8..at + index * 8 + 8]
                    .try_into()
                    .expect("8 bytes")
            })
        };
        Self {
            value: words(0),
            mask: words(24),
            until_ns: u64::from_ne_bytes(bytes[48..56].try_into().expect("8 bytes")),
            action: u32::from_ne_bytes(bytes[56..60].try_into().expect("4 bytes")),
            profile: u32::from_ne_bytes(bytes[60..64].try_into().expect("4 bytes")),
        }
    }

    pub(super) fn to_bytes(self) -> [u8; SIGNATURE_SIZE] {
        let mut bytes = [0u8; SIGNATURE_SIZE];
        for (index, word) in self.value.iter().chain(&self.mask).enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(word);
        }
        bytes[48..56].copy_from_slice(&self.until_ns.to_ne_bytes());
        bytes[56..60].copy_from_slice(&self.action.to_ne_bytes());
        bytes[60..64].copy_from_slice(&self.profile.to_ne_bytes());
        bytes
    }

    fn new(class: Class, fields: &[(usize, u64)], profile: u32) -> Self {
        let mut cell = Self {
            profile,
            ..Self::default()
        };
        cell.value[0][0] = class.proto;
        cell.mask[0][0] = 0xff;
        if class.proto == IPPROTO_TCP {
            cell.value[0][1] = class.flags;
            cell.mask[0][1] = 0xff;
        }
        for (index, value) in fields {
            let (_, word, at, len) = FIELDS[*index];
            cell.value[word][at..at + len].copy_from_slice(&value.to_be_bytes()[8 - len..]);
            cell.mask[word][at..at + len].fill(0xff);
        }
        cell
    }

    fn same_match(&self, other: &Self) -> bool {
        self.value == other.value && self.mask == other.mask && self.profile == other.profile
    }

    /// Stable for one match, so that an operator's choice survives the slot changing.
    fn id(&self) -> String {
        let hash = self
            .value
            .iter()
            .chain(&self.mask)
            .flatten()
            .chain(&self.profile.to_ne_bytes())
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
            });
        format!("{:08x}", (hash >> 32) as u32 ^ hash as u32)
    }

    fn parts(&self) -> Vec<(String, String)> {
        let mut parts = Vec::new();
        if self.mask[0][0] != 0 {
            let proto = match self.value[0][0] {
                IPPROTO_TCP => "tcp".to_string(),
                IPPROTO_UDP => "udp".to_string(),
                1 => "icmp".to_string(),
                58 => "icmpv6".to_string(),
                other => other.to_string(),
            };
            parts.push(("proto".to_string(), proto));
        }
        if self.mask[0][1] != 0 {
            parts.push(("tcp_flags".to_string(), flag_names(self.value[0][1])));
        }
        for (index, (name, word, at, len)) in FIELDS.iter().enumerate() {
            let set = self.mask[*word][*at..at + len]
                .iter()
                .all(|byte| *byte == 0xff);
            let wider = *name == "payload" && self.mask[2][4..].iter().all(|byte| *byte == 0xff);
            if !set || wider {
                continue;
            }
            let value = field(&self.value, index);
            let text = if name.starts_with("payload") {
                format!("{value:0width$x}", width = len * 2)
            } else {
                value.to_string()
            };
            parts.push((name.trim_end_matches('8').to_string(), text));
        }
        parts
    }
}

fn flag_names(flags: u8) -> String {
    let names: Vec<&str> = [
        (0x02, "syn"),
        (0x10, "ack"),
        (0x08, "psh"),
        (0x01, "fin"),
        (0x04, "rst"),
        (0x20, "urg"),
        (0x40, "ece"),
        (0x80, "cwr"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (flags & bit != 0).then_some(name))
    .collect();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join("+")
    }
}

/// Packets are compared only with others of their protocol and TCP flags. A share of all traffic
/// would call a match on every SYN harmless, because SYNs are few.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Class {
    proto: u8,
    flags: u8,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    words: Words,
    source: [u8; 16],
    profile: u32,
}

impl Sample {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; SAMPLE_SIZE] = bytes.get(..SAMPLE_SIZE)?.try_into().ok()?;
        Some(Self {
            words: std::array::from_fn(|index| {
                bytes[index * 8..index * 8 + 8].try_into().expect("8 bytes")
            }),
            source: bytes[24..40].try_into().expect("16 bytes"),
            profile: u32::from_ne_bytes(bytes[56..60].try_into().expect("4 bytes")),
        })
    }

    fn class(&self) -> Class {
        let proto = self.words[0][0];
        Class {
            proto,
            flags: if proto == IPPROTO_TCP {
                self.words[0][1]
            } else {
                0
            },
        }
    }
}

/// Algorithm R that forgets: `seen` stops growing, so that a week of samples does not keep today's
/// traffic out.
#[derive(Debug, Default)]
struct Reservoir {
    items: Vec<Sample>,
    seen: u64,
    state: u64,
    /// The samples of this kind, and those of the kinds it took the place of.
    rank: u64,
}

impl Reservoir {
    fn add(&mut self, item: Sample) {
        self.seen = (self.seen + 1).min(RESERVOIR as u64 * 10);
        if self.items.len() < RESERVOIR {
            self.items.push(item);
            return;
        }
        self.state = self
            .state
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        let slot = (self.state >> 33) % self.seen;
        if let Some(place) = self.items.get_mut(slot as usize) {
            *place = item;
        }
    }
}

/// Samples by the target they went to, `0` being the host, and their class.
type Classes = BTreeMap<(u32, Class), Reservoir>;

fn add(classes: &mut Classes, sample: Sample) {
    let key = (sample.profile, sample.class());
    let mut inherited = 0;
    if classes.len() >= MAX_CLASSES && !classes.contains_key(&key) {
        // A flood of made-up protocols and flags must not keep out the kind that matters. With the
        // rank handed on, one that holds more than 1/MAX_CLASSES of the samples stays for good.
        let rarest = classes.iter().min_by_key(|(_, held)| held.rank);
        if let Some((rarest, rank)) = rarest.map(|(key, held)| (*key, held.rank)) {
            classes.remove(&rarest);
            inherited = rank;
        }
    }
    let class = classes.entry(key).or_insert_with(|| Reservoir {
        rank: inherited,
        ..Reservoir::default()
    });
    class.rank += 1;
    class.add(sample);
}

#[derive(Debug, Clone, PartialEq)]
struct Found {
    fields: Vec<(usize, u64)>,
    coverage: f64,
    normal_rate: f64,
    /// Enough normal packets of the class were seen to know what else it would match.
    certain: bool,
}

fn matches(words: &Words, fields: &[(usize, u64)]) -> bool {
    fields
        .iter()
        .all(|(index, value)| field(words, *index) == *value)
}

fn combinations(usable: &[usize], size: usize) -> Vec<Vec<usize>> {
    if size == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for (at, first) in usable.iter().enumerate() {
        for mut rest in combinations(&usable[at + 1..], size - 1) {
            rest.insert(0, *first);
            out.push(rest);
        }
    }
    out
}

/// The most common values of up to [`MAX_FIELDS`] fields taken together, and how often they occur.
fn most_common(samples: &[Sample], fields: &[usize]) -> ([u64; MAX_FIELDS], usize) {
    let mut counts: HashMap<[u64; MAX_FIELDS], usize> = HashMap::new();
    for sample in samples {
        let mut values = [0; MAX_FIELDS];
        for (value, index) in values.iter_mut().zip(fields) {
            *value = field(&sample.words, *index);
        }
        *counts.entry(values).or_default() += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .unwrap_or_default()
}

/// The fewest fields whose most common value covers 80 % of the attack's packets of a class, from
/// many sources, and at most 1 % of the normal ones.
fn find(class: Class, incident: &[Sample], normal: &[&Sample]) -> Option<Found> {
    if incident.len() < MIN_INCIDENT_SAMPLES {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let coverage_of = |count: usize| count as f64 / incident.len() as f64;
    let usable: Vec<usize> = (0..FIELDS.len())
        .filter(|index| match *index {
            FIELD_WINDOW => class.proto == IPPROTO_TCP,
            3 | FIELD_DEST_PORT => matches!(class.proto, IPPROTO_TCP | IPPROTO_UDP),
            _ => true,
        })
        // Fields that vary by themselves vary in every combination too.
        .filter(|index| coverage_of(most_common(incident, &[*index]).1) >= MIN_COVERAGE)
        .collect();
    for size in 1..=MAX_FIELDS {
        let mut best: Option<Found> = None;
        for combo in combinations(&usable, size) {
            // The service under attack is what its real clients share too.
            if combo == [FIELD_DEST_PORT] || (combo.contains(&5) && combo.contains(&6)) {
                continue;
            }
            let (values, count) = most_common(incident, &combo);
            let coverage = coverage_of(count);
            if coverage < MIN_COVERAGE
                || best.as_ref().is_some_and(|best| best.coverage >= coverage)
            {
                continue;
            }
            let fields: Vec<(usize, u64)> = combo.into_iter().zip(values).collect();
            let sources: HashSet<[u8; 16]> = incident
                .iter()
                .filter(|sample| matches(&sample.words, &fields))
                .map(|sample| sample.source)
                .take(MIN_SOURCES * 64)
                .collect();
            if sources.len() < MIN_SOURCES {
                continue;
            }
            let hit = normal
                .iter()
                .filter(|sample| matches(&sample.words, &fields))
                .count();
            #[allow(clippy::cast_precision_loss)]
            let normal_rate = hit as f64 / normal.len().max(1) as f64;
            if normal_rate > MAX_NORMAL_RATE {
                continue;
            }
            best = Some(Found {
                fields,
                coverage,
                normal_rate,
                certain: normal.len() >= MIN_NORMAL_SAMPLES,
            });
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
struct Live {
    cell: SignatureCell,
    /// `None` for one an earlier run of this process left in the map.
    found: Option<(f64, f64, bool)>,
    created: u64,
    expires: u64,
    /// The map's counter when this signature took the slot.
    hits_before: u64,
}

/// One signature for the panel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignatureStatus {
    pub id: String,
    /// The target it applies to, or every packet.
    pub target: Option<String>,
    pub parts: Vec<(String, String)>,
    /// `drop` or `observe`.
    pub action: String,
    pub hits: u64,
    /// The share of the attack's packets of this kind it matched when found.
    pub coverage: Option<f64>,
    pub normal_rate: Option<f64>,
    /// `false` when too few normal packets of the kind were seen, and then it never drops by
    /// itself.
    pub certain: bool,
    pub created: u64,
    pub expires: u64,
}

// The shares are finite, so equality is total.
impl Eq for SignatureStatus {}

#[derive(Debug, Default)]
struct State {
    normal: Classes,
    /// Since the attack began.
    incident: Classes,
    hot: bool,
    live: [Option<Live>; SIGNATURE_SLOTS],
    /// Matches an operator removed or set to drop, which mining must not undo.
    dismissed: HashSet<String>,
    adopted: bool,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn status(maps: &StageMaps) -> Result<Vec<SignatureStatus>, XdpError> {
    let live = state().live.clone();
    let now = sys::monotonic_ns();
    let mut signatures = Vec::new();
    for (slot, live) in (0u32..).zip(live) {
        let cell = maps.signature(slot)?;
        if cell.action == ACTION_OFF || cell.until_ns != 0 && cell.until_ns <= now {
            continue;
        }
        let live = live
            .filter(|live| live.cell.same_match(&cell))
            .unwrap_or_default();
        signatures.push(SignatureStatus {
            id: cell.id(),
            target: maps.target_name(cell.profile),
            parts: cell.parts(),
            action: if cell.action == ACTION_DROP {
                "drop"
            } else {
                "observe"
            }
            .to_string(),
            hits: maps.signature_hits(slot)?.saturating_sub(live.hits_before),
            coverage: live.found.map(|(coverage, _, _)| coverage),
            normal_rate: live.found.map(|(_, rate, _)| rate),
            certain: live.found.is_some_and(|(_, _, certain)| certain),
            created: live.created,
            expires: live.expires,
        });
    }
    Ok(signatures)
}

/// Looks for one signature in each class of the incident's samples that has none yet.
fn mine(normal: &Classes, incident: &Classes) -> Vec<(SignatureCell, Found)> {
    let mut found = Vec::new();
    for ((profile, class), samples) in incident {
        // A signature for the host applies to every target as well, so all their traffic counts.
        let baseline: Vec<&Sample> = normal
            .iter()
            .filter(|((other, kind), _)| kind == class && (*profile == 0 || other == profile))
            .flat_map(|(_, reservoir)| &reservoir.items)
            .collect();
        if let Some(signature) = find(*class, &samples.items, &baseline) {
            found.push((
                SignatureCell::new(*class, &signature.fields, *profile),
                signature,
            ));
        }
    }
    found
}

impl XdpMaps {
    /// Switches a live signature between observing and dropping. `false` when there is none.
    pub fn set_signature(&self, id: &str, enforce: bool) -> Result<bool, XdpError> {
        self.change_signature(id, |cell| {
            cell.action = if enforce { ACTION_DROP } else { ACTION_OBSERVE };
        })
    }

    /// Takes a signature out, and keeps the same one from being found again until a restart.
    pub fn remove_signature(&self, id: &str) -> Result<bool, XdpError> {
        self.change_signature(id, |cell| *cell = SignatureCell::default())
    }

    fn change_signature(
        &self,
        id: &str,
        change: impl Fn(&mut SignatureCell),
    ) -> Result<bool, XdpError> {
        let Some(maps) = self.stage_maps() else {
            return Ok(false);
        };
        let mut state = state();
        for slot in 0..SIGNATURE_SLOTS {
            let mut cell = maps.signature(slot as u32)?;
            if cell.action == ACTION_OFF || cell.id() != id {
                continue;
            }
            change(&mut cell);
            maps.write_signature(slot as u32, &cell)?;
            if cell.action == ACTION_OFF {
                state.dismissed.insert(id.to_owned());
                state.live[slot] = None;
            } else if let Some(live) = &mut state.live[slot] {
                live.cell = cell;
            }
            return Ok(true);
        }
        Ok(false)
    }
}

/// Follows the incidents of this node and keeps the filter's signatures.
struct Miner {
    maps: Arc<XdpMaps>,
    managed: bool,
    mined_ns: u64,
}

impl Miner {
    fn tick(
        &mut self,
        ring: &sys::RingReader,
        config: Option<&L3SignatureConfig>,
        hot: bool,
    ) -> Result<(), XdpError> {
        let Some(maps) = self.maps.stage_maps() else {
            return Ok(());
        };
        let config = config.filter(|config| config.mode != L3SignatureMode::Off);
        let Some(config) = config else {
            if self.managed {
                maps.edit_config(FLAG_SIGNATURES | FLAG_SAMPLES, 0, |cell| {
                    cell.sample_until_ns = 0;
                })?;
                for slot in 0..SIGNATURE_SLOTS as u32 {
                    maps.write_signature(slot, &SignatureCell::default())?;
                }
                *state() = State::default();
                self.managed = false;
            }
            return Ok(());
        };
        let now = crate::challenge::unix_now();
        let now_ns = sys::monotonic_ns();
        self.managed = true;

        let mut state = state();
        if !state.adopted {
            // One an earlier run found still holds back its attack, while this run has no
            // baseline yet to find it with.
            for (slot, live) in state.live.iter_mut().enumerate() {
                let cell = maps.signature(slot as u32)?;
                if cell.action != ACTION_OFF && (cell.until_ns == 0 || cell.until_ns > now_ns) {
                    *live = Some(Live {
                        cell,
                        created: now,
                        expires: now + cell.until_ns.saturating_sub(now_ns) / 1_000_000_000,
                        ..Live::default()
                    });
                }
            }
            state.adopted = true;
        }
        if hot && !state.hot {
            state.incident.clear();
        }
        state.hot = hot;
        ring.drain(|bytes| {
            if let Some(sample) = Sample::parse(bytes) {
                let State {
                    normal, incident, ..
                } = &mut *state;
                add(if hot { incident } else { normal }, sample);
            }
        });

        let until_ns = now_ns + config.linger_secs.max(1) * 1_000_000_000;
        for (slot, entry) in state.live.iter_mut().enumerate() {
            let Some(live) = entry else {
                continue;
            };
            if hot {
                live.expires = now + config.linger_secs;
                live.cell.until_ns = until_ns;
                maps.write_signature(slot as u32, &live.cell)?;
            } else if live.expires <= now {
                maps.write_signature(slot as u32, &SignatureCell::default())?;
                *entry = None;
            }
        }
        if hot && now_ns.saturating_sub(self.mined_ns) >= MINE_EVERY_NS {
            self.mined_ns = now_ns;
            // Only this task touches the samples, and the panel must not wait for the search.
            let normal = std::mem::take(&mut state.normal);
            let incident = std::mem::take(&mut state.incident);
            drop(state);
            let signatures = mine(&normal, &incident);
            state = self::state();
            (state.normal, state.incident) = (normal, incident);
            for (cell, found) in signatures {
                Self::add_signature(maps, &mut state, config, cell, &found, now, until_ns)?;
            }
        }
        let any = state.live.iter().any(Option::is_some);
        drop(state);

        let flags = FLAG_SAMPLES | if any { FLAG_SIGNATURES } else { 0 };
        maps.edit_config(FLAG_SIGNATURES | FLAG_SAMPLES, flags, |cell| {
            // Rewritten only at half its length, so that a quiet node writes the map rarely.
            if cell.sample_until_ns < now_ns + SAMPLE_LEASE_NS / 2 {
                cell.sample_until_ns = now_ns + SAMPLE_LEASE_NS;
            }
            (cell.sample_one_in, cell.sample_max_pps) = if hot {
                (INCIDENT_ONE_IN, INCIDENT_MAX_PPS)
            } else {
                (NORMAL_ONE_IN, NORMAL_MAX_PPS)
            };
        })?;
        Ok(())
    }

    fn add_signature(
        maps: &StageMaps,
        state: &mut State,
        config: &L3SignatureConfig,
        mut cell: SignatureCell,
        found: &Found,
        now: u64,
        until_ns: u64,
    ) -> Result<(), XdpError> {
        let known = state
            .live
            .iter()
            .flatten()
            .any(|live| live.cell.same_match(&cell));
        if known || state.dismissed.contains(&cell.id()) {
            return Ok(());
        }
        let Some(slot) = state.live.iter().position(Option::is_none) else {
            return Ok(());
        };
        cell.until_ns = until_ns;
        cell.action = if config.mode == L3SignatureMode::Enforce && found.certain {
            ACTION_DROP
        } else {
            ACTION_OBSERVE
        };
        let hits_before = maps.signature_hits(slot as u32)?;
        maps.write_signature(slot as u32, &cell)?;
        warn!(
            id = %cell.id(),
            coverage = found.coverage,
            normal_rate = found.normal_rate,
            certain = found.certain,
            drops = cell.action == ACTION_DROP,
            parts = ?cell.parts(),
            "Found a packet flood signature"
        );
        state.live[slot] = Some(Live {
            cell,
            found: Some((found.coverage, found.normal_rate, found.certain)),
            created: now,
            expires: now + config.linger_secs,
            hits_before,
        });
        Ok(())
    }
}

/// `None` when the loaded `ditchddos-l3` predates signatures.
pub fn spawn_signature_miner(
    maps: &Arc<XdpMaps>,
    engine: ConfigEngine,
    detector: crate::notify::AttackDetector,
) -> Option<tokio::task::JoinHandle<()>> {
    let ring = match maps.stage_maps()?.samples.ring_reader() {
        Ok(ring) => ring,
        Err(err) => {
            warn!(%err, "Failed to open the ring of packet samples, so no signatures are looked for");
            return None;
        }
    };
    let mut miner = Miner {
        maps: Arc::clone(maps),
        managed: false,
        mined_ns: 0,
    };
    let mut ring = Some(ring);
    Some(tokio::spawn(async move {
        let mut ticks = tokio::time::interval(POLL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let config = engine.load().xdp.signatures.clone();
            if config.is_none() && !miner.managed {
                continue;
            }
            let hot = detector
                .incidents(crate::challenge::unix_now())
                .iter()
                .any(|incident| {
                    incident.ended_at.is_none() && incident.kind == crate::notify::IncidentKind::L3
                });
            let Some(reader) = ring.take() else { return };
            let work = tokio::task::spawn_blocking(move || {
                let result = miner.tick(&reader, config.as_ref(), hot);
                (miner, reader, result)
            });
            match work.await {
                Ok((back, reader, result)) => {
                    miner = back;
                    ring = Some(reader);
                    if let Err(err) = result {
                        warn!(%err, "Failed to update the packet signatures");
                    }
                }
                Err(err) => {
                    warn!(%err, "The packet signature task failed");
                    return;
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYN: Class = Class {
        proto: IPPROTO_TCP,
        flags: 2,
    };

    /// Real clients vary in TTL, window and length; `n` picks them.
    fn normal(n: usize) -> Sample {
        let mut words = Words::default();
        words[0] = [
            6,
            2,
            40 + (n % 25) as u8,
            0,
            0,
            52 + (n % 3) as u8 * 4,
            (n % 200) as u8,
            240,
        ];
        words[1][..4].copy_from_slice(&[128 + (n % 100) as u8, (n % 251) as u8, 1, 187]);
        Sample {
            words,
            source: [(n % 250) as u8; 16],
            profile: 0,
        }
    }

    fn flood(n: usize) -> Sample {
        let mut sample = normal(n);
        sample.words[0][4..].copy_from_slice(&[0, 40, 4, 0]);
        sample
    }

    #[test]
    fn a_flood_is_told_apart_by_what_real_packets_never_have() {
        let attack: Vec<Sample> = (0..1_000)
            .map(|n| if n % 10 == 0 { normal(n) } else { flood(n) })
            .collect();
        let usual: Vec<Sample> = (0..500).map(normal).collect();
        let usual: Vec<&Sample> = usual.iter().collect();
        let found = find(SYN, &attack, &usual).expect("signature");
        assert_eq!(found.fields.len(), 1);
        assert!(found.certain && found.coverage >= 0.9);
        let cell = SignatureCell::new(SYN, &found.fields, 0);
        let hits = |sample: &Sample| {
            (0..3).all(|word| {
                (0..8).all(|at| {
                    (sample.words[word][at] ^ cell.value[word][at]) & cell.mask[word][at] == 0
                })
            })
        };
        assert!(hits(&flood(3)));
        assert!(!usual.iter().any(|sample| hits(sample)));
        assert_eq!(SignatureCell::from_bytes(&cell.to_bytes()), cell);
    }

    #[test]
    fn made_up_protocols_do_not_keep_the_flood_out_of_the_samples() {
        let mut classes = Classes::new();
        let noise = |n: usize| {
            let mut sample = normal(n);
            sample.words[0][0] = (n % 256) as u8;
            sample.words[0][1] = 0;
            sample.profile = (n / 256 % 4) as u32;
            sample
        };
        for n in 0..MAX_CLASSES * 4 {
            add(&mut classes, noise(n));
        }
        for n in 0..4_000 {
            add(&mut classes, noise(n));
            add(&mut classes, flood(n));
        }
        assert_eq!(classes.len(), MAX_CLASSES);
        let kept = classes.get(&(0, SYN)).map_or(0, |held| held.items.len());
        assert!(kept >= MIN_INCIDENT_SAMPLES, "{kept}");
    }

    #[test]
    fn more_of_the_usual_traffic_has_no_signature() {
        let crowd: Vec<Sample> = (0..2_000).map(normal).collect();
        let usual: Vec<&Sample> = crowd.iter().take(500).collect();
        assert_eq!(find(SYN, &crowd, &usual), None);
    }

    #[test]
    fn one_source_makes_no_signature() {
        let attack: Vec<Sample> = (0..1_000)
            .map(|n| Sample {
                source: [1; 16],
                ..flood(n)
            })
            .collect();
        let usual: Vec<Sample> = (0..500).map(normal).collect();
        let usual: Vec<&Sample> = usual.iter().collect();
        assert_eq!(find(SYN, &attack, &usual), None);
    }

    #[test]
    fn without_normal_packets_of_the_kind_a_signature_is_not_certain() {
        let attack: Vec<Sample> = (0..1_000).map(flood).collect();
        let found = find(SYN, &attack, &[]).expect("signature");
        assert!(!found.certain);
    }

    #[test]
    fn parts_read_as_a_person_writes_them() {
        let cell = SignatureCell::new(
            Class {
                proto: IPPROTO_UDP,
                flags: 0,
            },
            &[(FIELD_DEST_PORT, 53), (6, 0x0102_0304_0506_0708)],
            0,
        );
        let parts: Vec<String> = cell
            .parts()
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(
            parts,
            ["proto=udp", "dest_port=53", "payload=0102030405060708"]
        );
        assert_eq!(cell.value[1][2..4], [0, 53]);
    }
}
