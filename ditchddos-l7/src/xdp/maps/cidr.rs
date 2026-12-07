use super::{
    CIDR_HINT_MAPS, CIDR_RULE_SIZE, CIDR_V4_HINT_WORDS, CIDR_V6_HINT_MAP, CIDR_V6_HINT_WORDS,
    CidrRule, Expected, HINT_STATE_SIZE, XdpError, XdpMaps, cidr_key, network_from_key,
    open_checked,
};
use crate::xdp::sys;
use crate::xdp::sys::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_LPM_TRIE, Map};
use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::warn;

/// How long the filter trusts the hint after the last renewal, so that it falls back to the trie
/// soon after this process stops vouching for the bits.
const CIDR_HINT_LEASE: Duration = Duration::from_secs(10);
const CIDR_WALK_ATTEMPTS: usize = 3;
/// The kernel's own "not supported", which bpf() can return as is.
const KERNEL_ENOTSUPP: i32 = 524;
/// How long a ban check trusts the L3 whitelist it was last told of.
const L3_WHITELIST_FRESH: Duration = Duration::from_secs(60);

/// One bit per IPv4 /24, and per /27 of IPv6 2000::/3, that holds any trie entry, which lets the
/// filter skip the trie for every other source. Bits are set around each insert here and by
/// `ditchddos-xdp`, and the filter trusts them only while the lease in `xdp_cidr_hint_state` runs,
/// which only this process extends.
#[derive(Debug)]
pub(super) struct CidrHint {
    words: sys::MappedWords,
    words_v6: Option<sys::MappedWords>,
    state: Map,
    /// Whether the bits were rebuilt from the trie. Held across a rebuild, so that the lease is
    /// never extended over half-built bits.
    built: Mutex<bool>,
}

impl CidrHint {
    /// `None` leaves the lease at zero, and the filter on the trie alone.
    pub(super) fn open(pin_dir: &Path) -> Option<Self> {
        if !CIDR_HINT_MAPS
            .iter()
            .all(|name| pin_dir.join(name).exists())
        {
            return None;
        }
        let array = |name, value_size, min_entries| Expected {
            name,
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size,
            min_entries,
        };
        let open = || -> Result<Self, XdpError> {
            let bits = open_checked(pin_dir, &array(CIDR_HINT_MAPS[0], 8, CIDR_V4_HINT_WORDS))?;
            let words_v6 = if pin_dir.join(CIDR_V6_HINT_MAP).exists() {
                let bits = open_checked(pin_dir, &array(CIDR_V6_HINT_MAP, 8, CIDR_V6_HINT_WORDS))?;
                Some(bits.map_words()?)
            } else {
                None
            };
            Ok(Self {
                words: bits.map_words()?,
                words_v6,
                state: open_checked(pin_dir, &array(CIDR_HINT_MAPS[1], HINT_STATE_SIZE, 1))?,
                built: Mutex::new(false),
            })
        };
        open()
            .inspect_err(|err| warn!(%err, "Not using the XDP CIDR hint"))
            .ok()
    }

    fn mark(&self, network: IpNetwork) {
        let (words, covered) = match network {
            IpNetwork::V4(network) => (self.words.words(), slash24s(network)),
            IpNetwork::V6(network) => match &self.words_v6 {
                Some(words) => (words.words(), slash27s(network)),
                None => return,
            },
        };
        if covered.is_empty() {
            return;
        }
        let mut bit = covered.start;
        while bit < covered.end {
            let Some(word) = words.get((bit >> 6) as usize) else {
                return;
            };
            if bit & 63 == 0 && covered.end - bit >= 64 {
                word.fetch_or(u64::MAX, Ordering::SeqCst);
                bit += 64;
            } else {
                word.fetch_or(1 << (bit & 63), Ordering::SeqCst);
                bit += 1;
            }
        }
    }

    fn copy(words: &sys::MappedWords) -> Vec<u64> {
        words
            .words()
            .iter()
            .map(|word| word.load(Ordering::SeqCst))
            .collect()
    }

    /// The v6 lease stays 0 without the v6 map, so a hint created zeroed by a later attach is
    /// not trusted until a process that fills it renews.
    fn write_lease(&self, valid_until_ns: u64) -> io::Result<()> {
        let mut state = [0; HINT_STATE_SIZE];
        state[..8].copy_from_slice(&valid_until_ns.to_ne_bytes());
        if self.words_v6.is_some() {
            state[8..16].copy_from_slice(&valid_until_ns.to_ne_bytes());
        }
        self.state.update(&0u32.to_ne_bytes(), &state)
    }
}

/// The two tries of one family. The filter reads the one that `active` points at, so a set can be
/// built in the other and switched in whole.
#[derive(Debug)]
pub(super) struct CidrTries {
    first: Map,
    /// `None` when the loaded `ditchddos-l3` predates the pair, which leaves only `first`.
    pair: Option<CidrPair>,
}

#[derive(Debug)]
struct CidrPair {
    alt: Map,
    active: Map,
}

impl CidrTries {
    pub(super) fn open(
        pin_dir: &Path,
        name: &'static str,
        key_size: usize,
    ) -> Result<Self, XdpError> {
        let trie = |name| Expected {
            name,
            map_type: BPF_MAP_TYPE_LPM_TRIE,
            key_size,
            value_size: CIDR_RULE_SIZE,
            min_entries: 1,
        };
        let (alt, active) = match name {
            "xdp_cidr_v4" => ("xdp_cidr_v4_alt", "xdp_cidr_v4_active"),
            _ => ("xdp_cidr_v6_alt", "xdp_cidr_v6_active"),
        };
        let paired = pin_dir.join(alt).exists() && pin_dir.join(active).exists();
        Ok(Self {
            first: open_checked(pin_dir, &trie(name))?,
            pair: if paired {
                Some(CidrPair {
                    alt: open_checked(pin_dir, &trie(alt))?,
                    active: open_checked(
                        pin_dir,
                        &Expected {
                            name: active,
                            map_type: BPF_MAP_TYPE_ARRAY_OF_MAPS,
                            key_size: 4,
                            value_size: 4,
                            min_entries: 1,
                        },
                    )?,
                })
            } else {
                None
            },
        })
    }

    fn trie(&self, alt: bool) -> &Map {
        match &self.pair {
            Some(pair) if alt => &pair.alt,
            _ => &self.first,
        }
    }

    /// Whether the filter reads the second trie. Read from user space, the cell holds a map id.
    fn alt_in_use(&self) -> io::Result<bool> {
        let Some(pair) = &self.pair else {
            return Ok(false);
        };
        let mut id = [0; 4];
        if !pair.active.lookup(&0u32.to_ne_bytes(), &mut id)? {
            return Err(io::Error::other("the trie in use is not set"));
        }
        let id = u32::from_ne_bytes(id);
        if id == self.first.info().id {
            Ok(false)
        } else if id == pair.alt.info().id {
            Ok(true)
        } else {
            Err(io::Error::other(
                "the trie in use is not one of the pinned pair",
            ))
        }
    }

    fn in_use(&self) -> io::Result<&Map> {
        Ok(self.trie(self.alt_in_use()?))
    }

    fn switch_to(&self, alt: bool) -> io::Result<()> {
        match &self.pair {
            Some(pair) => pair.active.point_at(self.trie(alt)),
            None => Ok(()),
        }
    }
}

fn empty_trie(map: &Map) -> io::Result<()> {
    let mut key = vec![0; map.info().key_size as usize];
    while map.next_key(None, &mut key)? {
        map.delete(&key)?;
    }
    Ok(())
}

/// Exclusive use of the tries, shared with `ditchddos-xdp` through a lock on the pin directory:
/// a write made after another process switched tries would land in the one the filter left.
#[derive(Debug)]
pub struct CidrWriter<'a> {
    maps: &'a XdpMaps,
    /// Per family, IPv4 first: whether writes go to the second trie.
    alt: [bool; 2],
    staged: bool,
    _lock: sys::DirLock,
}

impl CidrWriter<'_> {
    fn tries(&self, is_v4: bool) -> &CidrTries {
        if is_v4 {
            &self.maps.cidr_v4
        } else {
            &self.maps.cidr_v6
        }
    }

    fn target(&self, is_v4: bool) -> &Map {
        self.tries(is_v4).trie(self.alt[usize::from(!is_v4)])
    }

    pub fn insert(&self, network: IpNetwork, rule: CidrRule) -> Result<(), XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        let hinted = self.maps.cidr_hint.as_ref().map(|hint| (hint, network));
        // Again after the insert: a rebuild may have cleared the bits in between.
        if let Some((hint, network)) = hinted {
            hint.mark(network);
        }
        let written = self
            .target(is_v4)
            .update(&key[..key_size], &rule.to_bytes());
        if let Some((hint, network)) = hinted {
            hint.mark(network);
        }
        Ok(written?)
    }

    pub fn remove(&self, network: IpNetwork) -> Result<bool, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        Ok(self.target(is_v4).delete(&key[..key_size])?)
    }

    /// Both tries the filter reads, including entries the sync does not own.
    pub fn entries(&self) -> Result<Vec<(IpNetwork, CidrRule)>, XdpError> {
        let mut entries = Vec::new();
        for tries in [&self.maps.cidr_v4, &self.maps.cidr_v6] {
            XdpMaps::walk_cidr(tries.in_use()?, |network, rule| {
                entries.push((network, rule));
            })?;
        }
        Ok(entries)
    }

    #[must_use]
    pub fn can_replace(&self) -> bool {
        self.maps.cidr_v4.pair.is_some() && self.maps.cidr_v6.pair.is_some()
    }

    /// Sends the writes that follow to the idle tries, emptied first, until [`Self::switch`].
    pub fn stage(&mut self) -> Result<(), XdpError> {
        for (family, tries) in [&self.maps.cidr_v4, &self.maps.cidr_v6]
            .into_iter()
            .enumerate()
        {
            let idle = !tries.alt_in_use()?;
            empty_trie(tries.trie(idle))?;
            self.alt[family] = idle;
        }
        self.staged = true;
        Ok(())
    }

    /// Makes the filter read the staged tries. Each family changes in one step, and what the
    /// tries held before is freed after.
    pub fn switch(&mut self) -> Result<(), XdpError> {
        if !self.staged {
            return Ok(());
        }
        for (family, tries) in [&self.maps.cidr_v4, &self.maps.cidr_v6]
            .into_iter()
            .enumerate()
        {
            tries.switch_to(self.alt[family])?;
        }
        self.staged = false;
        self.empty_idle();
        Ok(())
    }

    fn empty_idle(&self) {
        for tries in [&self.maps.cidr_v4, &self.maps.cidr_v6] {
            let emptied = tries
                .alt_in_use()
                .and_then(|alt| empty_trie(tries.trie(!alt)));
            if let Err(err) = emptied {
                warn!(%err, "Failed to empty the idle XDP trie, which holds memory until the next sync");
            }
        }
    }
}

impl Drop for CidrWriter<'_> {
    fn drop(&mut self) {
        if self.staged {
            self.empty_idle();
        }
    }
}

/// The /24s that `network` touches, as bit numbers of the hint.
pub(super) fn slash24s(network: Ipv4Network) -> std::ops::Range<u32> {
    let prefix = u32::from(network.netmask());
    let count = if prefix >= 24 {
        1
    } else {
        1u32 << (24 - prefix)
    };
    let first = (u32::from(network.network_address()) >> 8) & !(count - 1);
    first..first + count
}

/// The bits of both hints, taken before a sync reads the tries.
#[derive(Debug)]
pub struct HintSnapshot {
    v4: Vec<u64>,
    v6: Option<Vec<u64>>,
}

fn set_bits(words: &mut [u64], covered: std::ops::Range<u32>) {
    for bit in covered {
        if let Some(word) = words.get_mut((bit >> 6) as usize) {
            *word |= 1 << (bit & 63);
        }
    }
}

/// Clears what `computed` lacks of what `before` held, and keeps every bit set since, which a
/// concurrent insert outside this process set before writing its prefix.
pub(super) fn settle_words(live: &[AtomicU64], before: &[u64], computed: &[u64]) {
    for ((word, before), computed) in live.iter().zip(before).zip(computed) {
        let mut current = word.load(Ordering::SeqCst);
        loop {
            let wanted = computed | (current & !before);
            if wanted == current {
                break;
            }
            match word.compare_exchange(current, wanted, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
    }
}

/// The /27s of 2000::/3 that `network` touches, as bit numbers of the IPv6 hint. Other sources
/// always go to the trie, so a prefix outside that space needs no bit.
pub(super) fn slash27s(network: Ipv6Network) -> std::ops::Range<u32> {
    let prefix = u32::from(network.netmask());
    let top = (u128::from(network.network_address()) >> 96) as u32;
    if prefix < 3 {
        let covers = prefix == 0 || top >> (32 - prefix) == 0x2000_0000 >> (32 - prefix);
        return if covers { 0..1 << 24 } else { 0..0 };
    }
    if top >> 29 != 1 {
        return 0..0;
    }
    let count = if prefix >= 27 {
        1
    } else {
        1u32 << (27 - prefix)
    };
    let first = ((top >> 5) & 0xff_ffff) & !(count - 1);
    first..first + count
}

fn lease_ns() -> u64 {
    u64::try_from(CIDR_HINT_LEASE.as_nanos()).unwrap_or(u64::MAX)
}

impl XdpMaps {
    fn cidr_tries(&self, is_v4: bool) -> &CidrTries {
        if is_v4 { &self.cidr_v4 } else { &self.cidr_v6 }
    }

    /// Blocks while another writer, here or in `ditchddos-xdp`, holds the tries.
    pub fn cidr_writer(&self) -> Result<CidrWriter<'_>, XdpError> {
        let lock = sys::DirLock::acquire(&self.pin_dir)?;
        Ok(CidrWriter {
            maps: self,
            alt: [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?],
            staged: false,
            _lock: lock,
        })
    }

    pub fn insert_network(&self, network: IpNetwork, rule: CidrRule) -> Result<(), XdpError> {
        self.cidr_writer()?.insert(network, rule)
    }

    #[must_use]
    pub fn cidr_hint_built(&self) -> Option<bool> {
        let hint = self.cidr_hint.as_ref()?;
        Some(*hint.built.lock().expect("hint lock"))
    }

    #[must_use]
    pub fn cidr_hint_snapshot(&self) -> Option<HintSnapshot> {
        let hint = self.cidr_hint.as_ref()?;
        Some(HintSnapshot {
            v4: CidrHint::copy(&hint.words),
            v6: hint.words_v6.as_ref().map(CidrHint::copy),
        })
    }

    /// Sets the bits to exactly `networks`, everything a sync knows the tries hold, without the
    /// second walk and without withdrawing the lease: no bit of a prefix still held is ever
    /// cleared, and bits set since `before` are kept. A hint that was never built is leased once
    /// written. Returns `false` without a hint.
    pub fn rewrite_cidr_hint(
        &self,
        before: &HintSnapshot,
        networks: impl IntoIterator<Item = IpNetwork>,
    ) -> Result<bool, XdpError> {
        let Some(hint) = &self.cidr_hint else {
            return Ok(false);
        };
        let mut built = hint.built.lock().expect("hint lock");
        let mut v4 = vec![0; before.v4.len()];
        let mut v6 = before.v6.as_ref().map(|words| vec![0; words.len()]);
        for network in networks {
            match network {
                IpNetwork::V4(network) => set_bits(&mut v4, slash24s(network)),
                IpNetwork::V6(network) => {
                    if let Some(v6) = &mut v6 {
                        set_bits(v6, slash27s(network));
                    }
                }
            }
        }
        settle_words(hint.words.words(), &before.v4, &v4);
        if let (Some(words), Some(before), Some(computed)) = (&hint.words_v6, &before.v6, &v6) {
            settle_words(words.words(), before, computed);
        }
        if !*built {
            *built = true;
            hint.write_lease(sys::monotonic_ns().saturating_add(lease_ns()))?;
        }
        Ok(true)
    }

    /// What `ditchddos-xdp attach` or an operator whitelisted at L3, outside the sync. A sync
    /// leaves it here, and a ban check reads the tries itself only when that is old.
    pub fn l3_whitelist(&self) -> Result<Arc<[IpNetwork]>, XdpError> {
        if let Some((at, networks)) = &*self.l3_whitelist.lock().expect("whitelist lock")
            && at.elapsed() < L3_WHITELIST_FRESH
        {
            return Ok(Arc::clone(networks));
        }
        let networks: Arc<[IpNetwork]> = self
            .cidr_entries()?
            .into_iter()
            .filter(|(_, rule)| rule.exempts() && !rule.is_managed())
            .map(|(network, _)| network)
            .collect();
        self.remember_l3_whitelist(Arc::clone(&networks));
        Ok(networks)
    }

    pub fn remember_l3_whitelist(&self, networks: Arc<[IpNetwork]>) {
        *self.l3_whitelist.lock().expect("whitelist lock") = Some((Instant::now(), networks));
    }

    /// Extends the lease of a built hint. Skipped during a rebuild, which ends with its own.
    pub fn renew_cidr_hint(&self) -> Result<(), XdpError> {
        if let Some(hint) = &self.cidr_hint
            && let Ok(built) = hint.built.try_lock()
            && *built
        {
            hint.write_lease(sys::monotonic_ns().saturating_add(lease_ns()))?;
        }
        Ok(())
    }

    /// The kernel answers with the longest match, so an enclosing prefix can stand in for `network`.
    pub fn network_rule(&self, network: IpNetwork) -> Result<Option<CidrRule>, XdpError> {
        let (is_v4, key, key_size) = cidr_key(network);
        let mut value = [0; CIDR_RULE_SIZE];
        let found = self
            .cidr_tries(is_v4)
            .in_use()?
            .lookup(&key[..key_size], &mut value)?;
        Ok(found.then(|| CidrRule::from_bytes(value)))
    }

    pub fn remove_network(&self, network: IpNetwork) -> Result<bool, XdpError> {
        self.cidr_writer()?.remove(network)
    }

    /// Batched where the kernel supports it for tries, which saves two syscalls per entry; a
    /// kernel that refuses is remembered and walked key by key.
    fn walk_cidr(map: &Map, mut visit: impl FnMut(IpNetwork, CidrRule)) -> Result<(), XdpError> {
        static UNBATCHED: AtomicBool = AtomicBool::new(false);
        if !UNBATCHED.load(Ordering::Relaxed) {
            let mut seen = Vec::new();
            match map.for_each(|key, value| {
                if let (Some(network), Ok(value)) = (network_from_key(key), value.try_into()) {
                    seen.push((network, CidrRule::from_bytes(value)));
                }
            }) {
                Ok(()) => {
                    for (network, rule) in seen {
                        visit(network, rule);
                    }
                    return Ok(());
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | KERNEL_ENOTSUPP)
                    ) =>
                {
                    UNBATCHED.store(true, Ordering::Relaxed);
                }
                Err(err) => return Err(err.into()),
            }
        }
        let mut key = vec![0; map.info().key_size as usize];
        let mut next = key.clone();
        let mut value = [0; CIDR_RULE_SIZE];
        let mut started = false;

        // A concurrent delete of the current key restarts the walk, which this bounds.
        for _ in 0..=map.info().max_entries {
            if !map.next_key(started.then_some(key.as_slice()), &mut next)? {
                break;
            }
            key.copy_from_slice(&next);
            started = true;
            if map.lookup(&key, &mut value)?
                && let Some(network) = network_from_key(&key)
            {
                visit(network, CidrRule::from_bytes(value));
            }
        }
        Ok(())
    }

    /// Both tries the filter reads, including entries the sync does not own. Takes no lock, so a
    /// walk that a switch overtook is read again.
    pub fn cidr_entries(&self) -> Result<Vec<(IpNetwork, CidrRule)>, XdpError> {
        let mut entries = Vec::new();
        for _ in 0..CIDR_WALK_ATTEMPTS {
            entries.clear();
            let read = [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?];
            for (tries, alt) in [&self.cidr_v4, &self.cidr_v6].into_iter().zip(read) {
                Self::walk_cidr(tries.trie(alt), |network, rule| {
                    entries.push((network, rule));
                })?;
            }
            if read == [self.cidr_v4.alt_in_use()?, self.cidr_v6.alt_in_use()?] {
                break;
            }
        }
        Ok(entries)
    }
}
