use super::XdpMaps;
use super::maps::SipKey;
use crate::challenge::unix_now;
use quinn::{ConnectionId, ConnectionIdGenerator};
use quinn_proto::InvalidCid;
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{info, warn};

/// One byte with the key slot in its top bit and 7 random bits, 3 random bytes, then a 4-byte tag
/// over those first four. XDP checks the same tag in `quic_cid_valid`.
pub const CID_LEN: usize = 8;
const SLOT_BIT: u8 = 0x80;
/// Quinn retires every CID after this, so a key is no longer needed one rotation after it left use.
pub const CID_LIFETIME: Duration = Duration::from_secs(3600);
pub const KEY_ROTATION: Duration = Duration::from_secs(24 * 3600);

const _: () = assert!(CID_LIFETIME.as_secs() < KEY_ROTATION.as_secs());

fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// SipHash-2-4 with the key's two halves as little-endian words, as in the reference.
#[must_use]
pub fn siphash24(key: SipKey, message: &[u8]) -> u64 {
    let mut v = [
        key.0 ^ 0x736f_6d65_7073_6575,
        key.1 ^ 0x646f_7261_6e64_6f6d,
        key.0 ^ 0x6c79_6765_6e65_7261,
        key.1 ^ 0x7465_6462_7974_6573,
    ];
    let compress = |v: &mut [u64; 4], m: u64| {
        v[3] ^= m;
        sip_round(v);
        sip_round(v);
        v[0] ^= m;
    };

    let (words, rest) = message.as_chunks::<8>();
    for word in words {
        compress(&mut v, u64::from_le_bytes(*word));
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = message.len() as u8;
    compress(&mut v, u64::from_le_bytes(last));

    v[2] ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

fn tag(key: SipKey, prefix: &[u8]) -> [u8; 4] {
    (siphash24(key, prefix) as u32).to_le_bytes()
}

fn random_key(rng: &SystemRandom) -> SipKey {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).expect("system randomness");
    let key = (
        u64::from_le_bytes(bytes[..8].try_into().expect("8")),
        u64::from_le_bytes(bytes[8..].try_into().expect("8")),
    );
    // An all-zero slot means "no key" to XDP.
    if key == (0, 0) { (1, 0) } else { key }
}

#[derive(Debug)]
struct Keys {
    slots: RwLock<[SipKey; 2]>,
    active: AtomicU8,
    maps: Option<Arc<XdpMaps>>,
    warned: AtomicBool,
    rng: SystemRandom,
}

/// The keys behind this node's QUIC connection IDs, shared by the generator quinn uses and by the
/// XDP maps that check them.
#[derive(Debug, Clone)]
pub struct QuicCidKeys {
    inner: Arc<Keys>,
}

impl QuicCidKeys {
    /// Writes a fresh key before any CID exists, and empties the other slot, whose key belonged to
    /// a previous process and so to connections that no longer exist.
    #[must_use]
    pub fn new(maps: Option<Arc<XdpMaps>>) -> Self {
        let rng = SystemRandom::new();
        let key = random_key(&rng);
        let keys = Self {
            inner: Arc::new(Keys {
                slots: RwLock::new([key, (0, 0)]),
                active: AtomicU8::new(0),
                maps,
                warned: AtomicBool::new(false),
                rng,
            }),
        };
        keys.write_xdp(0, key);
        keys.write_xdp(1, (0, 0));
        keys
    }

    fn write_xdp(&self, slot: u32, key: SipKey) {
        let Some(maps) = &self.inner.maps else {
            return;
        };
        if !maps.has_proxy_maps() {
            if !self.inner.warned.swap(true, Ordering::Relaxed) {
                warn!(
                    "The loaded ditchddos-l3 has no QUIC maps, so XDP does not check connection IDs; attach a current ditchddos-l3"
                );
            }
            return;
        }
        if let Err(err) = maps.write_quic_key(slot, key, unix_now()) {
            warn!(%err, slot, "Failed to write a QUIC connection ID key to XDP");
        }
    }

    /// The new key reaches XDP before the generator issues a CID with it. The slot it replaces
    /// went out of use a whole rotation ago, longer than any CID lives.
    pub fn rotate(&self) {
        let next = 1 - self.inner.active.load(Ordering::Acquire);
        let key = random_key(&self.inner.rng);
        self.write_xdp(u32::from(next), key);
        self.inner.slots.write().expect("key lock")[usize::from(next)] = key;
        self.inner.active.store(next, Ordering::Release);
    }

    pub fn spawn_rotation(&self) -> tokio::task::JoinHandle<()> {
        let keys = self.clone();
        crate::supervise::spawn_critical("QUIC key rotation", async move {
            let mut ticks = tokio::time::interval(KEY_ROTATION);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                keys.rotate();
                info!("Rotated the QUIC connection ID key");
            }
        })
    }

    /// Empties both slots, so that XDP checks nothing while no listener issues CIDs.
    pub fn release(&self) {
        self.write_xdp(0, (0, 0));
        self.write_xdp(1, (0, 0));
    }

    #[must_use]
    pub fn generator(&self) -> Box<dyn ConnectionIdGenerator> {
        Box::new(TaggedCidGenerator { keys: self.clone() })
    }

    fn issue(&self) -> [u8; CID_LEN] {
        let slot = self.inner.active.load(Ordering::Acquire);
        let key = self.inner.slots.read().expect("key lock")[usize::from(slot)];
        let mut cid = [0u8; CID_LEN];
        self.inner
            .rng
            .fill(&mut cid[..4])
            .expect("system randomness");
        cid[0] = (cid[0] & !SLOT_BIT) | if slot == 1 { SLOT_BIT } else { 0 };
        let tagged = tag(key, &cid[..4]);
        cid[4..].copy_from_slice(&tagged);
        cid
    }

    fn valid(&self, cid: &[u8]) -> bool {
        if cid.len() != CID_LEN {
            return false;
        }
        let slot = usize::from(cid[0] & SLOT_BIT != 0);
        let key = self.inner.slots.read().expect("key lock")[slot];
        key != (0, 0) && tag(key, &cid[..4]) == cid[4..]
    }
}

struct TaggedCidGenerator {
    keys: QuicCidKeys,
}

impl ConnectionIdGenerator for TaggedCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&self.keys.issue())
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if self.keys.valid(cid) {
            Ok(())
        } else {
            Err(InvalidCid)
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        Some(CID_LIFETIME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: SipKey = (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);

    #[test]
    fn siphash_matches_the_reference_vector() {
        let message: Vec<u8> = (0..15).collect();

        assert_eq!(siphash24(KEY, &message), 0xa129_ca61_49be_45e5);
        assert_eq!(siphash24(KEY, &[]), 0x726f_db47_dd0e_0e31);
    }

    /// The same vector as `quic_vector_cid` in ditchddos-l3/tests/datapath_test.c.
    #[test]
    fn quic_cid_matches_the_datapath() {
        let cid = [0x81, 0x22, 0x33, 0x44, 0x76, 0xa9, 0xe9, 0x1f];

        assert_eq!(tag(KEY, &cid[..4]), cid[4..]);
        let keys = QuicCidKeys::new(None);
        keys.inner.slots.write().expect("lock")[1] = KEY;
        assert!(keys.valid(&cid));
    }

    #[test]
    fn issued_ids_validate_and_forgeries_do_not() {
        let keys = QuicCidKeys::new(None);
        let mut generator = keys.generator();
        let cid = generator.generate_cid();

        assert_eq!(cid.len(), CID_LEN);
        assert_eq!(cid[0] & SLOT_BIT, 0);
        assert!(generator.validate(&cid).is_ok());
        let mut forged = cid.to_vec();
        forged[6] ^= 1;
        assert!(generator.validate(&ConnectionId::new(&forged)).is_err());
        forged = cid.to_vec();
        forged[0] ^= SLOT_BIT;
        assert!(
            generator.validate(&ConnectionId::new(&forged)).is_err(),
            "slot 1 holds no key yet"
        );
        assert!(generator.validate(&ConnectionId::new(&cid[..4])).is_err());
    }

    #[test]
    fn rotation_keeps_the_previous_slot_valid() {
        let keys = QuicCidKeys::new(None);
        let mut generator = keys.generator();
        let before = generator.generate_cid();

        keys.rotate();
        let after = generator.generate_cid();

        assert_eq!(after[0] & SLOT_BIT, SLOT_BIT);
        assert!(generator.validate(&before).is_ok());
        assert!(generator.validate(&after).is_ok());

        keys.rotate();
        assert!(
            generator.validate(&before).is_err(),
            "two rotations retire a key"
        );
        assert!(generator.validate(&after).is_ok());
    }

    #[test]
    fn ids_differ_and_carry_their_slot_alone() {
        let keys = QuicCidKeys::new(None);
        let mut generator = keys.generator();
        let ids: std::collections::HashSet<Vec<u8>> =
            (0..64).map(|_| generator.generate_cid().to_vec()).collect();

        assert_eq!(ids.len(), 64);
        assert!(
            generator
                .cid_lifetime()
                .is_some_and(|life| life < KEY_ROTATION)
        );
    }
}
