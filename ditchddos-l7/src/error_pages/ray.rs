use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

static STATE: LazyLock<AtomicU64> =
    LazyLock::new(|| AtomicU64::new(RandomState::new().hash_one("ray-id-seed")));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RayId(u64);

impl RayId {
    /// SplitMix64: lock-free, needs no syscall per rejection during an attack, and its mixing is a
    /// bijection, so IDs cannot repeat within a process. They are labels, not secrets.
    #[must_use]
    pub fn generate() -> Self {
        let state = STATE.fetch_add(GAMMA, Ordering::Relaxed);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Self(mixed ^ (mixed >> 31))
    }
}

impl fmt::Display for RayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_sixteen_lowercase_hex_digits_even_with_leading_zeros() {
        assert_eq!(RayId(0xab).to_string(), "00000000000000ab");
        assert_eq!(RayId(u64::MAX).to_string(), "ffffffffffffffff");
    }

    #[test]
    fn ids_stay_unique_across_threads() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..10_000)
                        .map(|_| RayId::generate())
                        .collect::<Vec<RayId>>()
                })
            })
            .collect();

        let mut seen = HashSet::new();
        for handle in handles {
            for id in handle.join().expect("generator thread") {
                assert!(seen.insert(id), "repeated ray id {id}");
            }
        }
        assert_eq!(seen.len(), 80_000);
    }
}
