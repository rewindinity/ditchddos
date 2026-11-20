use crate::cluster::files::atomic_write_private;
use crate::waf::{BanLookup, BanPreset, BanRequest, BanSink};
use crate::xdp::XdpControl;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

/// What a ban the snapshot calls permanent is restored for.
const PERMANENT: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SavedBan {
    ip: IpAddr,
    preset: BanPreset,
    /// Wall-clock seconds, because the kernel clock restarts at boot. `None` is permanent.
    expires_at: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    bans: Vec<SavedBan>,
}

/// Saves the live WAF and rate-limit bans with more than `longer_than_secs` left, because a restart
/// empties the bans of a node without XDP, and a reboot those of every node. Manual bans have their
/// own list. Blocking.
pub fn save(
    path: &Path,
    bans: &dyn XdpControl,
    longer_than_secs: u64,
    now: u64,
) -> io::Result<usize> {
    let saved: Vec<SavedBan> = bans
        .bans(usize::MAX)
        .bans
        .into_iter()
        .filter(|ban| ban.preset != BanPreset::Manual)
        // The filter's own bans are mostly spoofed sources, and it bans them again if they return.
        .filter(|ban| !matches!(ban.creator, Some(crate::xdp::BanCreator::Xdp { .. })))
        .filter(|ban| {
            ban.remaining_secs
                .is_none_or(|left| left > longer_than_secs)
        })
        .map(|ban| SavedBan {
            ip: ban.ip,
            preset: ban.preset,
            expires_at: ban.remaining_secs.map(|left| now.saturating_add(left)),
        })
        .collect();
    let count = saved.len();
    let bytes = serde_json::to_vec(&Snapshot { bans: saved }).map_err(io::Error::other)?;
    atomic_write_private(path, &bytes)?;
    Ok(count)
}

/// Bans again what the snapshot holds and the node does not, with the time each had left, then
/// removes the file, so that a later crash cannot bring back bans lifted meanwhile. Blocking.
pub fn restore(
    path: &Path,
    sink: &dyn BanSink,
    lookup: &dyn BanLookup,
    now: u64,
) -> io::Result<usize> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(io::Error::other)?;

    let mut restored = 0;
    for ban in snapshot.bans {
        let duration = match ban.expires_at {
            None => PERMANENT,
            Some(expires_at) if expires_at > now => Duration::from_secs(expires_at - now),
            Some(_) => continue,
        };
        if lookup.live_ban(ban.ip).is_some() {
            continue;
        }
        sink.ban(BanRequest {
            ip: ban.ip,
            duration,
            preset: ban.preset,
        });
        restored += 1;
    }
    std::fs::remove_file(path)?;
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::{BanBackend, BanTable};
    use tempfile::TempDir;

    const NOW: u64 = 1_800_000_000;

    fn ban(backend: &BanBackend, raw: &str, secs: u64, preset: BanPreset) {
        backend.ban(BanRequest {
            ip: raw.parse().expect("ip"),
            duration: Duration::from_secs(secs),
            preset,
        });
    }

    #[test]
    fn long_rule_bans_come_back_with_the_time_they_had_left() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("ban-snapshot.json");
        let before = BanBackend::Memory(BanTable::default());
        ban(&before, "192.0.2.1", 7200, BanPreset::DitchDdos);
        ban(&before, "192.0.2.2", 30, BanPreset::RateLimit);
        ban(&before, "192.0.2.3", 7200, BanPreset::Manual);
        ban(&before, "2001:db8::4", 7200, BanPreset::RateLimit);

        assert_eq!(save(&path, &before, 60, NOW).expect("save"), 2);

        let after = BanBackend::Memory(BanTable::default());
        ban(&after, "2001:db8::4", 10, BanPreset::RateLimit);
        let restored = restore(&path, &after, &after, NOW + 100).expect("restore");

        assert_eq!(
            restored, 1,
            "the address banned again meanwhile keeps its new ban"
        );
        assert_eq!(
            after.live_ban("192.0.2.1".parse().expect("ip")),
            Some(BanPreset::DitchDdos)
        );
        assert_eq!(after.live_ban("192.0.2.2".parse().expect("ip")), None);
        assert_eq!(after.live_ban("192.0.2.3".parse().expect("ip")), None);
        let left = after
            .bans(10)
            .bans
            .iter()
            .find(|b| b.ip.to_string() == "192.0.2.1")
            .and_then(|b| b.remaining_secs);
        assert!(
            left.is_some_and(|left| (7000..=7100).contains(&left)),
            "{left:?}"
        );
        assert!(!path.exists(), "a restored snapshot is removed");
        assert_eq!(restore(&path, &after, &after, NOW).expect("nothing"), 0);
    }

    #[test]
    fn bans_that_expired_while_the_node_was_down_stay_gone() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("ban-snapshot.json");
        let before = BanBackend::Memory(BanTable::default());
        ban(&before, "192.0.2.1", 7200, BanPreset::DitchDdos);
        save(&path, &before, 0, NOW).expect("save");

        let after = BanBackend::Memory(BanTable::default());
        assert_eq!(
            restore(&path, &after, &after, NOW + 7300).expect("restore"),
            0
        );
    }
}
