use super::{SetKind, SyncStatus, XdpMaps};
use crate::config::{ConfigEngine, DitchConfig, FeedCategory};
use crate::feeds::resolved_sources;
use crate::ipset::{IpSetCategory, IpSetManager, SetKey, strip_cidr_suffix};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

const RECHECK: Duration = Duration::from_secs(1);

/// The sets of XDP-only feeds that L7 may leave out right now: XDP is attached, their preset is
/// on, and the last sync loaded them whole. Behind trusted proxies XDP sees only the proxy, so
/// L7 keeps every set.
#[must_use]
pub fn xdp_only_sets(
    config: &DitchConfig,
    enforcing: bool,
    status: Option<&SyncStatus>,
) -> BTreeSet<SetKey> {
    if !enforcing || !config.listeners.trusted_proxies.is_empty() {
        return BTreeSet::new();
    }
    let Some(status) = status else {
        return BTreeSet::new();
    };
    let xdp = &config.xdp;
    resolved_sources(&config.feeds)
        .into_iter()
        .filter(|source| source.xdp_only)
        .filter_map(|source| {
            let (enabled, listed, category, kind) = match source.category {
                FeedCategory::Malicious => (
                    xdp.preset_malicious,
                    &xdp.xdp_malicious_sets,
                    IpSetCategory::Malicious,
                    SetKind::Malicious,
                ),
                FeedCategory::Geoip => (
                    xdp.preset_geoblock,
                    &xdp.xdp_geoblock_sets,
                    IpSetCategory::GeoIp,
                    SetKind::Geoip,
                ),
                FeedCategory::Uptime | FeedCategory::Proxies | FeedCategory::Bots => return None,
            };
            let name = source.name.to_ascii_lowercase();
            let selected = enabled
                && listed
                    .iter()
                    .any(|listed| strip_cidr_suffix(listed).eq_ignore_ascii_case(&name));
            let whole = status.sets.iter().any(|set| {
                set.kind == kind
                    && set.name.eq_ignore_ascii_case(&name)
                    && set.preset_enabled
                    && !set.missing
                    && set.error.is_none()
                    && set.not_loaded == 0
                    && set.prefixes > 0
            });
            (selected && whole).then_some((category, name))
        })
        .collect()
}

/// Rechecks every second, and at once when a pin appears or goes, which is how a detach shows,
/// so L7 loads a set again soon after XDP stops enforcing it.
pub fn spawn_offload(maps: Arc<XdpMaps>, engine: ConfigEngine, ip_sets: IpSetManager) {
    let pins_changed = Arc::new(tokio::sync::Notify::new());
    watch_pins(maps.pin_dir().to_path_buf(), Arc::clone(&pins_changed));
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(RECHECK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticks.tick() => {}
                () = pins_changed.notified() => {
                    let checking = Arc::clone(&maps);
                    let _ = tokio::task::spawn_blocking(move || checking.recheck_enforcement()).await;
                }
            }
            let config = engine.load();
            let wanted = xdp_only_sets(&config, maps.is_enforcing(), maps.sync_status().as_ref());
            drop(config);
            let before = ip_sets.xdp_only();
            match ip_sets.set_xdp_only(wanted.clone()).await {
                Ok(false) => {}
                Ok(true) => {
                    let left: Vec<&str> = wanted.iter().map(|(_, name)| name.as_str()).collect();
                    let back: Vec<&str> = before
                        .iter()
                        .filter(|key| !wanted.contains(*key))
                        .map(|(_, name)| name.as_str())
                        .collect();
                    info!(?left, loaded_again = ?back, "Changed which sets L7 leaves to XDP");
                }
                Err(err) => warn!(%err, "Could not change which sets L7 leaves to XDP"),
            }
        }
    });
}

/// A thread blocked on inotify for the pin directory. Without inotify the loop only polls.
fn watch_pins(pin_dir: std::path::PathBuf, changed: Arc<tokio::sync::Notify>) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(pin_dir.as_os_str().as_bytes()) else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("xdp-pin-watch".to_string())
        .spawn(move || {
            // SAFETY: plain syscalls on a descriptor owned by this thread, with a valid path and
            // a buffer of the length given.
            unsafe {
                let fd = libc::inotify_init1(libc::IN_CLOEXEC);
                if fd < 0 {
                    return;
                }
                let mask = libc::IN_CREATE
                    | libc::IN_DELETE
                    | libc::IN_MOVED_FROM
                    | libc::IN_MOVED_TO
                    | libc::IN_DELETE_SELF;
                if libc::inotify_add_watch(fd, path.as_ptr(), mask) < 0 {
                    libc::close(fd);
                    return;
                }
                let mut events = [0u8; 4096];
                loop {
                    let read = libc::read(fd, events.as_mut_ptr().cast(), events.len());
                    if read > 0 {
                        changed.notify_one();
                    } else if read < 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                    {
                        continue;
                    } else {
                        break;
                    }
                }
                libc::close(fd);
            }
        });
    if let Err(err) = spawned {
        warn!(%err, "Watching the XDP pins only by polling");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::SetSync;

    fn config(trusted: bool) -> DitchConfig {
        let mut config: DitchConfig = serde_json::from_value(serde_json::json!({
            "feeds": { "sources": [
                { "name": "bitwire", "preset": "bitwire_inbound", "layers": ["xdp"] },
                { "name": "small", "url": "https://lists.example/s", "category": "malicious" },
            ] },
        }))
        .expect("config");
        config.xdp.preset_malicious = true;
        config.xdp.xdp_malicious_sets = vec!["bitwire".into(), "small".into()];
        if trusted {
            config.listeners.trusted_proxies = vec!["10.0.0.0/8".into()];
        }
        config
    }

    fn status(not_loaded: usize) -> SyncStatus {
        let set = |name: &str| SetSync {
            name: name.into(),
            kind: SetKind::Malicious,
            preset_enabled: true,
            missing: false,
            prefixes: 10,
            loaded: 10 - not_loaded,
            written: 0,
            shadowed: 0,
            too_broad: 0,
            kept_foreign: 0,
            not_loaded,
            error: None,
        };
        SyncStatus {
            at: 0,
            sets: vec![set("bitwire"), set("small")],
            removed: 0,
        }
    }

    #[test]
    fn only_a_wholly_loaded_xdp_only_set_leaves_l7() {
        let want = BTreeSet::from([(IpSetCategory::Malicious, "bitwire".to_string())]);
        assert_eq!(xdp_only_sets(&config(false), true, Some(&status(0))), want);
        assert!(xdp_only_sets(&config(false), false, Some(&status(0))).is_empty());
        assert!(xdp_only_sets(&config(false), true, Some(&status(1))).is_empty());
        assert!(xdp_only_sets(&config(false), true, None).is_empty());
        assert!(xdp_only_sets(&config(true), true, Some(&status(0))).is_empty());

        let mut off = config(false);
        off.xdp.preset_malicious = false;
        assert!(xdp_only_sets(&off, true, Some(&status(0))).is_empty());
        let mut unlisted = config(false);
        unlisted
            .xdp
            .xdp_malicious_sets
            .retain(|set| set != "bitwire");
        assert!(xdp_only_sets(&unlisted, true, Some(&status(0))).is_empty());
    }
}
