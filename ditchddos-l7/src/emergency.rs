//! Emergency bypass, for an operator at the provider's console when filtering shuts out traffic it
//! should let through.
//!
//! `ditchddos-emergency off` (run as root) detaches XDP and writes [`MARKER`] into the base
//! directory. While that file exists, L7 keeps serving and proxying but filters nothing: no WAF
//! layer, challenge, ban, per-address connection cap or body scan applies, and nothing is banned.
//! Transport policy, size limits, timeouts and the global connection budget stay, since they keep
//! the process itself alive, and so does the panel's access list. The file survives restarts and
//! reboots, so a node comes back unfiltered until `ditchddos-emergency on` removes it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tracing::{error, warn};

/// File name inside the base directory.
pub const MARKER: &str = "emergency-off";

const POLL: Duration = Duration::from_secs(1);
const REMIND_EVERY: Duration = Duration::from_secs(600);

static SWITCH: Switch = Switch::new();

/// Whether filtering is bypassed now. A relaxed load, as every request on the hot path asks.
#[must_use]
pub fn bypassed() -> bool {
    SWITCH.on()
}

/// Reads the marker once before anything is served, then follows it every second, so that the
/// console command takes effect without a signal reaching a node that may be busy or stuck.
pub async fn watch(marker: PathBuf) -> JoinHandle<()> {
    let present = tokio::fs::try_exists(&marker).await.unwrap_or(false);
    SWITCH.set(present, &marker);
    crate::supervise::spawn_critical("emergency bypass watch", async move {
        let mut reminded = Instant::now();
        let mut every = tokio::time::interval(POLL);
        loop {
            every.tick().await;
            // An unreadable base directory keeps the last state rather than switching on a guess.
            let Ok(present) = tokio::fs::try_exists(&marker).await else {
                continue;
            };
            if SWITCH.set(present, &marker) {
                reminded = Instant::now();
            } else if present && reminded.elapsed() >= REMIND_EVERY {
                reminded = Instant::now();
                warn!(
                    marker = %marker.display(),
                    "Emergency bypass is still on: nothing is filtered until `ditchddos-emergency on`"
                );
            }
        }
    })
}

struct Switch {
    on: AtomicBool,
}

impl Switch {
    const fn new() -> Self {
        Self {
            on: AtomicBool::new(false),
        }
    }

    fn on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// Returns whether the state changed.
    fn set(&self, on: bool, marker: &std::path::Path) -> bool {
        if self.on.swap(on, Ordering::Relaxed) == on {
            return false;
        }
        if on {
            error!(
                marker = %marker.display(),
                "Emergency bypass is on: L7 serves every request unfiltered and bans nobody until `ditchddos-emergency on` removes the marker"
            );
        } else {
            warn!(
                marker = %marker.display(),
                "Emergency bypass is off: filtering applies again"
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switch_reports_only_changes() {
        let switch = Switch::new();
        let marker = std::path::Path::new("/nonexistent/emergency-off");
        assert!(!switch.on());
        assert!(!switch.set(false, marker));
        assert!(switch.set(true, marker));
        assert!(switch.on());
        assert!(!switch.set(true, marker));
        assert!(switch.set(false, marker));
        assert!(!switch.on());
    }
}
