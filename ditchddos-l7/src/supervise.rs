//! Process supervision: panics in long-lived tasks, and systemd readiness and watchdog pings.
//!
//! Tokio keeps the process running when a spawned task panics, so a dead listener or ban sync loop
//! would leave a node that looks healthy and protects nothing. Tasks the node cannot work without
//! are spawned with [`spawn_critical`]: their panic shuts the node down with a failure, and systemd
//! starts it again. Panics anywhere else, such as in one connection's task, are only counted.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::FutureExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{error, warn};

static PANICS: AtomicU64 = AtomicU64::new(0);
static FAILED: OnceLock<&'static str> = OnceLock::new();
static FAILED_NOTIFY: Notify = Notify::const_new();

/// Logs every panic through `tracing`, so it reaches the same log as everything else, and counts
/// it for `ditchddos_panics_total`. A backtrace is attached when `RUST_BACKTRACE` asks for one.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("(not a string)");
        let location = info.location().map(ToString::to_string).unwrap_or_default();
        let thread = std::thread::current();
        let backtrace = std::backtrace::Backtrace::capture();
        if backtrace.status() == std::backtrace::BacktraceStatus::Captured {
            error!(
                thread = thread.name().unwrap_or("unnamed"),
                %location,
                payload,
                %backtrace,
                "Panic"
            );
        } else {
            error!(thread = thread.name().unwrap_or("unnamed"), %location, payload, "Panic");
        }
    }));
}

/// Panics since the process started.
#[must_use]
pub fn panics() -> u64 {
    PANICS.load(Ordering::Relaxed)
}

/// Spawns a task the node cannot work without. If it panics, [`failed`] resolves and the node shuts
/// down with a failure; the join handle still reports the panic to whoever awaits it.
pub fn spawn_critical<F>(task: &'static str, future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(async move {
        match AssertUnwindSafe(future).catch_unwind().await {
            Ok(output) => output,
            Err(payload) => {
                fail(task);
                std::panic::resume_unwind(payload)
            }
        }
    })
}

/// Marks the node as failed because of `task`. Only the first failure is kept.
pub fn fail(task: &'static str) {
    if FAILED.set(task).is_ok() {
        error!(
            task,
            "A critical task panicked; shutting down so the service manager restarts the node"
        );
    }
    FAILED_NOTIFY.notify_waiters();
}

/// The critical task that failed, if one did.
#[must_use]
pub fn failed_task() -> Option<&'static str> {
    FAILED.get().copied()
}

/// Resolves with the name of the first critical task that panics.
pub async fn failed() -> &'static str {
    loop {
        // Created before the check, so a failure between the two still wakes it.
        let notified = FAILED_NOTIFY.notified();
        if let Some(task) = failed_task() {
            return task;
        }
        notified.await;
    }
}

/// Tells systemd the node is up (`Type=notify`). Outside systemd it does nothing.
pub fn ready(status: &str) {
    notify(&format!("READY=1\nSTATUS={status}"));
}

/// Tells systemd the node is shutting down, so a slow drain is not taken for a hang.
pub fn stopping() {
    notify("STOPPING=1");
}

/// Pings systemd's watchdog (`WatchdogSec=`) from the async runtime at half the period it asks for.
/// A runtime whose workers are all stuck stops pinging, and systemd restarts the node. Pings also
/// stop once a critical task has failed, so a shutdown that hangs is ended by systemd as well.
pub fn spawn_watchdog() -> Option<JoinHandle<()>> {
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    if let Ok(pid) = std::env::var("WATCHDOG_PID")
        && pid.parse::<u32>().ok()? != std::process::id()
    {
        return None;
    }
    let period = Duration::from_micros(usec / 2).max(Duration::from_millis(100));
    Some(tokio::spawn(async move {
        let mut ticks = tokio::time::interval(period);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            if failed_task().is_some() {
                return;
            }
            notify("WATCHDOG=1");
        }
    }))
}

/// Bumped every half a minute; each worker thread collects its own heap when it next has nothing to
/// do, as no other thread can.
static TRIMS: AtomicU64 = AtomicU64::new(0);

/// Kernels that back every large mapping with huge pages would nearly double the node's memory.
#[cfg(target_os = "linux")]
pub fn avoid_huge_pages() {
    // SAFETY: prctl with these arguments only sets a flag of this process.
    unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
}

#[cfg(not(target_os = "linux"))]
pub fn avoid_huge_pages() {}

/// Whether this thread should collect its heap: once after each bump.
pub fn collect_is_due() -> bool {
    thread_local! {
        static SEEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let trims = TRIMS.load(Ordering::Relaxed);
    SEEN.replace(trims) != trims
}

/// For the C libraries, which allocate with glibc; Rust code uses mimalloc.
/// glibc gives each new thread an arena of its own, up to eight per core, and a flood brings
/// many blocking-pool threads; what their arenas free stays scattered in them, out of reach of
/// a trim. One arena per core measured no slower than the default. An operator's
/// `MALLOC_ARENA_MAX` or `glibc.malloc.arena_max` tunable is left in charge.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn limit_malloc_arenas() {
    let chosen = std::env::var_os("MALLOC_ARENA_MAX").is_some()
        || std::env::var("GLIBC_TUNABLES").is_ok_and(|tunables| tunables.contains("arena_max"));
    if chosen {
        return;
    }
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
    let arenas = libc::c_int::try_from(cores.max(2)).unwrap_or(libc::c_int::MAX);
    // SAFETY: mallopt only sets an allocator parameter, which glibc reads under its own lock.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn limit_malloc_arenas() {}

/// Hands memory freed after a flood back to the system. glibc keeps it in its arenas, so without
/// this a node would hold its peak until it restarts. Trimming walks every arena under its lock,
/// so it runs only when a good amount is free, which steady traffic does not leave behind.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn spawn_memory_trim() {
    const EVERY: Duration = Duration::from_secs(30);
    const FREE_ABOVE: usize = 16 << 20;
    let spawned = std::thread::Builder::new()
        .name("memory-trim".to_owned())
        .spawn(|| {
            loop {
                std::thread::sleep(EVERY);
                TRIMS.fetch_add(1, Ordering::Relaxed);
                // SAFETY: both only read the allocator's statistics or release its free pages.
                let free = unsafe { libc::mallinfo2() }.fordblks;
                if free > FREE_ABOVE {
                    unsafe { libc::malloc_trim(0) };
                }
            }
        });
    if let Err(err) = spawned {
        warn!(%err, "Could not start the memory trim thread");
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn spawn_memory_trim() {}

#[cfg(unix)]
fn notify(state: &str) {
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        send(&path, state);
    }
}

#[cfg(unix)]
fn send(path: &std::ffi::OsStr, state: &str) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;

    let socket = match UnixDatagram::unbound() {
        Ok(socket) => socket,
        Err(err) => {
            warn!(%err, "Could not notify the service manager");
            return;
        }
    };
    let sent = match path.as_bytes().strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|addr| socket.send_to_addr(state.as_bytes(), &addr))
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => return,
        None => socket.send_to(state.as_bytes(), path),
    };
    if let Err(err) = sent {
        warn!(%err, "Could not notify the service manager");
    }
}

#[cfg(not(unix))]
fn notify(_state: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn notifications_reach_the_socket() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("notify");
        let listener = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        send(path.as_os_str(), "READY=1\nSTATUS=serving");
        let mut buf = [0u8; 64];
        let len = listener.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..len], b"READY=1\nSTATUS=serving");
    }

    #[tokio::test]
    async fn a_critical_panic_marks_the_node_failed() {
        let waiting = tokio::spawn(failed());
        let handle = spawn_critical("test task", async { panic!("boom") });
        assert!(handle.await.expect_err("panicked").is_panic());
        assert_eq!(waiting.await.expect("joined"), "test task");
        assert_eq!(failed_task(), Some("test task"));
    }
}
