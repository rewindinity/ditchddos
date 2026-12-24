//! "Check protection": the L3 self-test through the live XDP program and short L7 attacks on
//! this node or, through the cluster API, from this node on a peer. One run at a time per node.

pub mod l7;

use crate::cli::OperatingMode;
use crate::config::DitchConfig;
use crate::xdp::selftest::{self, CaseResult, Targets};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::watch;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StartRequest {
    /// Runs the L3 self-test.
    pub l3: bool,
    pub checks: Vec<l7::Check>,
    /// The domain whose name the L7 checks send; the first one without it.
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub started: u64,
    pub finished: Option<u64>,
    /// Where the L7 checks were aimed.
    pub target: String,
    pub domain: Option<String>,
    pub l3: Vec<CaseResult>,
    pub l3_error: Option<String>,
    pub l7: Vec<l7::CheckResult>,
    pub notes: Vec<String>,
    pub stopped: bool,
}

#[derive(Default)]
struct State {
    running: Option<watch::Sender<bool>>,
    report: Option<Report>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub running: bool,
    pub report: Option<Report>,
    pub l3_available: bool,
}

#[must_use]
pub fn status(config: &DitchConfig) -> Status {
    let (running, report) = {
        let state = lock();
        (state.running.is_some(), state.report.clone())
    };
    Status {
        running,
        report,
        l3_available: selftest::available(&config.xdp.bpf_pin_dir),
    }
}

/// Sets the stop flag of the running check. `false` when none runs.
pub fn abort() -> bool {
    lock()
        .running
        .as_ref()
        .is_some_and(|stop| stop.send(true).is_ok())
}

fn local(bind: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = bind.parse().ok()?;
    let ip = if addr.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        addr.ip()
    };
    Some(SocketAddr::new(ip, addr.port()))
}

fn domain_name(config: &DitchConfig, wanted: Option<&str>) -> Option<String> {
    match wanted {
        Some(name) => {
            let wanted = crate::config::normalize_domain(name);
            config
                .domains
                .iter()
                .find(|domain| crate::config::normalize_domain(&domain.domain) == wanted)
                .map(|domain| domain.domain.clone())
        }
        None => config.domains.first().map(|domain| domain.domain.clone()),
    }
}

/// The ports the protocol cases of the self-test aim at, from this node's settings.
#[must_use]
pub fn l3_targets(config: &DitchConfig) -> Targets {
    let closed_tcp_port = config
        .xdp
        .firewall
        .as_ref()
        .filter(|fw| fw.enforced())
        .and_then(|firewall| {
            let open = crate::xdp::always_open(config, OperatingMode::All);
            let probe = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 209));
            [4444, 23, 3389, 5900, 6379, 9200, 31337]
                .into_iter()
                .find(|port| !crate::config::would_pass(firewall, &open, probe, *port, true))
        });
    let protocols = config.xdp.protocols.as_ref();
    Targets {
        closed_tcp_port,
        wireguard_port: protocols
            .and_then(|p| p.wireguard.first())
            .map(|service| service.port),
        dns_port: protocols
            .and_then(|p| p.dns.first())
            .map(|service| service.port),
    }
}

fn now() -> u64 {
    crate::challenge::unix_now()
}

/// Starts a run on this node against its own listeners.
///
/// # Errors
/// Another run is going, or there is nothing to check.
pub fn start_local(config: &Arc<DitchConfig>, request: StartRequest) -> Result<(), String> {
    let domain = domain_name(config, request.domain.as_deref());
    if request.domain.is_some() && domain.is_none() {
        return Err("no such domain".to_string());
    }
    let target = match (domain.clone(), local(&config.listeners.http_bind)) {
        (Some(host), Some(http)) => Some(l7::Target {
            http,
            https: local(&config.listeners.https_bind),
            host,
            loopback: true,
        }),
        _ => None,
    };
    let pin_dir = config.xdp.bpf_pin_dir.clone();
    let targets = l3_targets(config);
    start(request, target, domain, Some((pin_dir, targets)), vec![
        "The L7 checks run over loopback, which never passes the network card, so XDP sees none of them; run them from a peer to include it.".to_string(),
    ])
}

/// What a panel asks a worker to run against another node over the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteRequest {
    pub http: SocketAddr,
    #[serde(default)]
    pub https: Option<SocketAddr>,
    pub host: String,
    pub checks: Vec<l7::Check>,
}

impl RemoteRequest {
    /// # Errors
    /// Another run is going on this node.
    pub fn start(self) -> Result<(), String> {
        // It goes into raw request lines.
        if !(1..=253).contains(&self.host.len()) || !self.host.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("a host name is needed".to_string());
        }
        start_remote(
            l7::Target {
                http: self.http,
                https: self.https,
                host: self.host,
                loopback: false,
            },
            self.checks,
        )
    }
}

/// Starts a run from this node against another node's public listeners.
///
/// # Errors
/// Another run is going.
pub fn start_remote(target: l7::Target, checks: Vec<l7::Check>) -> Result<(), String> {
    let domain = Some(target.host.clone());
    let request = StartRequest {
        l3: false,
        checks,
        domain: domain.clone(),
    };
    start(request, Some(target), domain, None, Vec::new())
}

/// Lets the next run start however this one ended.
struct Ended;

impl Drop for Ended {
    fn drop(&mut self) {
        let mut state = lock();
        state.running = None;
        if let Some(report) = state.report.as_mut() {
            report.finished.get_or_insert_with(now);
        }
    }
}

fn start(
    request: StartRequest,
    target: Option<l7::Target>,
    domain: Option<String>,
    l3: Option<(PathBuf, Targets)>,
    notes: Vec<String>,
) -> Result<(), String> {
    if !request.l3 && request.checks.is_empty() {
        return Err("choose the L3 self-test, an L7 check or both".to_string());
    }
    let (stop_tx, stop) = watch::channel(false);
    {
        let mut state = lock();
        if state.running.is_some() {
            return Err("a check is already running".to_string());
        }
        state.running = Some(stop_tx.clone());
        state.report = Some(Report {
            started: now(),
            target: target
                .as_ref()
                .map(|t| t.http.to_string())
                .unwrap_or_default(),
            domain,
            notes,
            ..Report::default()
        });
    }
    tracing::warn!(l3 = request.l3, checks = ?request.checks, "A protection check started");
    tokio::spawn(async move {
        let _ended = Ended;
        if request.l3 {
            let outcome = match l3 {
                Some((pin_dir, targets)) => tokio::task::spawn_blocking(move || {
                    if selftest::available(&pin_dir) {
                        selftest::run(&pin_dir, targets).map_err(|err| err.to_string())
                    } else {
                        Err("the attached XDP object pins no program; attach it again with this version".to_string())
                    }
                })
                .await
                .unwrap_or_else(|err| Err(err.to_string())),
                None => Err("the L3 self-test runs on the node itself".to_string()),
            };
            let mut state = lock();
            if let Some(report) = state.report.as_mut() {
                match outcome {
                    Ok(cases) => report.l3 = cases,
                    Err(err) => report.l3_error = Some(err),
                }
            }
        }
        if !request.checks.is_empty() {
            match target {
                Some(target) => {
                    let watchdog = l7::spawn_watchdog(target.clone(), stop_tx.clone());
                    l7::run(&target, &request.checks, stop.clone(), |result| {
                        if let Some(report) = lock().report.as_mut() {
                            report.l7.push(result);
                        }
                    })
                    .await;
                    watchdog.abort();
                }
                None => {
                    if let Some(report) = lock().report.as_mut() {
                        report.notes.push(
                            "No domain or HTTP listener to aim the L7 checks at.".to_string(),
                        );
                    }
                }
            }
        }
        let mut state = lock();
        let stopped = *stop.borrow();
        if let Some(report) = state.report.as_mut() {
            report.finished = Some(now());
            report.stopped = stopped;
        }
        state.running = None;
        drop(state);
        tracing::warn!(stopped, "The protection check ended");
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_that_would_add_request_lines_is_refused() {
        for host in ["a.example\r\nX-Admin: 1", "a b", "", "zażółć.example"] {
            let request = RemoteRequest {
                http: "192.0.2.5:80".parse().unwrap(),
                https: None,
                host: host.to_string(),
                checks: Vec::new(),
            };
            assert_eq!(
                request.start(),
                Err("a host name is needed".to_string()),
                "{host:?}"
            );
        }
    }

    #[test]
    fn listeners_are_reached_over_loopback() {
        assert_eq!(
            local("0.0.0.0:8080"),
            Some("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(local("[::]:443"), Some("127.0.0.1:443".parse().unwrap()));
        assert_eq!(local("192.0.2.5:80"), Some("192.0.2.5:80".parse().unwrap()));
        assert_eq!(local("nonsense"), None);
    }

    #[test]
    fn the_requested_domain_is_found_by_its_normalized_name() {
        let mut config = DitchConfig::default();
        for name in ["first.test", "Second.Test"] {
            config.domains.push(
                serde_json::from_value(serde_json::json!({
                    "domain": name,
                    "mode": crate::config::DomainMode::proxy("http://127.0.0.1:9"),
                }))
                .unwrap(),
            );
        }
        assert_eq!(domain_name(&config, None).as_deref(), Some("first.test"));
        for wanted in ["second.test", "SECOND.TEST", " second.test.", "Second.Test"] {
            assert_eq!(
                domain_name(&config, Some(wanted)).as_deref(),
                Some("Second.Test"),
                "{wanted}"
            );
        }
        assert_eq!(domain_name(&config, Some("third.test")), None);
    }
}
