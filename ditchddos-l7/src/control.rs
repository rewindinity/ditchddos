use crate::bans::{
    BanScope, BanTarget, EditError, ManualBan, ManualBans, ProtectedNetworks, is_too_broad,
    local_addresses,
};
use crate::cluster::ClusterManager;
use crate::config::ConfigEngine;
use crate::feeds::{Feeds, RunSummary};
use crate::tls::{AcmeManager, RenewalStatus};
use crate::under_attack::{ALL_DOMAINS, DomainStatus, Scope, Switch, UnderAttack};
use crate::xdp::{BanBackend, BanList, XdpControl};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;
use tracing::{debug, info};

const MAX_REQUEST_BYTES: u64 = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// An ACME order waits for the CA to validate the domain, and a feed may take five minutes to
/// download before its guards run.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// One JSON line each way, then the connection closes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ControlRequest {
    RenewCertificate {
        domain: String,
    },
    /// Every feed when `name` is left out.
    UpdateFeeds {
        #[serde(default)]
        name: Option<String>,
    },
    /// Reports the mode without `switch`; changes it for `domain`, or every domain without one.
    UnderAttack {
        #[serde(default)]
        domain: Option<String>,
        #[serde(default)]
        switch: Option<Switch>,
        #[serde(default)]
        for_secs: Option<u64>,
    },
    /// Bans an address or network by hand, or gives an existing ban this length. Without
    /// `for_secs` it is permanent.
    Ban {
        target: String,
        #[serde(default)]
        for_secs: Option<u64>,
        #[serde(default)]
        note: String,
        /// Bans it even when it covers this server, a trusted proxy or a cluster node.
        #[serde(default)]
        force: bool,
    },
    /// Lifts the ban of an address or network, whoever set it.
    Unban {
        target: String,
    },
    Bans {
        limit: usize,
    },
    /// Rereads what `SIGHUP` rereads, and reports what was refused.
    Reload,
    /// Reports the node's part in high availability; `drain` takes it out of service or back in.
    Ha {
        #[serde(default)]
        drain: Option<bool>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlReply {
    Renewed {
        status: RenewalStatus,
    },
    FeedsUpdated {
        runs: Vec<RunSummary>,
    },
    UnderAttack {
        domains: Vec<DomainStatus>,
    },
    Banned {
        ban: ManualBan,
    },
    Unbanned {
        removed: bool,
    },
    Bans {
        manual: Vec<ManualBan>,
        listed: Option<BanList>,
    },
    Reloaded {
        errors: Vec<String>,
    },
    Ha {
        /// The node takes traffic.
        serving: bool,
        report: Option<crate::defense::ha::HaReport>,
    },
    Failed {
        error: String,
    },
}

/// What the socket can reach on this node.
#[derive(Clone, Default)]
pub struct ControlTargets {
    pub acme: Option<Arc<AcmeManager>>,
    pub feeds: Option<Feeds>,
    pub under_attack: Option<ControlUnderAttack>,
    pub bans: Option<ControlBans>,
    pub reload: Option<Reload>,
    /// `None` on a node that serves nothing itself.
    pub defense: Option<crate::defense::Defense>,
}

/// Rereads the node's files and returns what went wrong.
pub type Reload = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Vec<String>> + Send>> + Send + Sync>;

#[derive(Clone)]
pub struct ControlBans {
    pub store: ManualBans,
    pub engine: ConfigEngine,
    /// `None` on a node that filters nothing itself.
    pub backend: Option<BanBackend>,
    pub manager: Option<ClusterManager>,
    /// Told of an unban, so that the cluster does not bring the ban back.
    pub shared: Option<crate::defense::shared_bans::SharedBans>,
}

/// A node that runs the panel changes the switches it pushes to every worker; a worker changes only
/// its own.
#[derive(Clone)]
pub struct ControlUnderAttack {
    pub state: UnderAttack,
    pub engine: ConfigEngine,
    pub manager: Option<ClusterManager>,
}

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("cannot reach DitchDDoS at `{path}`; is it running from this --base-dir? {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("another DitchDDoS already answers on `{path}`")]
    InUse { path: PathBuf },

    #[error("control socket `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("no answer within {} seconds", REPLY_TIMEOUT.as_secs())]
    Timeout,

    #[error("unreadable reply from the node: {0}")]
    Reply(#[source] serde_json::Error),
}

/// Lets `ditchddos cert renew` reach the node that serves the HTTP-01 answers, and
/// `ditchddos feeds update` the node that fetches the feeds.
#[derive(Debug)]
pub struct ControlServer {
    path: PathBuf,
    task: JoinHandle<()>,
}

impl ControlServer {
    pub async fn start(
        path: impl Into<PathBuf>,
        acme: Arc<AcmeManager>,
    ) -> Result<Self, ControlError> {
        Self::start_with(
            path,
            ControlTargets {
                acme: Some(acme),
                ..ControlTargets::default()
            },
        )
        .await
    }

    pub async fn start_with(
        path: impl Into<PathBuf>,
        targets: ControlTargets,
    ) -> Result<Self, ControlError> {
        Self::bind_and_spawn(path.into(), targets).await
    }

    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    fn bind_and_spawn(
        path: PathBuf,
        targets: ControlTargets,
    ) -> BoxFuture<'static, Result<Self, ControlError>> {
        Box::pin(Self::listen(path, targets))
    }

    async fn listen(path: PathBuf, targets: ControlTargets) -> Result<Self, ControlError> {
        let io_error = |source| ControlError::Io {
            path: path.clone(),
            source,
        };
        if UnixStream::connect(&path).await.is_ok() {
            return Err(ControlError::InUse { path });
        }
        // Left behind by a node that did not shut down cleanly.
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(err)),
        }
        let listener = UnixListener::bind(&path).map_err(io_error)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;

        info!(path = %path.display(), "Control socket listening");
        let task = tokio::spawn(async move {
            let mut accept_errors = crate::net::AcceptErrors::default();
            loop {
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(err) => {
                        accept_errors.handle(&err, "control").await;
                        continue;
                    }
                };
                let targets = targets.clone();
                tokio::spawn(async move {
                    if let Err(err) = serve(stream, &targets).await {
                        debug!(%err, "Control connection ended early");
                    }
                });
            }
        });
        Ok(Self { path, task })
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn ha(defense: Option<crate::defense::Defense>, drain: Option<bool>) -> ControlReply {
    let failed = |error: String| ControlReply::Failed { error };
    let Some(defense) = defense else {
        return failed("this node serves no domains".to_string());
    };
    tokio::task::spawn_blocking(move || {
        if let Some(on) = drain
            && let Err(err) = defense.drain(on)
        {
            return failed(format!("cannot store it: {err}"));
        }
        ControlReply::Ha {
            serving: !defense.is_draining(),
            report: defense.ha_report(),
        }
    })
    .await
    .unwrap_or_else(|err| failed(err.to_string()))
}

async fn serve(stream: UnixStream, targets: &ControlTargets) -> io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_REQUEST_BYTES));
    tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    let reply = match serde_json::from_str::<ControlRequest>(&line) {
        Ok(ControlRequest::RenewCertificate { domain }) => match &targets.acme {
            Some(acme) => {
                info!(%domain, "Certificate renewal requested on the control socket");
                match acme.renew_now(&domain).await {
                    Ok(status) => ControlReply::Renewed { status },
                    Err(err) => ControlReply::Failed {
                        error: err.to_string(),
                    },
                }
            }
            None => ControlReply::Failed {
                error: "this node orders no ACME certificates".to_string(),
            },
        },
        Ok(ControlRequest::UpdateFeeds { name }) => match &targets.feeds {
            Some(feeds) => {
                info!(feed = ?name, "Feed update requested on the control socket");
                match feeds.update_now(name.as_deref()).await {
                    Ok(runs) => ControlReply::FeedsUpdated { runs },
                    Err(error) => ControlReply::Failed { error },
                }
            }
            None => ControlReply::Failed {
                error: "this node runs no feeds".to_string(),
            },
        },
        Ok(ControlRequest::UnderAttack {
            domain,
            switch,
            for_secs,
        }) => match &targets.under_attack {
            Some(control) => under_attack(control, domain, switch, for_secs).await,
            None => ControlReply::Failed {
                error: "this node serves no domains".to_string(),
            },
        },
        Ok(ControlRequest::Reload) => match &targets.reload {
            Some(reload) => {
                info!("Reload requested on the control socket");
                ControlReply::Reloaded {
                    errors: reload().await,
                }
            }
            None => ControlReply::Failed {
                error: "this node cannot reload".to_string(),
            },
        },
        Ok(ControlRequest::Ha { drain }) => ha(targets.defense.clone(), drain).await,
        Ok(
            request @ (ControlRequest::Ban { .. }
            | ControlRequest::Unban { .. }
            | ControlRequest::Bans { .. }),
        ) => match &targets.bans {
            Some(control) => bans(control, request)
                .await
                .unwrap_or_else(|error| ControlReply::Failed { error }),
            None => ControlReply::Failed {
                error: "this node keeps no bans".to_string(),
            },
        },
        Err(err) => ControlReply::Failed {
            error: format!("unreadable request: {err}"),
        },
    };
    let mut bytes = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    bytes.push(b'\n');
    write.write_all(&bytes).await?;
    write.shutdown().await
}

async fn bans(control: &ControlBans, request: ControlRequest) -> Result<ControlReply, String> {
    match request {
        ControlRequest::Ban {
            target,
            for_secs,
            note,
            force,
        } => {
            let target: BanTarget = target.parse()?;
            let edited = control.clone();
            let ban =
                tokio::task::spawn_blocking(move || ban(&edited, target, for_secs, note, force))
                    .await
                    .map_err(|err| err.to_string())??;
            info!(%target, "Banned on the control socket");
            if let Some(manager) = &control.manager {
                manager.request_sync();
            }
            Ok(ControlReply::Banned { ban })
        }
        ControlRequest::Unban { target } => {
            let target: BanTarget = target.parse()?;
            let edited = control.clone();
            let listed = tokio::task::spawn_blocking(move || {
                edit(&edited.store, |bans, _| {
                    let before = bans.len();
                    bans.retain(|ban| ban.target != target);
                    bans.len() != before
                })
            })
            .await
            .map_err(|err| err.to_string())??;
            // The workers get the shorter list first, so that none puts the ban back from its copy.
            if listed && let Some(manager) = &control.manager {
                manager.sync_now().await;
            }
            let mut removed = listed;
            if let BanTarget::Address(ip) = target {
                if let Some(shared) = &control.shared {
                    shared.unbanned(ip, crate::challenge::unix_now());
                }
                removed |= control
                    .backend
                    .as_ref()
                    .is_some_and(|backend| backend.unban(ip));
                if let Some(manager) = &control.manager {
                    removed |= manager
                        .unban(ip)
                        .await
                        .iter()
                        .any(|reply| reply.result.as_ref().is_ok_and(|reply| reply.removed));
                }
            }
            info!(%target, removed, "Unbanned on the control socket");
            Ok(ControlReply::Unbanned { removed })
        }
        ControlRequest::Bans { limit } => {
            let now = crate::challenge::unix_now();
            let manual = control
                .store
                .snapshot()
                .iter()
                .filter(|ban| ban.is_live(now))
                .cloned()
                .collect();
            let backend = control.backend.clone();
            let listed =
                tokio::task::spawn_blocking(move || backend.map(|backend| backend.bans(limit)))
                    .await
                    .map_err(|err| err.to_string())?;
            Ok(ControlReply::Bans { manual, listed })
        }
        _ => Err("not a ban request".to_string()),
    }
}

/// Blocking, as are the edits it makes.
fn ban(
    control: &ControlBans,
    target: BanTarget,
    for_secs: Option<u64>,
    note: String,
    force: bool,
) -> Result<ManualBan, String> {
    if let BanTarget::Network(network) = target
        && is_too_broad(&network)
    {
        return Err(format!("`{network}` is too broad to block"));
    }
    if !force {
        let maps = match &control.backend {
            Some(BanBackend::Xdp(maps)) => Some(Arc::clone(maps)),
            _ => None,
        };
        let config = control.engine.snapshot();
        let protected =
            ProtectedNetworks::gather(&config, maps.as_deref(), &local_addresses(), None);
        if let Some(conflict) = protected.conflict(target) {
            return Err(format!("{conflict}; add --force to ban it anyway"));
        }
    }
    edit(&control.store, move |bans, now| {
        bans.retain(|existing| existing.target != target);
        let ban = ManualBan {
            target,
            expires_at: for_secs
                .filter(|secs| *secs > 0)
                .map(|secs| now.saturating_add(secs)),
            note,
            scope: BanScope::All,
            created_at: now,
            created_by: Some("cli".to_string()),
        };
        bans.push(ban.clone());
        ban
    })
}

fn edit<T>(
    store: &ManualBans,
    change: impl FnOnce(&mut Vec<ManualBan>, u64) -> T,
) -> Result<T, String> {
    store
        .edit(|bans| {
            let now = crate::challenge::unix_now();
            bans.retain(|ban| ban.is_live(now));
            Ok::<_, String>(change(bans, now))
        })
        .map_err(|err| match err {
            EditError::Refused(message) | EditError::Invalid(message) => message,
            EditError::Store(err) => err.to_string(),
        })
}

async fn under_attack(
    control: &ControlUnderAttack,
    domain: Option<String>,
    switch: Option<Switch>,
    for_secs: Option<u64>,
) -> ControlReply {
    let config = control.engine.snapshot();
    let failed = |error: String| ControlReply::Failed { error };
    let target = match &domain {
        Some(name) => match config
            .domains
            .iter()
            .find(|configured| configured.domain.eq_ignore_ascii_case(name))
        {
            Some(configured) => configured.domain.clone(),
            None => return failed(format!("`{name}` is not a configured domain")),
        },
        None => ALL_DOMAINS.to_string(),
    };
    let scope = if control.manager.is_some() {
        Scope::Shared
    } else {
        Scope::Local
    };
    let state = control.state.clone();
    let changed = tokio::task::spawn_blocking(move || {
        let now = crate::challenge::unix_now();
        if let Some(switch) = switch {
            info!(domain = %target, ?switch, ?for_secs, "Under Attack switched on the control socket");
            let for_secs = for_secs.filter(|_| switch != Switch::Auto);
            state.set_manual(scope, &target, switch, for_secs, Some("cli".to_string()), now)?;
        }
        state.refresh(&config, now);
        Ok::<_, crate::under_attack::UnderAttackError>(
            state
                .status(&config, now)
                .into_iter()
                .filter(|status| domain.is_none() || status.domain == target)
                .collect(),
        )
    })
    .await;
    match changed {
        Ok(Ok(domains)) => {
            if switch.is_some()
                && let Some(manager) = &control.manager
            {
                manager.request_sync();
            }
            ControlReply::UnderAttack { domains }
        }
        Ok(Err(err)) => failed(err.to_string()),
        Err(err) => failed(err.to_string()),
    }
}

pub async fn send(path: &Path, request: &ControlRequest) -> Result<ControlReply, ControlError> {
    let stream = UnixStream::connect(path)
        .await
        .map_err(|source| ControlError::Connect {
            path: path.to_path_buf(),
            source,
        })?;
    let io_error = |source| ControlError::Io {
        path: path.to_path_buf(),
        source,
    };
    let (read, mut write) = stream.into_split();
    let mut bytes = serde_json::to_vec(request).map_err(ControlError::Reply)?;
    bytes.push(b'\n');
    write.write_all(&bytes).await.map_err(io_error)?;

    let mut line = String::new();
    tokio::time::timeout(REPLY_TIMEOUT, BufReader::new(read).read_line(&mut line))
        .await
        .map_err(|_| ControlError::Timeout)?
        .map_err(io_error)?;
    serde_json::from_str(&line).map_err(ControlError::Reply)
}
