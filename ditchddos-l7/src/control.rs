use crate::cluster::ClusterManager;
use crate::config::ConfigEngine;
use crate::feeds::{Feeds, RunSummary};
use crate::tls::{AcmeManager, RenewalStatus};
use crate::under_attack::{ALL_DOMAINS, DomainStatus, Scope, Switch, UnderAttack};
use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlReply {
    Renewed { status: RenewalStatus },
    FeedsUpdated { runs: Vec<RunSummary> },
    UnderAttack { domains: Vec<DomainStatus> },
    Failed { error: String },
}

/// What the socket can reach on this node.
#[derive(Clone, Default)]
pub struct ControlTargets {
    pub acme: Option<Arc<AcmeManager>>,
    pub feeds: Option<Feeds>,
    pub under_attack: Option<ControlUnderAttack>,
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
                feeds: None,
                under_attack: None,
            },
        )
        .await
    }

    pub async fn start_with(
        path: impl Into<PathBuf>,
        targets: ControlTargets,
    ) -> Result<Self, ControlError> {
        let path = path.into();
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
        Err(err) => ControlReply::Failed {
            error: format!("unreadable request: {err}"),
        },
    };
    let mut bytes = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    bytes.push(b'\n');
    write.write_all(&bytes).await?;
    write.shutdown().await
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
