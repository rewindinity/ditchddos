use crate::tls::{AcmeManager, RenewalStatus};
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
/// An ACME order waits for the CA to validate the domain.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// One JSON line each way, then the connection closes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ControlRequest {
    RenewCertificate { domain: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlReply {
    Renewed { status: RenewalStatus },
    Failed { error: String },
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

/// Lets `ditchddos cert renew` reach the node that serves the HTTP-01 answers.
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
            while let Ok((stream, _)) = listener.accept().await {
                let acme = Arc::clone(&acme);
                tokio::spawn(async move {
                    if let Err(err) = serve(stream, &acme).await {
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

async fn serve(stream: UnixStream, acme: &AcmeManager) -> io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_REQUEST_BYTES));
    tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    let reply = match serde_json::from_str::<ControlRequest>(&line) {
        Ok(ControlRequest::RenewCertificate { domain }) => {
            info!(%domain, "Certificate renewal requested on the control socket");
            match acme.renew_now(&domain).await {
                Ok(status) => ControlReply::Renewed { status },
                Err(err) => ControlReply::Failed {
                    error: err.to_string(),
                },
            }
        }
        Err(err) => ControlReply::Failed {
            error: format!("unreadable request: {err}"),
        },
    };
    let mut bytes = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    bytes.push(b'\n');
    write.write_all(&bytes).await?;
    write.shutdown().await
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
