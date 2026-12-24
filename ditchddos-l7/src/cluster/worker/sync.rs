use super::{ApiState, Done, MAX_CONFIG_BYTES};
use crate::cluster::files::{FileKind, SyncedFileError, SyncedFiles};
use crate::cluster::scopes::{HeldPush, SyncState};
use crate::cluster::wire::{
    ApiKeyChange, ConfigReply, FEATURE_CA_ROTATION, FEATURE_DOMAIN_SCOPES, FEATURE_FETCH_FEEDS,
    FEATURE_LEAVE, FEATURE_TLS_RENEW, FeedsMode, LeaveRequest, NodeState, TlsRenewal,
    config_fingerprint,
};
use crate::config::{DitchConfig, MIN_CLUSTER_API_KEY_BYTES, SyncScope, TlsCertConfig};
use crate::config::{DomainConfig, normalize_domain};
use crate::config_check::validate_config;
use crate::server::admin::{Refusal, read_body};
use crate::tls::CertRegistry;
use http::header::CONTENT_ENCODING;
use http::{Request, StatusCode};
use hyper::body::Incoming;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tracing::{info, warn};

fn file_target(kind: &str, name: &str) -> Result<(FileKind, String), Refusal> {
    let Some(kind) = FileKind::parse(kind) else {
        return Err(Refusal(
            StatusCode::NOT_FOUND,
            "unknown file kind".to_string(),
        ));
    };
    if !kind.accepts_name(name) {
        return Err(Refusal::bad_request("invalid file name"));
    }
    Ok((kind, name.to_owned()))
}

fn missing_certificates(config: &DitchConfig, certs: &CertRegistry) -> Vec<String> {
    let lacks_certificate = |domain: &&DomainConfig| {
        matches!(domain.tls, TlsCertConfig::Custom { .. })
            && certs.get_exact(&normalize_domain(&domain.domain)).is_none()
    };
    config
        .domains
        .iter()
        .filter(lacks_certificate)
        .map(|domain| domain.domain.clone())
        .collect()
}

impl ApiState {
    async fn on_files<T: Send + 'static>(
        &self,
        task: impl FnOnce(SyncedFiles) -> Result<T, SyncedFileError> + Send + 'static,
    ) -> Result<T, Refusal> {
        let files = self.files.clone();
        match tokio::task::spawn_blocking(move || task(files)).await {
            Ok(outcome) => Ok(outcome?),
            Err(err) => Err(Refusal::internal(err)),
        }
    }

    /// Read from disk each time: the panel and `ditchddos cluster promote` write it too.
    async fn sync_state(&self) -> Result<SyncState, Refusal> {
        let path = self.context.layout.cluster_sync_file();
        tokio::task::spawn_blocking(move || SyncState::load(&path))
            .await
            .map_err(Refusal::internal)
    }

    pub(super) async fn state(&self) -> Result<NodeState, Refusal> {
        let files = self.on_files(|files| files.manifest()).await?;
        let config = self.context.engine.snapshot();
        let sync = self.sync_state().await?;
        let own_feeds = if sync.fetch_feeds {
            crate::feeds::feed_files(&config)
        } else {
            crate::feeds::sync_exclusions(&config)
        };
        let files = files
            .into_iter()
            .filter(|file| !own_feeds.contains(&(file.kind, file.name.clone())))
            .collect();

        Ok(NodeState {
            node_id: config.node_id.clone(),
            config_sha256: config_fingerprint(&config).map_err(Refusal::internal)?,
            domains: config.domains.len(),
            files,
            reload_pending: self.reload_pending.load(Ordering::SeqCst),
            missing_certificates: missing_certificates(&config, &self.context.certs),
            xdp_active: self.context.xdp_active,
            accept: config.cluster.accept.clone(),
            applied: sync
                .applied
                .iter()
                .map(|(scope, mark)| (*scope, mark.source.clone()))
                .collect(),
            promoted: sync.promoted,
            held: sync
                .held
                .as_ref()
                .map(|held| held.scopes.clone())
                .unwrap_or_default(),
            features: [
                FEATURE_DOMAIN_SCOPES,
                FEATURE_TLS_RENEW,
                FEATURE_FETCH_FEEDS,
                FEATURE_LEAVE,
                FEATURE_CA_ROTATION,
                crate::cluster::wire::FEATURE_ACCESS_GATE,
            ]
            .map(str::to_owned)
            .to_vec(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            tls_expires_unix: self
                .identity
                .as_ref()
                .and_then(|identity| identity.expires_unix()),
            tls_renewable: self.identity.as_ref().is_some_and(|identity| {
                let (cert, key) = identity.paths();
                crate::cluster::join::is_join_pair(self.context.layout.base_dir(), cert, key)
            }),
            fetches_feeds: sync.fetch_feeds,
        })
    }

    pub(super) async fn put_config(
        &self,
        body: Incoming,
        query: Option<&str>,
    ) -> Result<ConfigReply, Refusal> {
        let bytes = read_body(body, MAX_CONFIG_BYTES).await?;
        // A panel newer than this worker may send keys it does not know yet.
        let (pushed, unknown): (DitchConfig, _) =
            crate::config::parse_reporting_unknown(&bytes).map_err(Refusal::bad_request)?;
        crate::config::warn_unknown_keys(&unknown, "cluster push");
        let pushed = crate::config::clamp_durations(pushed, "cluster push");
        if !pushed.has_strong_server_secret() {
            return Err(Refusal::unprocessable(
                "refusing a config with a weak `server_secret_key`",
            ));
        }

        let _serialized = self.mutations.lock().await;
        let edit = self.context.engine.edit().await;
        let current = edit.current();
        let param = |name: &str| {
            query?.split('&').find_map(|pair| {
                pair.strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('='))
                    .map(|value| {
                        percent_encoding::percent_decode_str(value)
                            .decode_utf8_lossy()
                            .into_owned()
                    })
            })
        };
        let offered = param("scopes").map(|raw| crate::cluster::scopes::parse_scopes(&raw));
        let state = self.sync_state().await?;
        if offered.is_some() || current.cluster.accept.is_some() || state.promoted {
            let offered = offered.unwrap_or_else(|| SyncScope::ALL.into_iter().collect());
            let source = param("source").unwrap_or_else(|| "unnamed".to_string());
            let overrides = param("domain_scopes")
                .map(|raw| crate::cluster::scopes::parse_domain_scopes(&raw))
                .unwrap_or_default();
            return self
                .put_scoped(&edit, pushed, state, &offered, &overrides, &source)
                .await;
        }
        let merged = pushed.for_node(&current);
        validate_config(&merged).map_err(Refusal::unprocessable)?;

        // A swap recompiles every WAF policy, which the periodic sync must not cause for nothing.
        let wanted = config_fingerprint(&merged).map_err(Refusal::internal)?;
        if wanted == config_fingerprint(&current).map_err(Refusal::internal)? {
            return Ok(ConfigReply {
                changed: false,
                held: Vec::new(),
            });
        }

        let applied = edit.save(merged).await.map_err(Refusal::internal)?;
        drop(edit);

        self.context.refresh().refresh(applied).await;

        info!("Applied configuration pushed by the panel");
        Ok(ConfigReply {
            changed: true,
            held: Vec::new(),
        })
    }

    /// Merges the scopes this edge accepts. A scope changed here since its last push, or every
    /// scope of a promoted node, is held for the operator instead of overwritten.
    async fn put_scoped(
        &self,
        edit: &crate::config::ConfigEdit<'_>,
        pushed: DitchConfig,
        mut state: SyncState,
        offered: &BTreeSet<SyncScope>,
        overrides: &crate::cluster::scopes::DomainScopes,
        source: &str,
    ) -> Result<ConfigReply, Refusal> {
        let current = &edit.current();
        let accepted = crate::cluster::scopes::accepted(current);
        let effective: BTreeSet<SyncScope> = offered.intersection(&accepted).copied().collect();
        let overrides: crate::cluster::scopes::DomainScopes = overrides
            .iter()
            .map(|(domain, own)| {
                (
                    domain.clone(),
                    own.intersection(&accepted).copied().collect(),
                )
            })
            .collect();
        let path = self.context.layout.cluster_sync_file();
        let local_paths = &current.cluster.local_paths;
        let single = crate::cluster::scopes::override_only(&overrides, &effective);
        let held: BTreeSet<SyncScope> = if state.promoted {
            effective.union(&single).copied().collect()
        } else {
            let mut held = state.changed_locally(current, &effective, local_paths);
            held.extend(state.overrides_changed_locally(current, &single, local_paths));
            held
        };
        let apply: BTreeSet<SyncScope> = effective
            .union(&single)
            .copied()
            .filter(|scope| !held.contains(scope))
            .collect();

        let mut changed = false;
        if !apply.is_empty() {
            let merged = crate::cluster::scopes::apply(
                current, &pushed, &apply, &effective, &overrides, &mut state, source,
            )
            .map_err(Refusal::unprocessable)?;
            if config_fingerprint(&merged).map_err(Refusal::internal)?
                != config_fingerprint(current).map_err(Refusal::internal)?
                || merged.notifications != current.notifications
                || merged.event_export != current.event_export
            {
                let applied = edit.save(merged).await.map_err(Refusal::internal)?;
                self.context.refresh().refresh(applied).await;
                changed = true;
            }
        }
        state.source = Some(source.to_string());
        state.last_push_unix = crate::challenge::unix_now();
        state.offered = Some(effective.clone());
        state.held = (!held.is_empty()).then(|| HeldPush {
            received_unix: state.last_push_unix,
            source: source.to_string(),
            scopes: held.iter().copied().collect(),
            config: pushed,
            domain_scopes: overrides.clone(),
        });
        let saved = state.clone();
        let target = path.clone();
        tokio::task::spawn_blocking(move || saved.save(&target))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::internal)?;
        crate::cluster::scopes::set_certificate_handover(crate::cluster::scopes::handover_domains(
            &state, &accepted,
        ));
        if changed {
            info!(source, scopes = %crate::cluster::scopes::join_scopes(&apply), "Applied scopes pushed by another edge");
        }
        if !held.is_empty() {
            warn!(source, scopes = %crate::cluster::scopes::join_scopes(&held), "Held scopes of a push for the operator");
        }
        Ok(ConfigReply {
            changed,
            held: held.into_iter().collect(),
        })
    }

    /// A node that names the scopes it takes keeps its other files from being replaced or deleted,
    /// and a promoted one all of them: files are not kept for review as a configuration is.
    async fn takes_files(&self, kind: FileKind) -> Result<(), Refusal> {
        if self.sync_state().await?.promoted {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "this node was promoted and keeps its own files",
            ));
        }
        let config = self.context.engine.load();
        if config.cluster.accept.is_none()
            || crate::cluster::scopes::file_kinds(&crate::cluster::scopes::accepted(&config))
                .contains(&kind)
        {
            return Ok(());
        }
        Err(Refusal::new(
            StatusCode::FORBIDDEN,
            format!("this node does not take {} files", kind.as_str()),
        ))
    }

    pub(super) async fn put_file(
        &self,
        kind: &str,
        name: &str,
        req: Request<Incoming>,
    ) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;
        self.takes_files(kind).await?;
        let gzipped = req
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let bytes = read_body(req.into_body(), kind.max_bytes()).await?;
        let bytes = if gzipped {
            crate::cluster::files::gunzip(bytes, kind.max_bytes())
                .await
                .map_err(Refusal::bad_request)?
                .ok_or_else(|| {
                    Refusal::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("body exceeds {} bytes", kind.max_bytes()),
                    )
                })?
        } else {
            bytes.to_vec()
        };

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.write(kind, &name, &bytes))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    pub(super) async fn delete_file(&self, kind: &str, name: &str) -> Result<Done, Refusal> {
        let (kind, name) = file_target(kind, name)?;
        self.takes_files(kind).await?;

        let _serialized = self.mutations.lock().await;
        self.on_files(move |files| files.remove(kind, &name))
            .await?;
        self.reload_pending.store(true, Ordering::SeqCst);
        Ok(Done {})
    }

    /// A failed IP set reload keeps the active sets and stays pending, so that the panel keeps
    /// seeing the failure instead of a node that merely looks up to date.
    pub(super) async fn reload(&self) -> Result<Done, Refusal> {
        let _serialized = self.mutations.lock().await;
        let report = self
            .context
            .ip_sets
            .reload()
            .await
            .map_err(Refusal::unprocessable)?;
        info!(?report, "Reloaded IP sets for the panel");

        let manual_bans = self.context.manual_bans.clone();
        tokio::task::spawn_blocking(move || manual_bans.reload())
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::unprocessable)?;

        let config = self.context.engine.snapshot();
        let under_attack = self.context.watch.under_attack.clone();
        let applied = Arc::clone(&config);
        tokio::task::spawn_blocking(move || {
            under_attack.reload_shared()?;
            under_attack.refresh(&applied, crate::challenge::unix_now());
            Ok::<_, crate::under_attack::UnderAttackError>(())
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        self.context
            .certs
            .reconcile_off_runtime(Arc::clone(&config), self.context.layout.clone())
            .await;
        self.context.error_pages.reload(config).await;
        self.reload_pending.store(false, Ordering::SeqCst);
        Ok(Done {})
    }

    /// What `ditchddos cluster leave` does, asked by the source: the node keeps serving, the key
    /// it was managed with stops opening this API, and the rest applies with the next restart.
    pub(super) async fn leave(&self, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 1024).await?;
        let request: LeaveRequest = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let _serialized = self.mutations.lock().await;
        let state = self.sync_state().await?;
        let edit = self.context.engine.edit().await;
        let mut next = (*edit.current()).clone();
        let left = crate::cluster::join::leave(
            &mut next,
            self.context.layout.base_dir(),
            &state,
            request.remove_domains,
        );
        validate_config(&next).map_err(Refusal::unprocessable)?;
        edit.save(next).await.map_err(Refusal::internal)?;
        drop(edit);
        let path = self.context.layout.cluster_sync_file();
        let left = tokio::task::spawn_blocking(move || {
            if let Err(err) = left.delete_files() {
                warn!(err, "Cannot delete the join certificate");
            }
            if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(%err, "Cannot delete the cluster sync state");
            }
            left
        })
        .await
        .map_err(Refusal::internal)?;
        crate::cluster::scopes::set_certificate_handover(std::collections::BTreeSet::new());
        crate::feeds::set_fetched_for_source(false);
        info!(
            source = left.source.as_deref().unwrap_or("-"),
            domains = left.domains.len(),
            removed = left.removed,
            "Left the cluster at the source's request"
        );
        Ok(Done {})
    }

    /// From now on the source sends no feed files, and this node fetches its feeds itself.
    pub(super) async fn put_feeds_mode(&self, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 1024).await?;
        let mode: FeedsMode = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let _serialized = self.mutations.lock().await;
        let path = self.context.layout.cluster_sync_file();
        tokio::task::spawn_blocking(move || {
            let mut state = SyncState::load(&path);
            state.fetch_feeds = mode.fetch;
            state.save(&path)
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::internal)?;
        crate::feeds::set_fetched_for_source(mode.fetch);
        if let Some(feeds) = &self.context.watch.feeds {
            feeds.wake();
        }
        info!(fetch = mode.fetch, "Feeds are now fetched on this node");
        Ok(Done {})
    }

    /// Only over the pair a join command wrote: a certificate the operator manages is theirs.
    pub(super) async fn put_tls(&self, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 64 * 1024).await?;
        let renewal: TlsRenewal = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let Some(identity) = self.identity.clone() else {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "the cluster API of this node runs without TLS",
            ));
        };
        let base = self.context.layout.base_dir();
        let (cert, key) = identity.paths();
        let ca_is_joined = identity
            .ca_path()
            .is_some_and(|ca| crate::cluster::join::is_join_ca(base, ca));
        if !crate::cluster::join::is_join_pair(base, cert, key)
            || (renewal.ca_pem.is_some() && !ca_is_joined)
        {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "this node uses a cluster certificate of its own; renew it by hand",
            ));
        }
        let pair = match (renewal.cert_pem, renewal.key_pem) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) => None,
            _ => {
                return Err(Refusal::bad_request(
                    "`cert_pem` and `key_pem` come together",
                ));
            }
        };
        let ca_pem = renewal.ca_pem;
        let _serialized = self.mutations.lock().await;
        tokio::task::spawn_blocking(move || {
            identity.apply(
                pair.as_ref()
                    .map(|(cert, key)| (cert.as_str(), key.as_str())),
                ca_pem.as_deref(),
            )
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        info!("Switched to the cluster certificates the panel sent");
        Ok(Done {})
    }

    /// Takes effect with the reply, so the panel's next call must already carry the new key.
    pub(super) async fn put_api_key(&self, body: Incoming) -> Result<Done, Refusal> {
        let bytes = read_body(body, 4096).await?;
        let change: ApiKeyChange = serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        if change.api_key.len() < MIN_CLUSTER_API_KEY_BYTES {
            return Err(Refusal::unprocessable(format!(
                "an API key needs at least {MIN_CLUSTER_API_KEY_BYTES} bytes"
            )));
        }

        let _serialized = self.mutations.lock().await;
        let edit = self.context.engine.edit().await;
        let mut next = (*edit.current()).clone();
        crate::cluster::join::keep_worker_keys(&mut next.cluster);
        next.cluster.api_key = Some(change.api_key);
        edit.save(next).await.map_err(Refusal::internal)?;
        drop(edit);
        info!("Switched to the cluster API key the panel sent");
        Ok(Done {})
    }
}
