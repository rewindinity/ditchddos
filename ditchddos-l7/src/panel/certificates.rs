use super::Panel;
use super::api::find_domain_index;
use super::api::split;
use super::api::{DomainView, certificate_file_stem, domain_view};
use super::tokens::TokenGrant;
use crate::cluster::files::atomic_write_private;
use crate::config::{
    DomainConfig, MAX_RENEW_BEFORE_DAYS, PanelTlsConfig, TlsCertConfig, normalize_domain,
};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, read_body, reply};
use crate::tls::RenewalStatus;
use crate::tls::load_certified_key_from_pem_bytes;
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};

#[derive(Debug, Clone, Serialize)]
pub(super) struct HeldCertificate {
    subject: String,
    issuer: String,
    not_before: i64,
    expires_at: i64,
    self_signed: bool,
}

fn held(key: &CertifiedKey) -> Option<HeldCertificate> {
    let leaf = key.end_entity_cert().ok()?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
    let name = |name: &x509_parser::x509::X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map_or_else(|| name.to_string(), str::to_owned)
    };
    Some(HeldCertificate {
        subject: name(parsed.subject()),
        issuer: name(parsed.issuer()),
        not_before: parsed.validity().not_before.timestamp(),
        expires_at: parsed.validity().not_after.timestamp(),
        self_signed: parsed.subject() == parsed.issuer(),
    })
}

#[derive(Debug, Serialize)]
struct DomainCertificate {
    domain: String,
    source: &'static str,
    /// The domain's own setting; `None` follows `acme.auto_renew`.
    auto_renew: Option<bool>,
    renew_before_days: Option<u32>,
    sync_to_workers: bool,
    /// Custom certificates go to workers only from files directly in `certs/custom/`.
    syncable: bool,
    held: Option<HeldCertificate>,
    renewal: Option<RenewalStatus>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TlsPolicyUpdate {
    /// `null` follows `acme.auto_renew`.
    #[serde(default)]
    auto_renew: Option<bool>,
    #[serde(default)]
    renew_before_days: Option<u32>,
    #[serde(default)]
    sync_to_workers: Option<bool>,
}

impl Panel {
    fn renewal_statuses(&self) -> Vec<RenewalStatus> {
        self.context
            .local
            .as_ref()
            .and_then(|local| local.refresh.acme.as_ref())
            .map(|acme| acme.renewal_statuses())
            .unwrap_or_default()
    }

    fn certificate_of(
        &self,
        domain: &DomainConfig,
        statuses: &[RenewalStatus],
    ) -> DomainCertificate {
        let name = normalize_domain(&domain.domain).into_owned();
        let registered = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.refresh.certs.get_exact(&name));
        let (source, auto_renew, renew_before_days, sync_to_workers) = match &domain.tls {
            TlsCertConfig::Acme {
                auto_renew,
                renew_before_days,
            } => ("acme", *auto_renew, *renew_before_days, false),
            TlsCertConfig::Custom {
                sync_to_workers, ..
            } => ("custom", None, None, *sync_to_workers),
            TlsCertConfig::NoCertificate => ("none", None, None, false),
        };
        DomainCertificate {
            held: registered.and_then(|cert| held(cert.certified_key())),
            renewal: statuses
                .iter()
                .find(|status| status.domain == name)
                .cloned(),
            syncable: domain.tls.custom_files().is_some(),
            domain: domain.domain.clone(),
            source,
            auto_renew,
            renew_before_days,
            sync_to_workers,
        }
    }

    /// What this node holds for one domain; workers are left to `GET /api/certificates`.
    pub(super) fn domain_certificate(&self, name: &str) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.load();
        let domain = &config.domains[find_domain_index(&config, name)?];
        let certificate = self.certificate_of(domain, &self.renewal_statuses());
        serde_json::to_value(certificate).map_err(Refusal::internal)
    }

    pub(super) async fn certificate_overview(&self) -> serde_json::Value {
        let config = self.context.engine.snapshot();
        let local = self.context.local.as_ref();
        let statuses = self.renewal_statuses();
        let status_of = |name: &str| {
            statuses
                .iter()
                .find(|status| status.domain == name)
                .cloned()
        };

        let domains: Vec<DomainCertificate> = config
            .domains
            .iter()
            .map(|domain| self.certificate_of(domain, &statuses))
            .collect();

        let panel_tls = match &config.panel.tls {
            None if self.panel_cert.is_none() => "plaintext",
            None | Some(PanelTlsConfig::SelfSigned) => "self_signed",
            Some(PanelTlsConfig::Acme { .. }) => "acme",
            Some(PanelTlsConfig::Custom(_)) => "custom",
        };
        let panel_domain = match &config.panel.tls {
            Some(PanelTlsConfig::Acme { domain }) => Some(normalize_domain(domain).into_owned()),
            _ => None,
        };
        let panel_renewal = panel_domain.as_deref().and_then(|domain| {
            self.context
                .certificates
                .acme
                .as_ref()
                .and_then(|acme| {
                    acme.renewal_statuses()
                        .into_iter()
                        .find(|status| status.domain == domain)
                })
                .or_else(|| status_of(domain))
        });

        let workers = self.context.manager.certificates().await;
        json!({
            "acme": config.acme,
            "domains": domains,
            "panel": {
                "mode": panel_tls,
                "domain": panel_domain,
                "held": self.panel_cert.as_ref().and_then(|resolver| resolver.served()).and_then(|key| held(&key)),
                "renewal": panel_renewal,
            },
            "workers": workers.into_iter().map(|reply| {
                let (certificates, error) = match reply.result {
                    Ok(list) => (Some(list), None),
                    Err(error) => (None, Some(error)),
                };
                json!({ "node": reply.url, "certificates": certificates, "error": error })
            }).collect::<Vec<_>>(),
            "local_node": local.is_some().then(|| config.node_id.clone()),
        })
    }

    pub(super) async fn update_tls_policy(
        &self,
        name: &str,
        update: TlsPolicyUpdate,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        if update
            .renew_before_days
            .is_some_and(|days| days == 0 || days > MAX_RENEW_BEFORE_DAYS)
        {
            return Err(Refusal::unprocessable(format!(
                "renew 1 to {MAX_RENEW_BEFORE_DAYS} days before expiry"
            )));
        }
        self.edit_config(|config| {
            let index = find_domain_index(config, name)?;
            match &mut config.domains[index].tls {
                TlsCertConfig::Acme {
                    auto_renew,
                    renew_before_days,
                } => {
                    if update.sync_to_workers == Some(true) {
                        return Err(Refusal::unprocessable(
                            "only custom certificates are sent to workers",
                        ));
                    }
                    *auto_renew = update.auto_renew;
                    *renew_before_days = update.renew_before_days;
                }
                tls @ TlsCertConfig::Custom { .. } => {
                    if update.auto_renew.is_some() {
                        return Err(Refusal::unprocessable(
                            "a custom certificate is not renewed here",
                        ));
                    }
                    if let (
                        TlsCertConfig::Custom {
                            sync_to_workers, ..
                        },
                        Some(sync),
                    ) = (&mut *tls, update.sync_to_workers)
                    {
                        *sync_to_workers = sync;
                    }
                    if update.sync_to_workers == Some(true) && tls.synced_files().is_none() {
                        return Err(Refusal::unprocessable(
                            "only certificate files directly in certs/custom/ can be sent; \
                             upload the certificate here first",
                        ));
                    }
                }
                TlsCertConfig::NoCertificate => {
                    if update.auto_renew.is_some() || update.sync_to_workers.is_some() {
                        return Err(Refusal::unprocessable(
                            "this domain has no certificate; upload one or switch to Let's Encrypt first",
                        ));
                    }
                }
            }
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        if grant.is_some_and(TokenGrant::is_limited) {
            return Ok(json!({ "domains": [self.domain_certificate(name)?] }));
        }
        Ok(self.certificate_overview().await)
    }
}

const MAX_CERT_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CertificateUpload {
    certificate_pem: String,
    private_key_pem: String,
}

#[derive(Debug, Serialize)]
struct NodeCertificates {
    node: String,
    certificates: Option<Vec<RenewalStatus>>,
    error: Option<String>,
}

/// Taken back on drop, also when the client goes away while the order runs.
struct Renewing<'a> {
    panel: &'a Panel,
    domain: String,
}

impl Drop for Renewing<'_> {
    fn drop(&mut self) {
        self.panel
            .renewing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.domain);
    }
}

#[derive(Debug, Serialize)]
pub(super) struct NodeRenewal {
    node: String,
    status: Option<RenewalStatus>,
    error: Option<String>,
}

impl Panel {
    pub(super) async fn certificates_route(
        &self,
        method: &Method,
        parts: &[&str],
        _req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["certificates"]) => reply(Ok(self.certificates().await)),
            (&Method::GET, ["tls"]) => reply(Ok::<_, Refusal>(self.certificate_overview().await)),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn local_acme(&self) -> Option<&Arc<crate::tls::AcmeManager>> {
        self.context.local.as_ref()?.refresh.acme.as_ref()
    }

    /// This node first, where it orders certificates, then every worker.
    async fn certificates(&self) -> Vec<NodeCertificates> {
        let local = self.local_acme().map(|acme| NodeCertificates {
            node: self.context.engine.load().node_id.clone(),
            certificates: Some(acme.renewal_statuses()),
            error: None,
        });
        let workers = self.context.manager.certificates().await;
        local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (certificates, error) = split(reply.result);
                NodeCertificates {
                    node: reply.url,
                    certificates,
                    error,
                }
            }))
            .collect()
    }

    /// An order holds up those of the other domains, so each domain waits for one at a time.
    fn start_renewal(&self, domain: &str) -> Result<Renewing<'_>, Refusal> {
        let mut renewing = self.renewing.lock().unwrap_or_else(PoisonError::into_inner);
        if !renewing.insert(domain.to_owned()) {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("a certificate for {domain} is already being ordered"),
            ));
        }
        Ok(Renewing {
            panel: self,
            domain: domain.to_owned(),
        })
    }

    pub(super) async fn renew_certificate(&self, name: &str) -> Result<Vec<NodeRenewal>, Refusal> {
        let config = self.context.engine.snapshot();
        let configured = &config.domains[find_domain_index(&config, name)?];
        if config.acme.policy_for(&configured.tls).is_none() {
            return Err(Refusal::unprocessable(format!(
                "{} uses a custom certificate",
                configured.domain
            )));
        }
        let domain = normalize_domain(&configured.domain).into_owned();
        let _renewing = self.start_renewal(&domain)?;

        let local = async {
            match self.local_acme() {
                Some(acme) => Some(acme.renew_now(&domain).await),
                None => None,
            }
        };
        let (local, workers) = tokio::join!(local, self.context.manager.renew_certificate(&domain));
        let local = local.map(|renewed| {
            let (status, error) = split(renewed.map_err(|err| err.to_string()));
            NodeRenewal {
                node: config.node_id.clone(),
                status,
                error,
            }
        });
        Ok(local
            .into_iter()
            .chain(workers.into_iter().map(|reply| {
                let (status, error) = split(reply.result);
                NodeRenewal {
                    node: reply.url,
                    status,
                    error,
                }
            }))
            .collect())
    }

    /// Checks a PEM pair against `domain` and writes it to `certs/custom/` under the domain's
    /// file stem; `index` is the domain's own place in `config`, `None` for one not saved yet.
    pub(super) fn store_certificate(
        &self,
        config: &crate::config::DitchConfig,
        domain: &str,
        index: Option<usize>,
        upload: &CertificateUpload,
    ) -> Result<(String, String), Refusal> {
        load_certified_key_from_pem_bytes(
            upload.certificate_pem.as_bytes(),
            upload.private_key_pem.as_bytes(),
            domain,
        )
        .map_err(Refusal::unprocessable)?;
        let stem = certificate_file_stem(domain);
        let (cert_file, key_file) = (format!("{stem}.pem"), format!("{stem}.key"));
        let dir = self.context.layout.certs_custom_dir();
        // Configs written before the stem changed may still point another domain at these names.
        let targets = [dir.join(&cert_file), dir.join(&key_file)];
        let shared = config.domains.iter().enumerate().any(|(other, domain)| {
            let TlsCertConfig::Custom {
                cert_path,
                key_path,
                ..
            } = &domain.tls
            else {
                return false;
            };
            Some(other) != index
                && [cert_path, key_path]
                    .into_iter()
                    .any(|path| targets.contains(&dir.join(path)))
        });
        if shared {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{cert_file} belongs to another domain"),
            ));
        }
        atomic_write_private(&dir.join(&cert_file), upload.certificate_pem.as_bytes())
            .map_err(Refusal::internal)?;
        atomic_write_private(&dir.join(&key_file), upload.private_key_pem.as_bytes())
            .map_err(Refusal::internal)?;
        Ok((cert_file, key_file))
    }

    pub(super) async fn upload_certificate(
        &self,
        name: &str,
        req: Request<Incoming>,
    ) -> Result<DomainView, Refusal> {
        let bytes = read_body(req.into_body(), MAX_CERT_BYTES).await?;
        let upload: CertificateUpload =
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?;
        let config = self.context.engine.snapshot();
        let index = find_domain_index(&config, name)?;
        let (cert_file, key_file) =
            self.store_certificate(&config, &config.domains[index].domain, Some(index), &upload)?;

        let applied = self
            .edit_config(|config| {
                let index = find_domain_index(config, name)?;
                let sync_to_workers = matches!(
                    config.domains[index].tls,
                    TlsCertConfig::Custom {
                        sync_to_workers: true,
                        ..
                    }
                );
                config.domains[index].tls = TlsCertConfig::Custom {
                    cert_path: cert_file.into(),
                    key_path: key_file.into(),
                    sync_to_workers,
                };
                Ok(())
            })
            .await?;
        let domain = &applied.domains[find_domain_index(&applied, name)?];
        domain_view(domain, self.notifier.domain_counters(&domain.domain))
    }
}
