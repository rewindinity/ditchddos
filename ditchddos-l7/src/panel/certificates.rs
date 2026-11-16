use super::Panel;
use super::api::find_domain_index;
use crate::config::{
    DomainConfig, MAX_RENEW_BEFORE_DAYS, PanelTlsConfig, TlsCertConfig, normalize_domain,
};
use crate::server::admin::Refusal;
use crate::tls::RenewalStatus;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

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
            }
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        Ok(self.certificate_overview().await)
    }
}
