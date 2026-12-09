//! One domain's settings out to a file, and back in from that file, a full backup or a restore point.

use super::Panel;
use super::activity::{Change, config_changes};
use super::api::{find_domain_index, refuse_unknown_keys};
use super::domains::{DomainRights, own_certificate_files, place_domain};
use super::secrets::{redact, restore};
use crate::config::{DomainConfig, TlsCertConfig, normalize_domain};
use crate::server::admin::Refusal;
use bytes::Bytes;
use serde::Serialize;
use serde_json::{Value, json};

/// Marks a file as one domain's export, so a restore can tell it from a full `config.json`.
const FORMAT_KEY: &str = "ditchddos_domain";
const FORMAT_VERSION: u64 = 1;

#[derive(Debug, Serialize)]
pub(super) struct DomainRestore {
    domain: String,
    /// The backup held the settings under another name, copied onto this domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    copied_from: Option<String>,
    /// The domain did not exist and the restore adds it.
    created: bool,
    changes: Vec<Change>,
    warnings: Vec<String>,
}

/// The domain's entry as a backup file holds it: an export, a full configuration or a bare domain.
fn pick_domain(value: Value, name: &str) -> Result<Value, Refusal> {
    let wanted = normalize_domain(name);
    if let Some(domain) = value
        .get("domain")
        .filter(|_| value.get(FORMAT_KEY).is_some())
    {
        return Ok(domain.clone());
    }
    if let Some(domains) = value.get("domains").and_then(Value::as_array) {
        return domains
            .iter()
            .find(|domain| {
                domain
                    .get("domain")
                    .and_then(Value::as_str)
                    .is_some_and(|other| normalize_domain(other) == wanted)
            })
            .cloned()
            .ok_or_else(|| Refusal::not_found(format!("the backup has no domain {name}")));
    }
    if value.get("domain").is_some() && value.get("mode").is_some() {
        return Ok(value);
    }
    Err(Refusal::unprocessable(
        "not a domain export, config.json or backup archive",
    ))
}

impl Panel {
    pub(super) fn export_domain(&self, name: &str, redacted: bool) -> Result<Vec<u8>, Refusal> {
        let config = self.context.engine.load();
        let index = find_domain_index(&config, name)?;
        let domain = serde_json::to_value(&config.domains[index]).map_err(Refusal::internal)?;
        // `redact` walks a whole configuration, so the domain goes through it as the only one.
        let mut holder = json!({ "domains": [domain] });
        if redacted {
            redact(&mut holder);
        }
        let domain = holder["domains"][0].take();
        let exported = json!({
            FORMAT_KEY: FORMAT_VERSION,
            "exported": crate::challenge::unix_now(),
            "domain": domain,
        });
        let mut bytes = serde_json::to_vec_pretty(&exported).map_err(Refusal::internal)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// The configuration with the domain put back, and what that changes. Secrets a redacted
    /// backup left out stay as they are, and a custom certificate whose files are gone is not
    /// brought back with it.
    async fn restored(
        &self,
        name: &str,
        source: Bytes,
        rights: DomainRights,
    ) -> Result<(DomainConfig, DomainRestore), Refusal> {
        let bytes = if source.starts_with(&[0x1f, 0x8b]) {
            tokio::task::spawn_blocking(move || super::backup::unpack_import(&source))
                .await
                .map_err(Refusal::internal)??
                .0
        } else {
            source
        };
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|err| Refusal::unprocessable(format!("not JSON: {err}")))?;
        let entry = serde_json::to_vec(&pick_domain(value, name)?).map_err(Refusal::internal)?;
        let (mut domain, unknown): (DomainConfig, _) =
            crate::config::parse_reporting_unknown(&entry)
                .map_err(|err| Refusal::unprocessable(format!("the domain: {err}")))?;
        refuse_unknown_keys(&unknown)?;

        let wanted = normalize_domain(name).into_owned();
        let copied_from =
            (normalize_domain(&domain.domain) != wanted).then(|| domain.domain.clone());
        domain.domain = wanted.clone();

        let current = self.context.engine.snapshot();
        let mut next = (*current).clone();
        let existing = find_domain_index(&next, &wanted).ok();
        let mut warnings = Vec::new();
        let current_tls = existing.map(|index| next.domains[index].tls.clone());
        if current_tls.as_ref() != Some(&domain.tls) {
            if !rights.certificate() {
                warnings.push(
                    "the backup's certificate setting is left out: it needs the certificates \
                     area with write access"
                        .to_string(),
                );
            } else if matches!(domain.tls, TlsCertConfig::Custom { .. })
                && !own_certificate_files(&domain.tls, &wanted)
            {
                // Another node's files, or another domain's pair (as in a copy), are not this
                // domain's certificate.
                domain.tls = current_tls.unwrap_or(TlsCertConfig::NoCertificate);
                warnings.push(
                    "the backup's certificate files are not this domain's upload on this node; \
                     the domain keeps its current certificate setting until you upload one"
                        .to_string(),
                );
            }
        }
        place_domain(&mut next, existing, domain, rights)?;
        restore(&mut next, &current);
        crate::config_check::validate_config(&next).map_err(Refusal::unprocessable)?;
        let restored = next
            .domains
            .iter()
            .find(|domain| domain.domain == wanted)
            .cloned()
            .ok_or_else(|| Refusal::internal("the restored domain went missing"))?;
        let report = DomainRestore {
            domain: wanted,
            copied_from,
            created: existing.is_none(),
            changes: config_changes(&current, &next),
            warnings,
        };
        Ok((restored, report))
    }

    pub(super) async fn preview_domain_restore(
        &self,
        name: &str,
        source: Bytes,
        rights: DomainRights,
    ) -> Result<DomainRestore, Refusal> {
        Ok(self.restored(name, source, rights).await?.1)
    }

    pub(super) async fn apply_domain_restore(
        &self,
        name: &str,
        source: Bytes,
        rights: DomainRights,
    ) -> Result<DomainRestore, Refusal> {
        let (restored, report) = self.restored(name, source, rights).await?;
        let note = format!("Restored {} from a backup", report.domain);
        // Checked again on the configuration it lands in, which may have changed since the
        // preview above was built.
        self.edit_config_noted(Some(note), move |config| {
            let index = find_domain_index(config, &restored.domain).ok();
            place_domain(config, index, restored, rights)
        })
        .await?;
        self.context.manager.request_sync();
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_domain_is_found_in_every_kind_of_backup() {
        let domain =
            json!({ "domain": "a.example.com", "mode": { "type": "static", "root_dir": "/srv" } });
        let export = json!({ FORMAT_KEY: 1, "domain": domain.clone() });
        let full = json!({ "domains": [{ "domain": "b.example.com" }, domain.clone()] });

        assert_eq!(
            pick_domain(export, "anything.example.com")
                .ok()
                .expect("export"),
            domain
        );
        assert_eq!(
            pick_domain(full.clone(), "A.example.com")
                .ok()
                .expect("full"),
            domain
        );
        assert_eq!(
            pick_domain(domain.clone(), "a.example.com")
                .ok()
                .expect("bare"),
            domain
        );
        assert!(pick_domain(full, "c.example.com").is_err());
        assert!(pick_domain(json!({ "x": 1 }), "a.example.com").is_err());
    }
}
