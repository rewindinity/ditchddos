use crate::cluster::files::atomic_write_private;
use crate::config::ClusterTlsConfig;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::path::{Path, PathBuf};

pub(crate) const CLUSTER_DIR: &str = "certs/cluster";
const CA_VALID_DAYS: i64 = 3650;
const LEAF_VALID_DAYS: i64 = 825;

/// The files written, relative to the base directory, and the panel's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterFiles {
    pub written: Vec<PathBuf>,
    pub this_node: ClusterTlsConfig,
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(days);
}

fn write(base: &Path, relative: &Path, pem: &str) -> Result<(), String> {
    atomic_write_private(&base.join(relative), pem.as_bytes())
        .map_err(|err| format!("cannot write `{}`: {err}", relative.display()))
}

/// A file name for a worker's host that cannot leave the cluster directory.
fn file_stem(host: &str) -> String {
    host.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_start_matches('.')
        .to_string()
}

/// A CA, a client certificate for the panel, and one server certificate per worker host. The
/// CA key stays under `certs/cluster/`, so that more workers can be issued later; a worker needs
/// `ca.pem` and its own pair only.
pub(crate) fn generate(base: &Path, worker_hosts: &[String]) -> Result<ClusterFiles, String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let mut ca_params = CertificateParams::new(Vec::new()).map_err(|err| err.to_string())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "DitchDDoS cluster CA");
    validity(&mut ca_params, CA_VALID_DAYS);
    let ca_key = KeyPair::generate().map_err(|err| err.to_string())?;
    let ca_pem = ca_params
        .clone()
        .self_signed(&ca_key)
        .map_err(|err| err.to_string())?
        .pem();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut written = Vec::new();
    for (name, pem) in [("ca.pem", ca_pem), ("ca.key", ca_key.serialize_pem())] {
        write(base, &dir.join(name), &pem)?;
        written.push(dir.join(name));
    }

    let mut issue = |stem: &str,
                     names: Vec<String>,
                     usage: ExtendedKeyUsagePurpose|
     -> Result<(PathBuf, PathBuf), String> {
        let mut params = CertificateParams::new(names).map_err(|err| err.to_string())?;
        params
            .distinguished_name
            .push(DnType::CommonName, format!("DitchDDoS {stem}"));
        params.extended_key_usages = vec![usage];
        validity(&mut params, LEAF_VALID_DAYS);
        let key = KeyPair::generate().map_err(|err| err.to_string())?;
        let cert = params
            .signed_by(&key, &issuer)
            .map_err(|err| err.to_string())?;
        let (cert_path, key_path) = (
            dir.join(format!("{stem}.pem")),
            dir.join(format!("{stem}.key")),
        );
        write(base, &cert_path, &cert.pem())?;
        write(base, &key_path, &key.serialize_pem())?;
        written.push(cert_path.clone());
        written.push(key_path.clone());
        Ok((cert_path, key_path))
    };

    let client = issue(
        "panel-client",
        vec!["ditchddos-panel".to_string()],
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    for host in worker_hosts {
        issue(
            &format!("worker-{}", file_stem(host)),
            vec![host.clone()],
            ExtendedKeyUsagePurpose::ServerAuth,
        )?;
    }

    let (cert, key) = client;
    Ok(ClusterFiles {
        written,
        this_node: ClusterTlsConfig {
            cert_path: Some(cert),
            key_path: Some(key),
            ca_path: Some(dir.join("ca.pem")),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::OperatingMode;
    use crate::cluster::check_cluster_config;
    use crate::config::DitchConfig;
    use tempfile::TempDir;

    #[test]
    fn the_panel_and_a_worker_load_what_was_generated() {
        let tmp = TempDir::new().expect("tempdir");
        let files = generate(
            tmp.path(),
            &["10.0.0.2".to_string(), "edge.example.com".to_string()],
        )
        .expect("generate");
        assert!(
            files
                .written
                .iter()
                .all(|path| tmp.path().join(path).is_file())
        );
        assert!(
            tmp.path()
                .join(CLUSTER_DIR)
                .join("worker-edge.example.com.pem")
                .is_file()
        );

        let mut panel = DitchConfig::default();
        panel.cluster.api_key = Some("k".repeat(32));
        panel.cluster.worker_nodes = vec!["https://10.0.0.2:9443".to_string()];
        panel.cluster.tls = Some(files.this_node.clone());
        check_cluster_config(&panel, tmp.path(), OperatingMode::PanelOnly).expect("panel side");

        let mut worker = DitchConfig::default();
        worker.cluster.api_bind = "0.0.0.0:9443".to_string();
        worker.cluster.tls = Some(ClusterTlsConfig {
            cert_path: Some(PathBuf::from(CLUSTER_DIR).join("worker-10.0.0.2.pem")),
            key_path: Some(PathBuf::from(CLUSTER_DIR).join("worker-10.0.0.2.key")),
            ca_path: files.this_node.ca_path.clone(),
        });
        check_cluster_config(&worker, tmp.path(), OperatingMode::WafOnly).expect("worker side");
    }

    #[test]
    fn worker_names_cannot_climb_out_of_the_directory() {
        assert_eq!(file_stem("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(file_stem("[2001:db8::1]"), "_2001_db8__1_");
    }
}
