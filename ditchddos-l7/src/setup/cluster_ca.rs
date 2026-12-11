use crate::cluster::files::atomic_write_private;
use crate::config::ClusterTlsConfig;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::path::{Path, PathBuf};

pub(crate) const CLUSTER_DIR: &str = "certs/cluster";
/// A node serves the cluster API to a source that pushes, and dials a source it fetches from.
const NODE_USAGES: &[ExtendedKeyUsagePurpose] = &[
    ExtendedKeyUsagePurpose::ServerAuth,
    ExtendedKeyUsagePurpose::ClientAuth,
];
/// This node's certificate for the port nodes that fetch connect to, `source-<address>.pem`.
const SOURCE_STEM: &str = "source-";
const CA_VALID_DAYS: i64 = 3650;
/// A year, renewed by the panel from [`RENEW_BEFORE_SECS`] before the end.
const LEAF_VALID_DAYS: i64 = 365;
/// The panel renews a node's certificate, and its own client certificate, this long before
/// either expires.
pub(crate) const RENEW_BEFORE_SECS: u64 = 60 * 24 * 60 * 60;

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

/// What a worker finds after `ca.pem` and its own `worker-<host>` pair were copied from the panel,
/// with `ca_path` set so that only the panel's client certificate opens the API. `None` unless
/// exactly one pair is there.
pub(crate) fn copied_worker_files(base: &Path) -> Option<ClusterTlsConfig> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let ca = dir.join("ca.pem");
    if !base.join(&ca).is_file() {
        return None;
    }
    let mut pairs = std::fs::read_dir(base.join(&dir))
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| {
            let stem = name
                .strip_prefix("worker-")?
                .strip_suffix(".pem")?
                .to_owned();
            let key = dir.join(format!("worker-{stem}.key"));
            base.join(&key).is_file().then(|| (dir.join(&name), key))
        });
    let (cert_path, key_path) = pairs.next()?;
    if pairs.next().is_some() {
        return None;
    }
    Some(ClusterTlsConfig {
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        ca_path: Some(ca),
    })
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

const CA_CERT: &str = "ca.pem";
const CA_KEY: &str = "ca.key";
const PANEL_STEM: &str = "panel-client";

fn read(base: &Path, relative: &Path) -> Option<String> {
    std::fs::read_to_string(base.join(relative)).ok()
}

/// Whether `tls` is the pair and CA that [`ensure_managed`] keeps, so that the panel can issue
/// certificates for more nodes.
pub(crate) fn is_managed(tls: &ClusterTlsConfig, base: &Path) -> bool {
    let dir = PathBuf::from(CLUSTER_DIR);
    tls.ca_path.as_deref() == Some(dir.join(CA_CERT).as_path())
        && tls.cert_path.as_deref() == Some(dir.join(format!("{PANEL_STEM}.pem")).as_path())
        && tls.key_path.as_deref() == Some(dir.join(format!("{PANEL_STEM}.key")).as_path())
        && base.join(&dir).join(CA_KEY).is_file()
}

const NEXT_CERT: &str = "ca-next.pem";
const NEXT_KEY: &str = "ca-next.key";

fn load_issuer(base: &Path) -> Result<Option<(String, Issuer<'static, KeyPair>)>, String> {
    load_issuer_from(base, CA_CERT, CA_KEY)
}

fn load_issuer_from(
    base: &Path,
    cert: &str,
    key: &str,
) -> Result<Option<(String, Issuer<'static, KeyPair>)>, String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let (Some(ca_pem), Some(key_pem)) = (read(base, &dir.join(cert)), read(base, &dir.join(key)))
    else {
        return Ok(None);
    };
    let key_pair = KeyPair::from_pem(&key_pem).map_err(|err| format!("{key}: {err}"))?;
    let issuer =
        Issuer::from_ca_cert_pem(&ca_pem, key_pair).map_err(|err| format!("{cert}: {err}"))?;
    Ok(Some((ca_pem, issuer)))
}

fn leaf(
    issuer: &Issuer<'_, KeyPair>,
    common_name: &str,
    names: Vec<String>,
    usages: &[ExtendedKeyUsagePurpose],
) -> Result<(String, String), String> {
    let mut params = CertificateParams::new(names).map_err(|err| err.to_string())?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.extended_key_usages = usages.to_vec();
    validity(&mut params, LEAF_VALID_DAYS);
    let key = KeyPair::generate().map_err(|err| err.to_string())?;
    let cert = params
        .signed_by(&key, issuer)
        .map_err(|err| err.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The cluster CA under `certs/cluster/` and this node's client pair, made where missing. Returns
/// the settings for `cluster.tls` on this node.
pub(crate) fn ensure_managed(base: &Path) -> Result<ClusterTlsConfig, String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let client = (
        dir.join(format!("{PANEL_STEM}.pem")),
        dir.join(format!("{PANEL_STEM}.key")),
    );
    let managed = ClusterTlsConfig {
        cert_path: Some(client.0.clone()),
        key_path: Some(client.1.clone()),
        ca_path: Some(dir.join(CA_CERT)),
    };
    let issuer = match load_issuer(base)? {
        Some((_, issuer)) => issuer,
        None => {
            generate(base, &[])?;
            return Ok(managed);
        }
    };
    if !base.join(&client.0).is_file() || !base.join(&client.1).is_file() {
        let (cert, key) = leaf(
            &issuer,
            "DitchDDoS panel-client",
            vec!["ditchddos-panel".to_string()],
            &[ExtendedKeyUsagePurpose::ClientAuth],
        )?;
        write(base, &client.0, &cert)?;
        write(base, &client.1, &key)?;
    }
    Ok(managed)
}

/// Issues the panel's client certificate again when it ends within [`RENEW_BEFORE_SECS`].
/// Returns whether it did; `Ok(false)` for a panel whose cluster TLS this module does not keep.
pub(crate) fn renew_panel_client(
    tls: &ClusterTlsConfig,
    base: &Path,
    now_unix: u64,
) -> Result<bool, String> {
    if !is_managed(tls, base) {
        return Ok(false);
    }
    let dir = PathBuf::from(CLUSTER_DIR);
    let cert_path = dir.join(format!("{PANEL_STEM}.pem"));
    let expires = std::fs::read(base.join(&cert_path))
        .ok()
        .and_then(|pem| crate::cluster::tls_expires_unix(&pem));
    if expires.is_some_and(|expires| expires > now_unix + RENEW_BEFORE_SECS) {
        return Ok(false);
    }
    let (_, issuer) = load_issuer(base)?.ok_or_else(|| "the cluster CA is gone".to_string())?;
    let (cert, key) = leaf(
        &issuer,
        "DitchDDoS panel-client",
        vec!["ditchddos-panel".to_string()],
        &[ExtendedKeyUsagePurpose::ClientAuth],
    )?;
    write(base, &dir.join(format!("{PANEL_STEM}.key")), &key)?;
    write(base, &cert_path, &cert)?;
    Ok(true)
}

/// A CA certificate and its key, valid for [`CA_VALID_DAYS`].
fn new_ca() -> Result<(String, String), String> {
    let mut params = CertificateParams::new(Vec::new()).map_err(|err| err.to_string())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "DitchDDoS cluster CA");
    validity(&mut params, CA_VALID_DAYS);
    let key = KeyPair::generate().map_err(|err| err.to_string())?;
    let cert = params.self_signed(&key).map_err(|err| err.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The CA a rotation moves to, next to the one in use. While it is there, this panel trusts node
/// certificates from either.
pub(crate) fn begin_ca_rotation(base: &Path) -> Result<(), String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let (cert, key) = new_ca()?;
    write(base, &dir.join(NEXT_KEY), &key)?;
    write(base, &dir.join(NEXT_CERT), &cert)
}

pub(crate) fn abort_ca_rotation(base: &Path) {
    let dir = base.join(CLUSTER_DIR);
    for name in [NEXT_CERT, NEXT_KEY] {
        let _ = std::fs::remove_file(dir.join(name));
    }
}

/// The PEM of the CA in use, or of the one a rotation moves to.
pub(crate) fn ca_pem(base: &Path, next: bool) -> Option<String> {
    read(
        base,
        &PathBuf::from(CLUSTER_DIR).join(if next { NEXT_CERT } else { CA_CERT }),
    )
}

/// [`issue_node`] from the CA a rotation moves to.
pub(crate) fn issue_node_next(base: &Path, host: &str) -> Result<NodePair, String> {
    let (ca_pem, issuer) = load_issuer_from(base, NEXT_CERT, NEXT_KEY)?
        .ok_or_else(|| "no CA rotation is under way".to_string())?;
    let (cert_pem, key_pem) = leaf(
        &issuer,
        &format!("DitchDDoS worker-{}", file_stem(host)),
        vec![host.to_string()],
        NODE_USAGES,
    )?;
    Ok(NodePair {
        ca_pem,
        cert_pem,
        key_pem,
    })
}

/// Makes the new CA the one in use, with a client certificate of this panel from it.
pub(crate) fn finish_ca_rotation(base: &Path) -> Result<(), String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let (_, issuer) = load_issuer_from(base, NEXT_CERT, NEXT_KEY)?
        .ok_or_else(|| "no CA rotation is under way".to_string())?;
    let (cert, key) = leaf(
        &issuer,
        "DitchDDoS panel-client",
        vec!["ditchddos-panel".to_string()],
        &[ExtendedKeyUsagePurpose::ClientAuth],
    )?;
    write(base, &dir.join(format!("{PANEL_STEM}.key")), &key)?;
    write(base, &dir.join(format!("{PANEL_STEM}.pem")), &cert)?;
    let rename = |from: &str, to: &str| {
        std::fs::rename(base.join(&dir).join(from), base.join(&dir).join(to))
            .map_err(|err| format!("cannot move `{from}` to `{to}`: {err}"))
    };
    rename(NEXT_KEY, CA_KEY)?;
    rename(NEXT_CERT, CA_CERT)?;
    // Issued again from the new CA on the next sync round.
    if let Ok(entries) = std::fs::read_dir(base.join(&dir)) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(SOURCE_STEM) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

/// Where this node's certificate for nodes that fetch lives: the certificate, its key and the
/// CA their certificates come from, under `base`. Issues it when missing or within
/// [`RENEW_BEFORE_SECS`] of its end.
pub(crate) fn ensure_source_pair(
    base: &Path,
    address: &str,
    now_unix: u64,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let dir = PathBuf::from(CLUSTER_DIR);
    let stem = format!("{SOURCE_STEM}{}", file_stem(address));
    let (cert_path, key_path) = (
        dir.join(format!("{stem}.pem")),
        dir.join(format!("{stem}.key")),
    );
    let expires = std::fs::read(base.join(&cert_path))
        .ok()
        .and_then(|pem| crate::cluster::tls_expires_unix(&pem));
    let fresh = expires.is_some_and(|expires| expires > now_unix + RENEW_BEFORE_SECS)
        && base.join(&key_path).is_file();
    if !fresh {
        let (_, issuer) =
            load_issuer(base)?.ok_or_else(|| "the cluster CA has not been made yet".to_string())?;
        let (cert, key) = leaf(
            &issuer,
            &format!("DitchDDoS {stem}"),
            vec![address.to_string()],
            &[ExtendedKeyUsagePurpose::ServerAuth],
        )?;
        write(base, &key_path, &key)?;
        write(base, &cert_path, &cert)?;
    }
    Ok((
        base.join(cert_path),
        base.join(key_path),
        base.join(dir.join(CA_CERT)),
    ))
}

/// What a joining node needs, in memory only: its key never rests on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodePair {
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// A server certificate for `host`, signed by the CA that [`ensure_managed`] keeps.
pub(crate) fn issue_node(base: &Path, host: &str) -> Result<NodePair, String> {
    let (ca_pem, issuer) =
        load_issuer(base)?.ok_or_else(|| "the cluster CA has not been made yet".to_string())?;
    let (cert_pem, key_pem) = leaf(
        &issuer,
        &format!("DitchDDoS worker-{}", file_stem(host)),
        vec![host.to_string()],
        NODE_USAGES,
    )?;
    Ok(NodePair {
        ca_pem,
        cert_pem,
        key_pem,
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
    fn a_worker_finds_its_copied_pair_only_when_it_is_the_only_one() {
        let panel = TempDir::new().expect("panel");
        generate(
            panel.path(),
            &["10.0.0.2".to_string(), "10.0.0.3".to_string()],
        )
        .expect("generate");
        let worker = TempDir::new().expect("worker");
        let copy = |name: &str| {
            let relative = PathBuf::from(CLUSTER_DIR).join(name);
            std::fs::create_dir_all(worker.path().join(CLUSTER_DIR)).expect("dir");
            std::fs::copy(panel.path().join(&relative), worker.path().join(&relative))
                .expect("copy");
        };

        assert_eq!(copied_worker_files(worker.path()), None);
        copy("worker-10.0.0.2.pem");
        copy("worker-10.0.0.2.key");
        assert_eq!(copied_worker_files(worker.path()), None, "no CA yet");
        copy("ca.pem");
        let found = copied_worker_files(worker.path()).expect("found");
        assert_eq!(
            found.cert_path,
            Some(PathBuf::from(CLUSTER_DIR).join("worker-10.0.0.2.pem"))
        );
        assert_eq!(
            found.ca_path,
            Some(PathBuf::from(CLUSTER_DIR).join("ca.pem"))
        );

        copy("worker-10.0.0.3.pem");
        copy("worker-10.0.0.3.key");
        assert_eq!(
            copied_worker_files(worker.path()),
            None,
            "which one is ambiguous"
        );
    }

    #[test]
    fn the_managed_ca_issues_nodes_that_the_panel_trusts() {
        let tmp = TempDir::new().expect("tempdir");
        let tls = ensure_managed(tmp.path()).expect("made");
        assert!(is_managed(&tls, tmp.path()));
        let ca = std::fs::read(tmp.path().join(CLUSTER_DIR).join(CA_CERT)).expect("ca");
        assert_eq!(ensure_managed(tmp.path()).expect("kept"), tls);
        assert_eq!(
            std::fs::read(tmp.path().join(CLUSTER_DIR).join(CA_CERT)).expect("ca"),
            ca,
            "the CA stays"
        );

        let pair = issue_node(tmp.path(), "10.0.0.2").expect("issued");
        assert_eq!(pair.ca_pem.as_bytes(), ca.as_slice());
        let node = TempDir::new().expect("node");
        let dir = node.path().join(CLUSTER_DIR);
        std::fs::create_dir_all(&dir).expect("dir");
        for (name, pem) in [
            ("ca.pem", &pair.ca_pem),
            ("n.pem", &pair.cert_pem),
            ("n.key", &pair.key_pem),
        ] {
            std::fs::write(dir.join(name), pem).expect("write");
        }
        let mut worker = DitchConfig::default();
        worker.cluster.api_bind = "0.0.0.0:9443".to_string();
        worker.cluster.tls = Some(ClusterTlsConfig {
            cert_path: Some(PathBuf::from(CLUSTER_DIR).join("n.pem")),
            key_path: Some(PathBuf::from(CLUSTER_DIR).join("n.key")),
            ca_path: Some(PathBuf::from(CLUSTER_DIR).join("ca.pem")),
        });
        check_cluster_config(&worker, node.path(), OperatingMode::WafOnly).expect("worker side");

        let custom = ClusterTlsConfig {
            ca_path: Some("mine/ca.pem".into()),
            ..tls
        };
        assert!(!is_managed(&custom, tmp.path()));
    }

    #[test]
    fn worker_names_cannot_climb_out_of_the_directory() {
        assert_eq!(file_stem("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(file_stem("[2001:db8::1]"), "_2001_db8__1_");
    }
}
