use ditchddos_l7::OperatingMode;
use ditchddos_l7::config::ConfigEngine;
use ditchddos_l7::config_check::check_config;
use ditchddos_l7::layout::DirectoryLayout;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/configs")
        .join(name)
}

fn write_pair(base: &Path, stem: &str, names: &[&str], issuer: Option<&Issuer<'_, &KeyPair>>) {
    let params = CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_string())
            .collect::<Vec<_>>(),
    )
    .expect("params");
    let key = KeyPair::generate().expect("key");
    let cert = match issuer {
        Some(issuer) => params.signed_by(&key, issuer),
        None => params.self_signed(&key),
    }
    .expect("certificate");
    fs::create_dir_all(base.join(stem).parent().expect("parent")).expect("directory");
    fs::write(base.join(format!("{stem}.pem")), cert.pem()).expect("certificate file");
    fs::write(base.join(format!("{stem}.key")), key.serialize_pem()).expect("key file");
}

/// The files the examples name, as the setup or an operator would put them in place.
fn base_dir_with_certificates() -> TempDir {
    let tmp = TempDir::new().expect("tempdir");
    let base = tmp.path();
    let mut ca_params = CertificateParams::new(Vec::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("key");
    let ca = ca_params.clone().self_signed(&ca_key).expect("ca");
    fs::create_dir_all(base.join("certs/cluster")).expect("directory");
    fs::write(base.join("certs/cluster/ca.pem"), ca.pem()).expect("ca file");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    write_pair(
        base,
        "certs/cluster/panel-client",
        &["ditchddos-panel"],
        Some(&issuer),
    );
    write_pair(
        base,
        "certs/cluster/worker-10.0.0.11",
        &["10.0.0.11"],
        Some(&issuer),
    );
    write_pair(
        base,
        "certs/custom/static.example.com",
        &["static.example.com"],
        None,
    );
    tmp
}

#[test]
fn every_example_configuration_passes_the_checks_of_its_role() {
    for (name, mode) in [
        ("single-node.json", OperatingMode::All),
        ("panel.json", OperatingMode::PanelOnly),
        ("worker.json", OperatingMode::WafOnly),
        ("behind-load-balancer.json", OperatingMode::All),
        ("feeds.json", OperatingMode::All),
        ("cache-rules.json", OperatingMode::All),
    ] {
        let config = ConfigEngine::read_file(&example(name)).expect(name);
        let role = config.role.expect("every example names its role");
        assert_eq!(OperatingMode::from(role.mode), mode, "{name}");

        let tmp = base_dir_with_certificates();
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("layout");
        check_config(&config, &layout, mode).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
}

#[test]
fn the_cluster_examples_fit_together() {
    let panel = ConfigEngine::read_file(&example("panel.json")).expect("panel");
    let worker = ConfigEngine::read_file(&example("worker.json")).expect("worker");

    assert_eq!(panel.cluster.api_key, worker.cluster.api_key);
    assert!(
        panel
            .cluster
            .worker_nodes
            .contains(&"https://10.0.0.11:9443".to_string())
    );
    assert!(worker.cluster.api_bind.ends_with(":9443"));
    assert!(
        worker.domains.is_empty(),
        "workers get domains from the panel"
    );
}

#[test]
fn legacy_cache_translation_round_trips_existing_example_configurations() {
    for name in [
        "single-node.json",
        "panel.json",
        "behind-load-balancer.json",
    ] {
        let config = ConfigEngine::read_file(&example(name)).expect(name);
        let serialized = serde_json::to_string_pretty(&config).expect("serialize");
        let reparsed: ditchddos_l7::config::DitchConfig =
            serde_json::from_str(&serialized).expect("reparse");
        assert_eq!(config, reparsed, "{name} round-trip");
        for domain in &config.domains {
            assert!(domain.optimization.cache.rules.is_none());
            let rules = domain.optimization.cache_rules();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].id, ditchddos_l7::config::LEGACY_RULE_ID);
            assert_eq!(
                rules[0].when.extensions,
                domain.optimization.cached_extensions
            );
        }
    }
}

fn example_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(example(""))
        .expect("examples")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files
}

#[test]
fn every_example_and_every_written_config_has_only_known_keys() {
    use ditchddos_l7::config::{DitchConfig, parse_reporting_unknown};
    let mut written = vec![serde_json::to_vec(&DitchConfig::default()).expect("json")];
    for path in example_files() {
        let (config, unknown): (DitchConfig, _) =
            parse_reporting_unknown(&fs::read(&path).expect("read")).expect("parse");
        assert!(unknown.is_empty(), "{}: {unknown:?}", path.display());
        written.push(serde_json::to_vec(&config).expect("json"));
    }
    // What the node writes back, and what the panel shows, must read back without loss.
    for bytes in written {
        let (_, unknown): (DitchConfig, _) = parse_reporting_unknown(&bytes).expect("parse");
        assert!(unknown.is_empty(), "{unknown:?}");
    }
}

#[test]
fn check_config_names_every_unknown_key_and_fails_unless_allowed() {
    let tmp = TempDir::new().expect("tempdir");
    fs::write(
        tmp.path().join("config.json"),
        r#"{
            "listenerz": {},
            "wafx": 1,
            "domains": [{
                "domain": "a.example",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:9" },
                "limits": { "read_timout_ms": 5 },
                "under_attack": { "auto": true }
            }]
        }"#,
    )
    .expect("write");
    let run = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_ditchddos"))
            .args(["--all", "--base-dir"])
            .arg(tmp.path())
            .arg("check-config")
            .args(extra)
            .output()
            .expect("run check-config")
    };

    let refused = run(&[]);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    for key in [
        "`listenerz`",
        "`wafx`",
        "`domains.0.limits.read_timout_ms`",
        "`domains.0.under_attack`",
    ] {
        assert!(stderr.contains(key), "{key} missing from: {stderr}");
    }

    let allowed = run(&["--allow-unknown"]);
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}
