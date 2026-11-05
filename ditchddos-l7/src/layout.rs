use crate::error_pages::seed_template;
use http::StatusCode;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{debug, info};

pub const DEFAULT_BPF_PIN_DIR: &str = "/sys/fs/bpf/ditchddos";

pub const EXPECTED_BPF_MAPS: &[&str] = &[
    "xdp_banlist_v4",
    "xdp_banlist_v6",
    "xdp_cidr_v4",
    "xdp_cidr_v6",
    "xdp_presets_config",
    "xdp_stats",
    "xdp_limits",
    "xdp_amp_ports",
];

#[derive(Debug, Error)]
pub enum LayoutError {
    #[error("failed to create directory `{path}`: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write default template `{path}`: {source}")]
    WriteTemplate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "active XDP is required (pass `--no-xdp` to run L7-only), but eBPF pin directory `{pin_dir}` is missing or inaccessible"
    )]
    MissingBpfPinDir { pin_dir: PathBuf },

    #[error(
        "active XDP is required (pass `--no-xdp` to run L7-only), but pinned eBPF map `{map_path}` was not found"
    )]
    MissingBpfMap { map_path: PathBuf },
}

pub const BANS_FILE: &str = "bans.json";

/// Manages the `/etc/ditchddos` disk directory hierarchy for config, ipsets, certs, templates, and XDP objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLayout {
    base_dir: PathBuf,
    config_file: PathBuf,
    ipsets_dir: PathBuf,
    ipsets_geoip_dir: PathBuf,
    ipsets_malicious_dir: PathBuf,
    ipsets_uptime_dir: PathBuf,
    ipsets_proxies_dir: PathBuf,
    certs_dir: PathBuf,
    certs_acme_dir: PathBuf,
    certs_custom_dir: PathBuf,
    templates_dir: PathBuf,
    templates_errors_dir: PathBuf,
    xdp_dir: PathBuf,
    xdp_kern_obj: PathBuf,
    state_dir: PathBuf,
}

impl DirectoryLayout {
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        let config_file = base_dir.join("config.json");
        Self::with_config_path(base_dir, config_file)
    }

    #[must_use]
    pub fn with_config_path(base_dir: impl Into<PathBuf>, config_file: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        let config_file = config_file.into();

        let ipsets_dir = base_dir.join("ipsets");
        let ipsets_geoip_dir = ipsets_dir.join("geoip");
        let ipsets_malicious_dir = ipsets_dir.join("malicious");
        let ipsets_uptime_dir = ipsets_dir.join("uptime");
        let ipsets_proxies_dir = ipsets_dir.join("proxies");

        let certs_dir = base_dir.join("certs");
        let certs_acme_dir = certs_dir.join("acme");
        let certs_custom_dir = certs_dir.join("custom");

        let templates_dir = base_dir.join("templates");
        let templates_errors_dir = templates_dir.join("errors");

        let xdp_dir = base_dir.join("xdp");
        let xdp_kern_obj = xdp_dir.join("ditchddos_kern.o");
        let state_dir = base_dir.join("state");

        Self {
            base_dir,
            config_file,
            ipsets_dir,
            ipsets_geoip_dir,
            ipsets_malicious_dir,
            ipsets_uptime_dir,
            ipsets_proxies_dir,
            certs_dir,
            certs_acme_dir,
            certs_custom_dir,
            templates_dir,
            templates_errors_dir,
            xdp_dir,
            xdp_kern_obj,
            state_dir,
        }
    }

    /// Creates all required working directories and default error page templates if missing.
    pub fn ensure_directories(&self) -> Result<(), LayoutError> {
        let dirs = [
            &self.base_dir,
            &self.ipsets_dir,
            &self.ipsets_geoip_dir,
            &self.ipsets_malicious_dir,
            &self.ipsets_uptime_dir,
            &self.ipsets_proxies_dir,
            &self.certs_dir,
            &self.certs_acme_dir,
            &self.certs_custom_dir,
            &self.templates_dir,
            &self.templates_errors_dir,
            &self.xdp_dir,
            &self.state_dir,
        ];

        for dir in dirs {
            if !dir.exists() {
                debug!(path = %dir.display(), "Creating DitchDDoS working directory");
                fs::create_dir_all(dir).map_err(|source| LayoutError::CreateDir {
                    path: dir.clone(),
                    source,
                })?;
            }
        }

        // Ban notes and snapshots name addresses and say why, which is nobody else's business.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.state_dir, fs::Permissions::from_mode(0o700)).map_err(
                |source| LayoutError::CreateDir {
                    path: self.state_dir.clone(),
                    source,
                },
            )?;
        }

        if let Some(parent) = self.config_file.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent).map_err(|source| LayoutError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        self.ensure_default_error_templates()?;
        info!(base_dir = %self.base_dir.display(), "Verified DitchDDoS directory layout");
        Ok(())
    }

    /// Starting points for `custom_html`; `default_template` needs no files.
    fn ensure_default_error_templates(&self) -> Result<(), LayoutError> {
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            let path = self
                .templates_errors_dir
                .join(format!("{}.html", status.as_str()));
            if !path.exists() {
                fs::write(&path, seed_template(status))
                    .map_err(|source| LayoutError::WriteTemplate { path, source })?;
            }
        }

        Ok(())
    }

    /// Verifies that all expected eBPF maps are pinned under `pin_dir`.
    pub fn verify_xdp_environment(&self, pin_dir: &Path) -> Result<(), LayoutError> {
        if !pin_dir.is_dir() {
            return Err(LayoutError::MissingBpfPinDir {
                pin_dir: pin_dir.to_path_buf(),
            });
        }

        for map_name in EXPECTED_BPF_MAPS {
            let map_path = pin_dir.join(map_name);
            if !map_path.exists() {
                return Err(LayoutError::MissingBpfMap { map_path });
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    #[must_use]
    pub fn config_file(&self) -> &Path {
        &self.config_file
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    #[must_use]
    pub fn bans_file(&self) -> PathBuf {
        self.state_dir.join(BANS_FILE)
    }

    /// The `0700` state directory is what keeps it to the account running DitchDDoS.
    #[must_use]
    pub fn control_socket(&self) -> PathBuf {
        self.state_dir.join("control.sock")
    }

    #[must_use]
    pub fn ban_snapshot_file(&self) -> PathBuf {
        self.state_dir.join("ban-snapshot.json")
    }

    #[must_use]
    pub fn ipsets_dir(&self) -> &Path {
        &self.ipsets_dir
    }

    #[must_use]
    pub fn ipsets_geoip_dir(&self) -> &Path {
        &self.ipsets_geoip_dir
    }

    #[must_use]
    pub fn ipsets_malicious_dir(&self) -> &Path {
        &self.ipsets_malicious_dir
    }

    #[must_use]
    pub fn ipsets_uptime_dir(&self) -> &Path {
        &self.ipsets_uptime_dir
    }

    /// Ranges of the proxies and load balancers `listeners.trusted_proxies` may name.
    #[must_use]
    pub fn ipsets_proxies_dir(&self) -> &Path {
        &self.ipsets_proxies_dir
    }

    #[must_use]
    pub fn certs_dir(&self) -> &Path {
        &self.certs_dir
    }

    #[must_use]
    pub fn certs_acme_dir(&self) -> &Path {
        &self.certs_acme_dir
    }

    #[must_use]
    pub fn certs_custom_dir(&self) -> &Path {
        &self.certs_custom_dir
    }

    #[must_use]
    pub fn templates_dir(&self) -> &Path {
        &self.templates_dir
    }

    #[must_use]
    pub fn templates_errors_dir(&self) -> &Path {
        &self.templates_errors_dir
    }

    #[must_use]
    pub fn xdp_dir(&self) -> &Path {
        &self.xdp_dir
    }

    #[must_use]
    pub fn xdp_kern_obj(&self) -> &Path {
        &self.xdp_kern_obj
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn creates_full_directory_structure_and_error_templates() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout
            .ensure_directories()
            .expect("ensure_directories succeeds");

        assert!(layout.ipsets_geoip_dir().is_dir());
        assert!(layout.ipsets_malicious_dir().is_dir());
        assert!(layout.ipsets_uptime_dir().is_dir());
        assert!(layout.certs_acme_dir().is_dir());
        assert!(layout.certs_custom_dir().is_dir());
        assert!(layout.templates_errors_dir().is_dir());
        assert!(layout.xdp_dir().is_dir());
        assert_eq!(
            layout.xdp_kern_obj(),
            tmp.path().join("xdp").join("ditchddos_kern.o")
        );

        assert!(layout.templates_errors_dir().join("403.html").is_file());
        assert!(layout.templates_errors_dir().join("429.html").is_file());
        assert!(layout.templates_errors_dir().join("502.html").is_file());

        let forbidden = fs::read_to_string(layout.templates_errors_dir().join("403.html"))
            .expect("read template");
        assert!(forbidden.contains("403 Forbidden"));
        assert!(forbidden.contains("{{ray_id}}"));
        assert!(forbidden.contains("{{client_ip}}"));
    }

    #[test]
    fn existing_error_templates_are_left_alone() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("first run");
        let edited = layout.templates_errors_dir().join("403.html");
        fs::write(&edited, "operator page").expect("edit template");

        layout.ensure_directories().expect("second run");

        assert_eq!(
            fs::read_to_string(&edited).expect("read template"),
            "operator page"
        );
    }

    #[test]
    fn xdp_verification_checks_pinned_maps() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        let bpf_dir = tmp.path().join("bpf_pin");

        let err = layout.verify_xdp_environment(&bpf_dir).unwrap_err();
        assert!(matches!(err, LayoutError::MissingBpfPinDir { .. }));

        fs::create_dir_all(&bpf_dir).expect("create bpf_dir");
        let err = layout.verify_xdp_environment(&bpf_dir).unwrap_err();
        assert!(matches!(err, LayoutError::MissingBpfMap { .. }));

        for map_name in EXPECTED_BPF_MAPS {
            fs::write(bpf_dir.join(map_name), b"").expect("create dummy map file");
        }
        layout
            .verify_xdp_environment(&bpf_dir)
            .expect("all maps present");
    }
}
