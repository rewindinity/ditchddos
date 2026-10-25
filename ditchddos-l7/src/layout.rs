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

/// Manages the `/etc/ditchddos` disk directory hierarchy for config, ipsets, certs, templates, and XDP objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLayout {
    base_dir: PathBuf,
    config_file: PathBuf,
    ipsets_dir: PathBuf,
    ipsets_geoip_dir: PathBuf,
    ipsets_malicious_dir: PathBuf,
    ipsets_uptime_dir: PathBuf,
    certs_dir: PathBuf,
    certs_acme_dir: PathBuf,
    certs_custom_dir: PathBuf,
    templates_dir: PathBuf,
    templates_errors_dir: PathBuf,
    xdp_dir: PathBuf,
    xdp_kern_obj: PathBuf,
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

        let certs_dir = base_dir.join("certs");
        let certs_acme_dir = certs_dir.join("acme");
        let certs_custom_dir = certs_dir.join("custom");

        let templates_dir = base_dir.join("templates");
        let templates_errors_dir = templates_dir.join("errors");

        let xdp_dir = base_dir.join("xdp");
        let xdp_kern_obj = xdp_dir.join("ditchddos_kern.o");

        Self {
            base_dir,
            config_file,
            ipsets_dir,
            ipsets_geoip_dir,
            ipsets_malicious_dir,
            ipsets_uptime_dir,
            certs_dir,
            certs_acme_dir,
            certs_custom_dir,
            templates_dir,
            templates_errors_dir,
            xdp_dir,
            xdp_kern_obj,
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
            &self.certs_dir,
            &self.certs_acme_dir,
            &self.certs_custom_dir,
            &self.templates_dir,
            &self.templates_errors_dir,
            &self.xdp_dir,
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

    fn ensure_default_error_templates(&self) -> Result<(), LayoutError> {
        let defaults: [(&str, u16, &str, &str); 3] = [
            (
                "403.html",
                403,
                "403 Forbidden",
                "Access to this resource has been denied by DitchDDoS WAF.",
            ),
            (
                "429.html",
                429,
                "429 Too Many Requests",
                "You have sent too many requests in a given amount of time.",
            ),
            (
                "502.html",
                502,
                "502 Bad Gateway",
                "The upstream origin server is currently unreachable.",
            ),
        ];

        for (filename, code, title, message) in defaults {
            let path = self.templates_errors_dir.join(filename);
            if !path.exists() {
                let html = render_default_error_template(code, title, message);
                fs::write(&path, html)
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

fn render_default_error_template(code: u16, title: &str, description: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title} | DitchDDoS</title>
    <style>
        body {{ background: #0b0e14; color: #e2e8f0; font-family: system-ui, -apple-system, sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
        .card {{ background: #131722; border: 1px solid #1e293b; border-radius: 12px; padding: 2.5rem; max-width: 480px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
        .code {{ font-size: 3.5rem; font-weight: 800; color: #ef4444; margin: 0; }}
        h1 {{ font-size: 1.25rem; margin: 0.5rem 0 1rem; }}
        p {{ color: #94a3b8; font-size: 0.95rem; line-height: 1.5; }}
        .meta {{ margin-top: 1.5rem; padding-top: 1rem; border-top: 1px solid #1e293b; font-family: monospace; font-size: 0.8rem; color: #64748b; }}
    </style>
</head>
<body>
    <div class="card">
        <div class="code">{code}</div>
        <h1>{title}</h1>
        <p>{description}</p>
        <div class="meta">Ray ID: {{{{ray_id}}}} &bull; Client IP: {{{{client_ip}}}}</div>
    </div>
</body>
</html>
"#
    )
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
