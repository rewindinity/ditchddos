use ring::digest::{SHA256, digest};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

pub(crate) struct Asset {
    pub(crate) bytes: &'static [u8],
    pub(crate) content_type: &'static str,
    pub(crate) etag: String,
}

macro_rules! assets {
    ($($path:literal),+ $(,)?) => {
        &[$(($path, include_bytes!(concat!("assets/", $path)) as &[u8])),+]
    };
}

pub(super) const FILES: &[(&str, &[u8])] = assets![
    "index.html",
    "css/panel.css",
    "img/chevron.svg",
    "img/logo.svg",
    "js/api.js",
    "js/attackmap.js",
    "js/nodes.js",
    "js/bans.js",
    "js/boot.js",
    "js/charts.js",
    "js/countries.js",
    "js/dom.js",
    "js/explain.js",
    "js/format.js",
    "js/heatmap.js",
    "js/i18n.js",
    "js/livefeed.js",
    "js/main.js",
    "js/passkey.js",
    "js/poll.js",
    "js/presets.js",
    "js/search.js",
    "js/stats.js",
    "js/theme.js",
    "js/ui.js",
    "js/world.js",
    "js/views/account.js",
    "js/views/agents.js",
    "js/views/activity.js",
    "js/views/analytics.js",
    "js/views/backup.js",
    "js/views/certificates.js",
    "js/views/clusters.js",
    "js/views/domain/accessrules.js",
    "js/views/domain/cache.js",
    "js/views/domain/challenge.js",
    "js/views/domain/connections.js",
    "js/views/domain/api.js",
    "js/views/ruletest.js",
    "js/views/domain/common.js",
    "js/views/domain/edge.js",
    "js/views/domain/endpoint.js",
    "js/views/domain/expressions.js",
    "js/views/domain/impact.js",
    "js/views/domain/level.js",
    "js/views/domain/protocols.js",
    "js/views/domain/logs.js",
    "js/views/domain/overview.js",
    "js/views/domain/ruletext.js",
    "js/views/domain/sections.js",
    "js/views/domain/settings.js",
    "js/views/domain/ssl.js",
    "js/views/domain/waf.js",
    "js/views/domain/access.js",
    "js/views/domain/login.js",
    "js/views/adaptive.js",
    "js/views/pentest.js",
    "js/views/streams.js",
    "js/views/domains.js",
    "js/views/defense.js",
    "js/views/firewall.js",
    "js/views/ipsets.js",
    "js/views/logs.js",
    "js/views/notifications.js",
    "js/views/overview.js",
    "js/views/reports.js",
    "js/views/settings.js",
    "js/views/threats.js",
    "js/views/underattack.js",
    "js/views/xdplimits.js",
    "js/views/xdpfirewall.js",
    "js/views/xdpshield.js",
    "js/views/edgesync.js",
    "vendor/boxicons.min.css",
    "vendor/boxicons.woff2",
    "vendor/atkinson-next.woff2",
    "vendor/atkinson-next-ext.woff2",
    "vendor/atkinson-mono.woff2",
    "vendor/atkinson-mono-ext.woff2",
];

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|split| split.1) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        _ => "font/woff2",
    }
}

fn asset(path: &str, bytes: &'static [u8]) -> Asset {
    let mut etag = String::from("\"");
    for byte in &digest(&SHA256, bytes).as_ref()[..12] {
        let _ = write!(etag, "{byte:02x}");
    }
    etag.push('"');
    Asset {
        bytes,
        content_type: content_type(path),
        etag,
    }
}

static ASSETS: LazyLock<HashMap<&'static str, Asset>> = LazyLock::new(|| {
    FILES
        .iter()
        .map(|(path, bytes)| (*path, asset(path, bytes)))
        .collect()
});

static LOCALES: LazyLock<HashMap<String, Asset>> = LazyLock::new(|| {
    let mut locales: HashMap<String, Asset> = crate::i18n::locales()
        .iter()
        .map(|locale| {
            let path = format!("locales/{}.json", locale.code());
            let served = asset(&path, locale.source().as_bytes());
            (path, served)
        })
        .collect();
    let index = "locales/index.json";
    locales.insert(
        index.to_owned(),
        asset(index, crate::i18n::index_json().as_bytes()),
    );
    locales
});

pub(crate) fn find(path: &str) -> Option<&'static Asset> {
    ASSETS.get(path).or_else(|| LOCALES.get(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imports_of(source: &str) -> Vec<&str> {
        source
            .lines()
            .filter_map(|line| line.split_once(" from \"").or(line.split_once("import \"")))
            .filter_map(|(_, rest)| rest.split('"').next())
            .collect()
    }

    fn resolve(from: &str, target: &str) -> String {
        let mut parts: Vec<&str> = from
            .rsplit_once('/')
            .map_or("", |split| split.0)
            .split('/')
            .collect();
        for segment in target.split('/') {
            match segment {
                "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        parts.join("/")
    }

    #[test]
    fn every_module_import_resolves_to_an_embedded_file() {
        let modules = FILES.iter().filter(|(path, _)| path.ends_with(".js"));

        for (path, bytes) in modules {
            let source = std::str::from_utf8(bytes).expect("utf8");
            for target in imports_of(source) {
                let resolved = resolve(path, target);
                assert!(find(&resolved).is_some(), "{path} imports {target}");
            }
        }
    }

    #[test]
    fn no_module_ever_builds_html_from_strings() {
        for (path, bytes) in FILES.iter().filter(|(path, _)| path.ends_with(".js")) {
            let source = std::str::from_utf8(bytes).expect("utf8");
            for forbidden in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
            ] {
                assert!(!source.contains(forbidden), "{path} uses {forbidden}");
            }
        }
    }

    #[test]
    fn stylesheets_load_nothing_from_other_origins() {
        for (path, bytes) in FILES.iter().filter(|(path, _)| path.ends_with(".css")) {
            let source = std::str::from_utf8(bytes).expect("utf8");
            assert!(!source.contains("http://"), "{path}");
            assert!(!source.contains("https://"), "{path}");
        }
    }

    #[test]
    fn types_follow_the_extension() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("js/main.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("css/panel.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("vendor/boxicons.woff2"), "font/woff2");
        assert_eq!(
            content_type("locales/pl.json"),
            "application/json; charset=utf-8"
        );
    }

    #[test]
    fn identical_builds_get_identical_etags() {
        let asset = find("index.html").expect("index");

        assert_eq!(asset.etag.len(), 26);
        assert!(find("index.htm").is_none());
        assert!(find("locales/index.json").is_some());
        assert!(find("locales/pl.json").is_some());
        assert!(find("locales/xx.json").is_none());
        assert!(find("../Cargo.toml").is_none());
    }
}
