use ditchddos_l7::waf::lfi::LfiTargets;
use ditchddos_l7::waf::{RequestPath, builtin_rule, inspect_request_line};
use flate2::read::GzDecoder;
use http::Uri;
use std::collections::BTreeMap;
use std::io::Read;

/// Corpus lines that are not attacks without context, by reason.
const EXPECTED_MISSES: &[(&str, &[&str])] = &[
    (
        "a bare name, which a site may serve and only traversal or a root would turn into an attack",
        &[
            "71",
            "e.g.",
            "Statement",
            "db.php",
            "config.asp",
            "config.inc.php",
            "config.js",
            "_config.php",
            "config.php",
            "database.asp",
            "database.js",
            "database.php",
            "data.php",
            "dbase.php a",
            "install.php",
            "users.db.php",
            "web.config",
            "wp-admin.php",
            "wp-login.php",
            ".pass",
            ".passwd",
            "pass.dat",
            "passwd",
            "passwd.dat",
        ],
    ),
    (
        "a page or route that sites serve at that path, left out of the dictionary on purpose",
        &[
            "/admin/install.php",
            "/config.asp",
            "/configuration.php",
            "/core/config.php",
            "/humans.txt",
            "/inc/config.php",
            "/include/config.php",
            "/include/mysql.php",
            "/inc/mysql.php",
            "/log/miscDir/accesslog",
            "/master.passwd",
            "/phpmyadmin/changelog.php",
            "/robots.txt",
            "/sites/defaults/settings.php",
            "/style.css",
            "/wp-content/plugins",
            "/www/htdocs/index.php",
        ],
    ),
    (
        "a relative name, which reaches nothing outside the application without traversal or a root",
        &[
            "admin/access_log",
            "etc/passwd",
            "etc%2fpasswd",
            "etc%5cpasswd",
            "proc/self/environ",
            "-/etc/pure-ftpd.conf",
        ],
    ),
    (
        "base64 of a bare or relative name, as harmless decoded as the plain forms above",
        &["L21hc3Rlci5wYXNzd2Q=", "ZXRjL3Bhc3N3ZA=="],
    ),
    (
        "a directory, which an include cannot read",
        &[
            "/C:\\Program Files\\",
            "/D:\\Program Files\\",
            "c:WINDOWS/system32/",
        ],
    ),
    (
        "only current-directory segments, naming no file",
        &[
            "/./\\/./",
            "/./\\/././\\/./",
            "/./\\/././\\/././\\/./",
            "/./\\/././\\/././\\/././\\/./",
            "/./\\/././\\/././\\/././\\/././\\/./",
            "/./\\/././\\/././\\/././\\/././\\/././\\/./",
            "/./\\/././\\/././\\/././\\/././\\/././\\/././\\/./",
            "/./\\/././\\/././\\/././\\/././\\/././\\/././\\/././\\/./",
            "/.\\/\\.\\",
        ],
    ),
    (
        "a shell command or an unexpanded Samba macro, not a file reference",
        &[
            "\\\\&apos;/bin/cat%20/etc/passwd\\\\&apos;",
            "\\\\&apos;/bin/cat%20/etc/shadow\\\\&apos;",
            "/var/log/samba-log.%m",
        ],
    ),
];

/// In a request line the leading `?` of `?./etc/passwd` starts the query, which leaves
/// `./etc/passwd`: a file under the current directory. In a query value the same line is caught.
fn misses_only_in_the_path(vector: &str) -> bool {
    vector.starts_with("?.") && !vector[2..].starts_with(['.', '?'])
}

fn expected_miss(vector: &str) -> bool {
    EXPECTED_MISSES
        .iter()
        .any(|(_, lines)| lines.contains(&vector))
}

/// Fuzzers leave this placeholder for the file to read.
const PLACEHOLDER: &str = "{FILE}";

fn corpus() -> Vec<String> {
    let mut text = String::new();
    GzDecoder::new(&include_bytes!("data/lfi.txt.gz")[..])
        .read_to_string(&mut text)
        .expect("corpus is gzip UTF-8");
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.replace(PLACEHOLDER, "etc/passwd")
                .replace("<int>", "1")
                .replace("<sessid>", "9f2c4e1ab3")
        })
        .collect()
}

fn family(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains("php:") {
        "php wrapper"
    } else if line.starts_with("Li4v") {
        "base64"
    } else if lower.contains("%u") {
        "iis %u"
    } else if ["%c0", "%c1", "%e0%80", "%f0%80", "%f8%80", "%fc%80"]
        .iter()
        .any(|lead| lower.contains(lead))
    {
        "overlong utf-8"
    } else if lower.contains("%25") {
        "double encoding"
    } else if lower.contains("%00") {
        "nul"
    } else if line.contains('\\') || lower.contains("%5c") {
        "backslash"
    } else if line.contains("..") || lower.contains("%2e") || lower.contains("0x2e") {
        "traversal"
    } else if lower.contains("/proc/self") {
        "/proc/self"
    } else if line.as_bytes().get(1) == Some(&b':') {
        "drive path"
    } else if line.starts_with('/') || line.starts_with('~') {
        "absolute"
    } else {
        "other"
    }
}

/// Escapes what a request line cannot carry and what would end the value, and keeps the vector's
/// own escapes. `in_path` leaves `?` alone, so it starts the query as it would on the wire.
fn encoded(vector: &str, in_path: bool) -> String {
    let mut out = String::with_capacity(vector.len() * 3);
    for &byte in vector.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || b"-._~!$'()*+,;=:@/%".contains(&byte)
            || (byte == b'?' && in_path);
        if keep {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn caught(target: &str, targets: &LfiTargets) -> bool {
    let Ok(uri) = target.parse::<Uri>() else {
        panic!("not a request target: {target}");
    };
    builtin_rule(&RequestPath::parse(&uri), true).is_some()
        || inspect_request_line(&uri, targets, true).is_some()
}

#[test]
fn every_corpus_vector_is_caught_in_a_query_value_and_in_the_path() {
    let targets = LfiTargets::default();
    let mut per_family: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    let mut misses = Vec::new();

    for vector in corpus() {
        let query = caught(
            &format!("/download?file={}", encoded(&vector, false)),
            &targets,
        );
        let path = caught(
            &format!("/{}", encoded(&vector, true).trim_start_matches('/')),
            &targets,
        );
        let counts = per_family.entry(family(&vector)).or_default();
        counts.0 += 1;
        counts.1 += usize::from(query);
        counts.2 += usize::from(path);
        if !(query && path) {
            misses.push((vector, query, path));
        }
    }

    println!(
        "{:<16} {:>6} {:>8} {:>8}",
        "family", "lines", "query", "path"
    );
    for (family, (lines, query, path)) in &per_family {
        let rate = |hits: &usize| 100.0 * *hits as f64 / *lines as f64;
        println!(
            "{family:<16} {lines:>6} {:>7.2}% {:>7.2}%",
            rate(query),
            rate(path)
        );
    }

    let unexpected: Vec<_> = misses
        .iter()
        .filter(|(vector, query, _)| {
            !expected_miss(vector) && !(*query && misses_only_in_the_path(vector))
        })
        .collect();
    for (vector, query, path) in &unexpected {
        println!("missed (query caught: {query}, path caught: {path}): {vector}");
    }
    assert!(unexpected.is_empty(), "{} vectors missed", unexpected.len());

    let stale: Vec<_> = EXPECTED_MISSES
        .iter()
        .flat_map(|(_, lines)| lines.iter())
        .filter(|line| !misses.iter().any(|(vector, ..)| vector == *line))
        .collect();
    assert!(
        stale.is_empty(),
        "now caught, so no longer expected misses: {stale:?}"
    );
}

#[test]
fn ordinary_urls_pass() {
    let targets = LfiTargets::default();
    for target in [
        "/",
        "/wp-admin/admin-ajax.php?action=heartbeat",
        "/wp-content/themes/twentytwentyfour/style.css?ver=1.2",
        "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1",
        "/wp-json/wp/v2/posts?per_page=10&page=2",
        "/?p=123&preview=true",
        "/_next/static/chunks/pages/_app-0123abcd.js",
        "/_next/image?url=%2Fimages%2Fhero.png&w=1920&q=75",
        "/_next/data/build-id/blog/post.json?slug=post",
        "/api/v1/users/42?fields=name,email&sort=-created_at",
        "/api/search?q=..&page=1",
        "/api/search?q=what...%3F",
        "/account?next=/account/settings",
        "/docs?path=/docs/etc/guide",
        "/docs/linux/etc/passwd-explained",
        "/login?return=https%3A%2F%2Fexample.com%2Fdashboard%3Ftab%3D1",
        "/download/report-2024.pdf",
        "/download?file=report-2024.pdf",
        "/files/2024/01/invoice.pdf?download=1",
        "/static/fonts/inter.woff2",
        "/media/video.mp4?t=30",
        "/search?q=%C5%BC%C3%B3%C5%82%C4%87&lang=pl",
        "/search?q=1..5&range=10...20",
        "/search?q=C%3A+drive+full",
        "/wiki/File:Example.jpg",
        "/index.php?title=Data:Sets&action=edit",
        "/redirect?to=/blog/2024/hello-world",
        "/cart?items=1,2,3&coupon=SAVE10",
        "/panel/assets/js/app.js",
        "/panel/assets/css/panel.css",
        "/panel/api/ipsets?category=geoip",
        "/.well-known/acme-challenge/abc123",
        "/robots.txt",
        "/sitemap.xml",
        "/favicon.ico",
        "/feed?format=rss&path=/blog",
        "/image?src=data:image/png;base64,iVBORw0KGgo=",
        "/track?ref=0x2e2e2e",
    ] {
        assert!(!caught(target, &targets), "{target}");
    }
}
