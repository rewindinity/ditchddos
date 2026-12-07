mod ray;
mod template;

use crate::config::{DitchConfig, ErrorPageConfig};
use crate::metrics::DomainMetrics;
use crate::server::handler::{ReqBody, RespBody, empty_response_body, full_response_body};
use crate::server::metadata::RequestContext;
use crate::server::runtime::ConfigRuntime;
use arc_swap::ArcSwapOption;
use http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue,
};
use http::response::Parts;
use http::{Method, Request, Response, Version};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

pub use ray::RayId;
pub(crate) use template::{preview, seed_template};

use template::{PageValues, Template, default_page};

/// An oversized page would hand attackers amplification on the path meant to shed their traffic.
pub(crate) const MAX_TEMPLATE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct Rejection(RayId);

/// Only marked replies are rewritten, which keeps a backend's own error pages and the uptime
/// `FAIL` body out of this system.
pub(crate) fn mark_rejected(mut resp: Response<RespBody>, ray_id: RayId) -> Response<RespBody> {
    resp.extensions_mut().insert(Rejection(ray_id));
    resp
}

pub(crate) fn is_rejection(resp: &Response<RespBody>) -> bool {
    resp.extensions().get::<Rejection>().is_some()
}

pub(crate) fn rejection_ray_id(resp: &Response<RespBody>) -> Option<RayId> {
    resp.extensions()
        .get::<Rejection>()
        .map(|rejection| rejection.0)
}

/// What rendering needs after the proxy has consumed the request and its context.
pub(crate) struct PageRequest {
    runtime: Arc<ConfigRuntime>,
    domain_index: usize,
    client_ip: IpAddr,
    version: Version,
    is_head: bool,
    /// Kept raw: only a rejection needs the locale it names.
    accept_language: Option<HeaderValue>,
}

impl PageRequest {
    pub(crate) fn capture(req: &Request<ReqBody>, ctx: &RequestContext) -> Option<Self> {
        Some(Self {
            runtime: Arc::clone(ctx.runtime()),
            domain_index: ctx.domain_index()?,
            client_ip: ctx.client_ip(),
            version: req.version(),
            is_head: req.method() == Method::HEAD,
            accept_language: req.headers().get(ACCEPT_LANGUAGE).cloned(),
        })
    }

    pub(crate) fn metrics(&self) -> Option<&DomainMetrics> {
        let (domain, runtime) = self.runtime.domain(self.domain_index)?;
        Some(runtime.metrics(domain))
    }

    fn config(&self) -> &Arc<DitchConfig> {
        self.runtime.config()
    }

    fn locale(&self) -> &'static crate::i18n::Locale {
        let config = self.config();
        crate::i18n::domain_page_locale(
            config,
            config.domains.get(self.domain_index),
            self.accept_language.as_ref(),
        )
    }

    const fn is_http1(&self) -> bool {
        matches!(self.version, Version::HTTP_10 | Version::HTTP_11)
    }
}

#[derive(Debug, Error)]
enum TemplateLoadError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("not a regular file")]
    NotARegularFile,

    #[error("{bytes} bytes exceeds the {} byte limit", MAX_TEMPLATE_BYTES)]
    TooLarge { bytes: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ErrorPagesReloadReport {
    pub loaded: usize,
    pub failed: usize,
}

/// One domain's statuses and their loaded pages.
type DomainPages = Box<[(u16, Arc<Template>)]>;

#[derive(Debug)]
struct LoadedTemplates {
    config: Arc<DitchConfig>,
    /// What a request of another snapshot is served from while that snapshot loads.
    templates: HashMap<PathBuf, Arc<Template>>,
    /// Indexed like `config.domains`.
    by_domain: Box<[DomainPages]>,
}

#[derive(Debug, Default)]
struct Inner {
    templates_dir: PathBuf,
    current: ArcSwapOption<LoadedTemplates>,
    /// Stops a slower, older reload from overwriting the result of a newer one.
    reload_lock: Mutex<()>,
    refreshing: AtomicBool,
}

/// Custom pages live in RAM because a rejection must not touch the disk. A page that cannot be
/// loaded falls back to the default template: it is cosmetic, so it must never stop a node or a
/// domain's filtering.
#[derive(Debug, Clone, Default)]
pub struct ErrorPages {
    inner: Arc<Inner>,
}

impl ErrorPages {
    /// Relative paths in `custom_html` domains resolve against `templates_dir`.
    #[must_use]
    pub fn new(templates_dir: impl Into<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Inner {
                templates_dir: templates_dir.into(),
                ..Inner::default()
            }),
        }
    }

    /// Picks up edited files; a config swap that changes which files are used is detected on its own.
    pub async fn reload(&self, config: Arc<DitchConfig>) -> ErrorPagesReloadReport {
        let _serialized = self.inner.reload_lock.lock().await;

        let templates_dir = self.inner.templates_dir.clone();
        let source = Arc::clone(&config);
        let loaded = tokio::task::spawn_blocking(move || {
            let (templates, report) = load_templates(&source, &templates_dir);
            let by_domain = index_by_domain(&source, &templates);
            (templates, by_domain, report)
        })
        .await;

        match loaded {
            Ok((templates, by_domain, report)) => {
                self.inner.current.store(Some(Arc::new(LoadedTemplates {
                    config,
                    templates,
                    by_domain,
                })));
                report
            }
            Err(err) => {
                error!(%err, "Error page loader task failed; keeping the loaded templates");
                ErrorPagesReloadReport::default()
            }
        }
    }

    pub(crate) fn apply(
        &self,
        resp: Response<RespBody>,
        request: &PageRequest,
    ) -> Response<RespBody> {
        let Some(&Rejection(ray_id)) = resp.extensions().get::<Rejection>() else {
            return resp;
        };
        let Some(domain) = request.config().domains.get(request.domain_index) else {
            return resp;
        };

        // The headers are rebuilt because the layers below may have set `Content-Encoding` or
        // `X-Cache` for the placeholder body this replaces.
        let (mut parts, _placeholder) = resp.into_parts();
        let connection = parts.headers.remove(CONNECTION);
        parts.headers.clear();

        let values = PageValues {
            status: parts.status,
            ray_id,
            client_ip: request.client_ip,
            locale: request.locale(),
        };
        let html = match &domain.error_pages {
            ErrorPageConfig::EmptyBody => return empty_rejection(parts, request),
            _ if request.is_head => None,
            ErrorPageConfig::DefaultTemplate { show_client_ip } => {
                Some(default_page(*show_client_ip, values.locale).render(&values))
            }
            ErrorPageConfig::CustomHtml { templates } => {
                Some(self.render_custom(templates, request, &values))
            }
        };

        if let Some(connection) = connection {
            parts.headers.insert(CONNECTION, connection);
        }
        parts.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        // Each page carries its own Ray ID and possibly the client's address.
        parts
            .headers
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

        match html {
            Some(html) => {
                parts
                    .headers
                    .insert(CONTENT_LENGTH, HeaderValue::from(html.len()));
                Response::from_parts(parts, full_response_body(html))
            }
            None => Response::from_parts(parts, empty_response_body()),
        }
    }

    fn render_custom(
        &self,
        paths: &HashMap<u16, PathBuf>,
        request: &PageRequest,
        values: &PageValues,
    ) -> String {
        let loaded = self.inner.current.load();
        let is_current = loaded
            .as_ref()
            .is_some_and(|loaded| Arc::ptr_eq(&loaded.config, request.config()));
        if !is_current {
            self.refresh_in_background(request.config());
        }

        let status = values.status.as_u16();
        let template = if is_current {
            loaded
                .as_ref()
                .and_then(|loaded| loaded.by_domain.get(request.domain_index))
                .and_then(|pages| pages.iter().find(|(code, _)| *code == status))
                .map(|(_, template)| template)
        } else {
            paths
                .get(&status)
                .and_then(|path| loaded.as_ref()?.templates.get(path))
        };
        template.map_or_else(
            || default_page(false, values.locale).render(values),
            |template| template.render(values),
        )
    }

    fn refresh_in_background(&self, config: &Arc<DitchConfig>) {
        if self.inner.refreshing.swap(true, Ordering::AcqRel) {
            return;
        }

        let pages = self.clone();
        let config = Arc::clone(config);
        tokio::spawn(async move {
            pages.reload(config).await;
            pages.inner.refreshing.store(false, Ordering::Release);
        });
    }
}

fn empty_rejection(mut parts: Parts, request: &PageRequest) -> Response<RespBody> {
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    if request.is_http1() {
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Response::from_parts(parts, empty_response_body())
}

fn index_by_domain(
    config: &DitchConfig,
    templates: &HashMap<PathBuf, Arc<Template>>,
) -> Box<[DomainPages]> {
    config
        .domains
        .iter()
        .map(|domain| match &domain.error_pages {
            ErrorPageConfig::CustomHtml { templates: paths } => paths
                .iter()
                .filter_map(|(status, path)| Some((*status, Arc::clone(templates.get(path)?))))
                .collect(),
            ErrorPageConfig::EmptyBody | ErrorPageConfig::DefaultTemplate { .. } => Box::default(),
        })
        .collect()
}

fn load_templates(
    config: &DitchConfig,
    templates_dir: &Path,
) -> (HashMap<PathBuf, Arc<Template>>, ErrorPagesReloadReport) {
    let paths: HashSet<&PathBuf> = config
        .domains
        .iter()
        .filter_map(|domain| match &domain.error_pages {
            ErrorPageConfig::CustomHtml { templates } => Some(templates.values()),
            ErrorPageConfig::EmptyBody | ErrorPageConfig::DefaultTemplate { .. } => None,
        })
        .flatten()
        .collect();

    let mut templates = HashMap::with_capacity(paths.len());
    let mut report = ErrorPagesReloadReport::default();
    for path in paths {
        let Some(name) = path.to_str().filter(|name| template_name_is_safe(name)) else {
            warn!(path = %path.display(), "Refusing a custom error page outside the templates directory");
            report.failed += 1;
            continue;
        };
        let resolved = templates_dir.join(name);
        match read_template(&resolved) {
            Ok(template) => {
                templates.insert(path.clone(), Arc::new(template));
                report.loaded += 1;
            }
            Err(err) => {
                warn!(
                    path = %resolved.display(),
                    %err,
                    "Cannot load custom error page; serving the default template in its place"
                );
                report.failed += 1;
            }
        }
    }

    if report.loaded + report.failed > 0 {
        info!(
            loaded = report.loaded,
            failed = report.failed,
            "Loaded custom error pages"
        );
    }
    (templates, report)
}

pub(crate) fn template_name_is_safe(name: &str) -> bool {
    crate::cluster::FileKind::Template.accepts_name(name)
}

fn read_template(path: &Path) -> Result<Template, TemplateLoadError> {
    use crate::cluster::files::{UnfitFile, read_regular_file};
    let bytes = read_regular_file(path, MAX_TEMPLATE_BYTES).map_err(|err| match err {
        UnfitFile::Io(err) => TemplateLoadError::Io(err),
        UnfitFile::NotRegular => TemplateLoadError::NotARegularFile,
        UnfitFile::TooLarge { bytes, .. } => TemplateLoadError::TooLarge { bytes },
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    Ok(Template::parse(&text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainConfig;
    use crate::server::handler::plain_status_response;
    use crate::server::metadata::ConnectionMetadata;
    use http::StatusCode;
    use http::header::{CONTENT_ENCODING, HOST, VARY};
    use http_body_util::BodyExt;
    use std::fs;
    use std::time::Duration;
    use tempfile::TempDir;

    fn domain(error_pages: ErrorPageConfig) -> DomainConfig {
        serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "error_pages": error_pages,
        }))
        .expect("domain config")
    }

    fn config(error_pages: ErrorPageConfig) -> Arc<DitchConfig> {
        Arc::new(DitchConfig {
            domains: vec![domain(error_pages)],
            ..DitchConfig::default()
        })
    }

    fn custom(entries: &[(u16, &str)]) -> ErrorPageConfig {
        ErrorPageConfig::CustomHtml {
            templates: entries
                .iter()
                .map(|(status, path)| (*status, PathBuf::from(path)))
                .collect(),
        }
    }

    fn page_request(config: &Arc<DitchConfig>, method: Method, version: Version) -> PageRequest {
        let mut req = Request::new(empty_response_body());
        *req.method_mut() = method;
        *req.version_mut() = version;
        req.headers_mut()
            .insert(HOST, HeaderValue::from_static("example.com"));
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(
                "[::ffff:192.0.2.9]:1000".parse().expect("peer"),
                "127.0.0.1:443".parse().expect("local"),
            )),
            Arc::clone(config),
            "example.com".to_string(),
            Some(0),
        );
        PageRequest::capture(&req, &ctx).expect("configured domain")
    }

    fn rejected(status: StatusCode) -> Response<RespBody> {
        mark_rejected(
            plain_status_response(status, "placeholder\n"),
            RayId::generate(),
        )
    }

    async fn body_text(resp: Response<RespBody>) -> String {
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8(bytes.to_vec()).expect("utf-8 body")
    }

    #[tokio::test]
    async fn the_default_page_follows_the_page_language() {
        let mut polish = (*config(ErrorPageConfig::default())).clone();
        polish.page_language = "pl".to_string();
        let polish = Arc::new(polish);
        let request = page_request(&polish, Method::GET, Version::HTTP_11);

        let html =
            body_text(ErrorPages::default().apply(rejected(StatusCode::FORBIDDEN), &request)).await;

        assert!(html.contains(r#"<html lang="pl">"#), "{html}");
        assert!(html.contains("<h1>403 Dostęp zabroniony</h1>"));
        assert!(html.contains("zablokowany przez WAF DitchDDoS"));
    }

    #[test]
    fn capture_needs_a_configured_domain() {
        let config = config(ErrorPageConfig::default());
        let req = Request::new(empty_response_body());
        let ctx = RequestContext::new(
            Arc::new(ConnectionMetadata::plaintext(
                "192.0.2.1:1000".parse().expect("peer"),
                "127.0.0.1:443".parse().expect("local"),
            )),
            config,
            "unknown.example".to_string(),
            None,
        );

        assert!(PageRequest::capture(&req, &ctx).is_none());
    }

    #[tokio::test]
    async fn unmarked_responses_are_returned_untouched() {
        let config = config(ErrorPageConfig::EmptyBody);
        let request = page_request(&config, Method::GET, Version::HTTP_11);

        let resp = ErrorPages::default().apply(
            plain_status_response(StatusCode::BAD_GATEWAY, "from the backend\n"),
            &request,
        );

        assert!(!is_rejection(&resp));
        assert_eq!(body_text(resp).await, "from the backend\n");
    }

    #[tokio::test]
    async fn empty_body_sends_only_the_status_and_closes_http1() {
        for (version, closes) in [
            (Version::HTTP_10, true),
            (Version::HTTP_11, true),
            (Version::HTTP_2, false),
            (Version::HTTP_3, false),
        ] {
            let config = config(ErrorPageConfig::EmptyBody);
            let request = page_request(&config, Method::GET, version);

            let resp = ErrorPages::default().apply(rejected(StatusCode::FORBIDDEN), &request);

            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(resp.headers()[CONTENT_LENGTH], "0");
            assert_eq!(
                resp.headers().contains_key(CONNECTION),
                closes,
                "{version:?}"
            );
            assert_eq!(resp.headers().len(), if closes { 2 } else { 1 });
            assert!(body_text(resp).await.is_empty());
        }
    }

    #[tokio::test]
    async fn pages_keep_the_connection_handling_of_the_reply_they_replace() {
        let config = config(ErrorPageConfig::default());
        let request = page_request(&config, Method::GET, Version::HTTP_11);
        let mut closing = rejected(StatusCode::FORBIDDEN);
        closing
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));

        let pages = ErrorPages::default();
        let closed = pages.apply(closing, &request);
        let kept_open = pages.apply(rejected(StatusCode::BAD_GATEWAY), &request);

        assert_eq!(closed.headers()[CONNECTION], "close");
        assert!(!kept_open.headers().contains_key(CONNECTION));
    }

    #[tokio::test]
    async fn stale_headers_from_the_placeholder_do_not_survive() {
        let config = config(ErrorPageConfig::default());
        let request = page_request(&config, Method::GET, Version::HTTP_11);
        let mut resp = rejected(StatusCode::BAD_GATEWAY);
        let headers = resp.headers_mut();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
        headers.insert(VARY, HeaderValue::from_static("accept-encoding"));
        headers.insert("x-cache", HeaderValue::from_static("MISS"));

        let resp = ErrorPages::default().apply(resp, &request);

        assert!(!resp.headers().contains_key(CONTENT_ENCODING));
        assert!(!resp.headers().contains_key(VARY));
        assert!(!resp.headers().contains_key("x-cache"));
        let declared: usize = resp.headers()[CONTENT_LENGTH]
            .to_str()
            .expect("ascii")
            .parse()
            .expect("number");
        assert_eq!(body_text(resp).await.len(), declared);
    }

    #[tokio::test]
    async fn head_requests_never_receive_a_body() {
        for error_pages in [
            ErrorPageConfig::EmptyBody,
            ErrorPageConfig::default(),
            custom(&[(403, "/nonexistent")]),
        ] {
            let config = config(error_pages);
            let request = page_request(&config, Method::HEAD, Version::HTTP_3);

            let resp = ErrorPages::default().apply(rejected(StatusCode::FORBIDDEN), &request);

            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert!(body_text(resp).await.is_empty());
        }
    }

    #[tokio::test]
    async fn the_page_shows_the_ray_id_the_rejection_was_logged_under() {
        let config = config(ErrorPageConfig::default());
        let request = page_request(&config, Method::GET, Version::HTTP_2);
        let ray_id = RayId::generate();

        let resp = ErrorPages::default().apply(
            mark_rejected(plain_status_response(StatusCode::FORBIDDEN, "x"), ray_id),
            &request,
        );

        assert!(body_text(resp).await.contains(&ray_id.to_string()));
    }

    #[tokio::test]
    async fn the_client_ip_is_canonical_and_shown_only_when_enabled() {
        let shown = config(ErrorPageConfig::DefaultTemplate {
            show_client_ip: true,
        });
        let hidden = config(ErrorPageConfig::default());
        let pages = ErrorPages::default();

        let with_ip = pages.apply(
            rejected(StatusCode::FORBIDDEN),
            &page_request(&shown, Method::GET, Version::HTTP_11),
        );
        let without_ip = pages.apply(
            rejected(StatusCode::FORBIDDEN),
            &page_request(&hidden, Method::GET, Version::HTTP_11),
        );

        assert!(body_text(with_ip).await.contains("Client IP: 192.0.2.9<"));
        assert!(!body_text(without_ip).await.contains("192.0.2.9"));
    }

    #[tokio::test]
    async fn only_names_under_the_templates_dir_are_loaded() {
        let base = TempDir::new().expect("base");
        let templates = base.path().join("templates/errors");
        fs::create_dir_all(&templates).expect("templates");
        let absolute = base.path().join("secret.html");
        fs::write(templates.join("403.html"), "relative {{status}}").expect("write");
        fs::write(&absolute, "secret {{status}}").expect("write");
        let config = config(custom(&[
            (403, "403.html"),
            (429, absolute.to_str().expect("utf-8 path")),
            (502, "../../secret.html"),
        ]));
        let pages = ErrorPages::new(&templates);

        let report = pages.reload(Arc::clone(&config)).await;
        let request = page_request(&config, Method::GET, Version::HTTP_11);

        assert_eq!(
            report,
            ErrorPagesReloadReport {
                loaded: 1,
                failed: 2
            }
        );
        assert_eq!(
            body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await,
            "relative 403"
        );
        for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::BAD_GATEWAY] {
            let body = body_text(pages.apply(rejected(status), &request)).await;
            assert!(!body.contains("secret"), "{status}: {body}");
        }
    }

    #[tokio::test]
    async fn a_file_shared_by_several_statuses_is_loaded_once() {
        let templates = TempDir::new().expect("templates");
        fs::write(templates.path().join("all.html"), "{{status}}").expect("write");
        let config = config(custom(&[(403, "all.html"), (429, "all.html")]));
        let pages = ErrorPages::new(templates.path());

        assert_eq!(
            pages.reload(Arc::clone(&config)).await,
            ErrorPagesReloadReport {
                loaded: 1,
                failed: 0
            }
        );
    }

    #[tokio::test]
    async fn statuses_without_a_template_fall_back_to_the_default_page_without_the_ip() {
        let templates = TempDir::new().expect("templates");
        fs::write(templates.path().join("403.html"), "custom").expect("write");
        let config = config(custom(&[(403, "403.html")]));
        let pages = ErrorPages::new(templates.path());
        pages.reload(Arc::clone(&config)).await;
        let request = page_request(&config, Method::GET, Version::HTTP_11);

        let html = body_text(pages.apply(rejected(StatusCode::BAD_GATEWAY), &request)).await;

        assert!(html.contains("502 Bad Gateway"));
        assert!(html.contains("Ray ID"));
        assert!(!html.contains("192.0.2.9"));
    }

    #[tokio::test]
    async fn unusable_files_are_reported_and_served_as_the_default_page() {
        let templates = TempDir::new().expect("templates");
        let dir = templates.path();
        fs::write(dir.join("binary.html"), [0xff, 0xfe, 0x00]).expect("write");
        fs::write(
            dir.join("huge.html"),
            vec![b'x'; usize::try_from(MAX_TEMPLATE_BYTES).expect("fits") + 1],
        )
        .expect("write");
        fs::create_dir(dir.join("directory.html")).expect("mkdir");

        for name in ["missing.html", "binary.html", "huge.html", "directory.html"] {
            let config = config(custom(&[(403, name)]));
            let pages = ErrorPages::new(dir);

            let report = pages.reload(Arc::clone(&config)).await;
            let request = page_request(&config, Method::GET, Version::HTTP_11);
            let html = body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await;

            assert_eq!(
                report,
                ErrorPagesReloadReport {
                    loaded: 0,
                    failed: 1
                },
                "{name}"
            );
            assert!(html.contains("403 Forbidden"), "{name}");
        }
    }

    #[tokio::test]
    async fn a_template_at_the_size_limit_loads() {
        let templates = TempDir::new().expect("templates");
        fs::write(
            templates.path().join("big.html"),
            vec![b'x'; usize::try_from(MAX_TEMPLATE_BYTES).expect("fits")],
        )
        .expect("write");
        let config = config(custom(&[(403, "big.html")]));

        let report = ErrorPages::new(templates.path()).reload(config).await;

        assert_eq!(report.loaded, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_cannot_hang_the_loader() {
        let templates = TempDir::new().expect("templates");
        let fifo = templates.path().join("pipe.html");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        let config = config(custom(&[(403, "pipe.html")]));
        let pages = ErrorPages::new(templates.path());

        let report = tokio::time::timeout(Duration::from_secs(5), pages.reload(config))
            .await
            .expect("the loader must not block on a FIFO");

        assert_eq!(report.failed, 1);
    }

    #[tokio::test]
    async fn reload_replaces_edited_pages_and_drops_deleted_ones() {
        let templates = TempDir::new().expect("templates");
        let path = templates.path().join("403.html");
        fs::write(&path, "first").expect("write");
        let config = config(custom(&[(403, "403.html")]));
        let pages = ErrorPages::new(templates.path());
        pages.reload(Arc::clone(&config)).await;
        let request = page_request(&config, Method::GET, Version::HTTP_11);
        let render = || pages.apply(rejected(StatusCode::FORBIDDEN), &request);

        assert_eq!(body_text(render()).await, "first");

        fs::write(&path, "second").expect("write");
        assert_eq!(body_text(render()).await, "first", "served from RAM");

        pages.reload(Arc::clone(&config)).await;
        assert_eq!(body_text(render()).await, "second");

        fs::remove_file(&path).expect("remove");
        pages.reload(Arc::clone(&config)).await;
        assert!(body_text(render()).await.contains("403 Forbidden"));
    }

    #[tokio::test]
    async fn a_new_config_loads_its_pages_without_an_explicit_reload() {
        let templates = TempDir::new().expect("templates");
        fs::write(templates.path().join("old.html"), "old").expect("write");
        fs::write(templates.path().join("new.html"), "new").expect("write");
        let old_config = config(custom(&[(403, "old.html")]));
        let new_config = config(custom(&[(403, "new.html")]));
        let pages = ErrorPages::new(templates.path());
        pages.reload(old_config).await;
        let request = page_request(&new_config, Method::GET, Version::HTTP_11);

        let first = body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await;
        assert!(first.contains("403 Forbidden"), "still loading: {first}");

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let body = body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await;
                if body == "new" {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the new page was never loaded");
    }

    #[tokio::test]
    async fn while_a_new_config_loads_a_file_both_name_keeps_serving() {
        let templates = TempDir::new().expect("templates");
        fs::write(templates.path().join("shared.html"), "shared").expect("write");
        fs::write(templates.path().join("old.html"), "old").expect("write");
        let pages = ErrorPages::new(templates.path());
        pages
            .reload(config(custom(&[(403, "shared.html"), (429, "old.html")])))
            .await;
        let new_config = config(custom(&[(403, "old.html"), (429, "shared.html")]));
        let request = page_request(&new_config, Method::GET, Version::HTTP_11);

        let held = pages.inner.reload_lock.lock().await;
        for (status, expected) in [
            (StatusCode::FORBIDDEN, "old"),
            (StatusCode::TOO_MANY_REQUESTS, "shared"),
        ] {
            assert_eq!(
                body_text(pages.apply(rejected(status), &request)).await,
                expected
            );
        }
        let missing = body_text(pages.apply(rejected(StatusCode::BAD_GATEWAY), &request)).await;
        assert!(missing.contains("502 Bad Gateway"), "{missing}");
        drop(held);
    }

    #[tokio::test]
    async fn every_config_swap_loads_its_pages_not_just_the_first() {
        let templates = TempDir::new().expect("templates");
        let pages = ErrorPages::new(templates.path());

        for generation in ["first", "second", "third"] {
            let file = format!("{generation}.html");
            fs::write(templates.path().join(&file), generation).expect("write");
            let config = config(custom(&[(403, &file)]));
            let request = page_request(&config, Method::GET, Version::HTTP_11);

            tokio::time::timeout(Duration::from_secs(5), async {
                while body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await
                    != generation
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the swapped config's page was never loaded");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rejections_are_answered_while_a_refresh_is_stuck() {
        let templates = TempDir::new().expect("templates");
        fs::write(templates.path().join("403.html"), "custom").expect("write");
        let config = config(custom(&[(403, "403.html")]));
        let pages = ErrorPages::new(templates.path());

        let held = pages.inner.reload_lock.lock().await;
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let pages = pages.clone();
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let request = page_request(&config, Method::GET, Version::HTTP_11);
                    body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await
                })
            })
            .collect();
        for worker in workers {
            let body = tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .expect("a rejection waited on the refresh")
                .expect("worker");
            assert!(body.contains("403 Forbidden"), "{body}");
        }
        assert!(pages.inner.refreshing.load(Ordering::Acquire));
        drop(held);

        let request = page_request(&config, Method::GET, Version::HTTP_11);
        tokio::time::timeout(Duration::from_secs(5), async {
            while body_text(pages.apply(rejected(StatusCode::FORBIDDEN), &request)).await
                != "custom"
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the refresh never finished");
    }
}
