use super::Panel;
use super::api::{
    DomainView, MAX_JSON_BYTES, NodeOutcome, certificate_file_stem, check_domain, config_body,
    domain_revision, domain_view, download, find_domain_index, json_body, outcomes, query_param,
};
use super::tokens::TokenGrant;
use crate::cluster::FileKind;
use crate::config::{DitchConfig, DomainConfig, normalize_domain};
use crate::server::admin::{ApiResponse, Refusal, read_body, reply};
use crate::server::live::LiveConnections;
use bytes::Bytes;
use http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue, X_FRAME_OPTIONS};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

/// A sandbox without scripts: a custom page is the administrator's HTML, shown inside the panel.
const PREVIEW_POLICY: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; \
     img-src data:; font-src data:; frame-ancestors 'self'";

#[derive(Debug, Deserialize)]
struct DomainUpdate {
    domain: DomainConfig,
    revision: Option<String>,
    /// On creation only: a PEM pair checked and stored before the domain is saved, which then
    /// uses it, so a bad certificate never leaves a domain behind.
    #[serde(default)]
    certificate: Option<super::certificates::CertificateUpload>,
    /// Saves although a saved test of the domain would no longer hold.
    #[serde(default)]
    ignore_rule_tests: bool,
}

/// Puts `replacement` where `name` is, with the secrets a form cannot send back.
fn replace_domain(
    config: &mut DitchConfig,
    name: &str,
    revision: Option<&str>,
    mut replacement: DomainConfig,
    rights: DomainRights,
) -> Result<DomainConfig, Refusal> {
    let index = find_domain_index(config, name)?;
    let current = &config.domains[index];
    if let Some(revision) = revision
        && *revision != domain_revision(current)?
    {
        return Err(Refusal::new(
            StatusCode::CONFLICT,
            "someone else changed this domain; reload it and try again",
        ));
    }

    // The secret never leaves the server, so a form cannot send it back.
    replacement.challenge.turnstile_secret_key =
        match replacement.challenge.turnstile_secret_key.take() {
            None => current.challenge.turnstile_secret_key.clone(),
            Some(key) if key.is_empty() => None,
            some => some,
        };

    if let (
        Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }),
        Some(crate::config::ApiAuth::Jwt {
            hs256_secret: stored,
            ..
        }),
    ) = (&mut replacement.waf.api.auth, &current.waf.api.auth)
    {
        match hs256_secret.as_deref() {
            None => hs256_secret.clone_from(stored),
            Some("") => *hs256_secret = None,
            Some(_) => {}
        }
    }

    let (oidc, stored) = (&mut replacement.access.oidc, &current.access.oidc);
    match oidc.client_secret.as_deref() {
        // Kept for another issuer, it would be sent to whoever the form named.
        None if stored.client_secret.is_some()
            && !oidc.issuer.is_empty()
            && oidc.issuer != stored.issuer =>
        {
            return Err(Refusal::bad_request(
                "enter the client secret again, since the issuer changed",
            ));
        }
        None => oidc.client_secret.clone_from(&stored.client_secret),
        Some("") => oidc.client_secret = None,
        Some(_) => {}
    }

    place_domain(config, Some(index), replacement, rights)?;
    Ok(config.domains[index].clone())
}

/// A domain's address-checked uptime monitor makes every Uptime set pass XDP for the whole node,
/// so switching that on takes the XDP area, not only the domain.
fn may_trust_monitors(grant: Option<&TokenGrant>) -> bool {
    grant.is_none_or(|grant| {
        grant
            .token
            .allows(crate::config::ApiArea::Xdp, crate::config::ApiAccess::Write)
    })
}

fn refuse_new_monitor_trust(
    before: bool,
    config: &DitchConfig,
    may_trust: bool,
) -> Result<(), Refusal> {
    if before || may_trust || !crate::xdp::monitors_pass_by_address(config) {
        return Ok(());
    }
    Err(Refusal::new(
        StatusCode::FORBIDDEN,
        "an uptime monitor checked by address lets the Uptime sets pass XDP on the whole node; \
         that needs the xdp area with write access",
    ))
}

/// A session, or a token with the certificates area: a domain's certificate files are read from
/// the node's disk.
fn may_set_certificate(grant: Option<&TokenGrant>) -> bool {
    grant.is_none_or(|grant| {
        grant.token.allows(
            crate::config::ApiArea::Certificates,
            crate::config::ApiAccess::Write,
        )
    })
}

/// Whether `tls` names the pair an upload for `domain` writes to `certs/custom/`. Every domain's
/// uploads share that directory, so a bare file name alone could name another domain's key.
pub(super) fn own_certificate_files(tls: &crate::config::TlsCertConfig, domain: &str) -> bool {
    let stem = certificate_file_stem(domain);
    tls.custom_files()
        .is_some_and(|[cert, key]| cert == format!("{stem}.pem") && key == format!("{stem}.key"))
}

/// A custom pair the panel sets must be the domain's own upload in `certs/custom/`, not any path
/// on the node nor another domain's pair. A pair already stored as it is may stay.
fn check_certificate_files(
    tls: &crate::config::TlsCertConfig,
    current: Option<&crate::config::TlsCertConfig>,
    domain: &str,
) -> Result<(), Refusal> {
    if current == Some(tls)
        || !matches!(tls, crate::config::TlsCertConfig::Custom { .. })
        || own_certificate_files(tls, domain)
    {
        return Ok(());
    }
    if tls.custom_files().is_some() {
        return Err(Refusal::unprocessable(
            "those certificate files belong to another domain; upload this domain's own pair to \
             PUT /api/domains/{name}/certificate",
        ));
    }
    Err(Refusal::unprocessable(
        "a custom certificate is set by uploading it: send it as `certificate` with a new domain, \
         or to PUT /api/domains/{name}/certificate; until then use tls mode `none` or `acme`",
    ))
}

/// A files directory already stored as it is may stay, whoever saves the domain.
fn check_files_directory(
    mode: &crate::config::DomainMode,
    current: Option<&crate::config::DomainMode>,
    may_choose: bool,
) -> Result<(), Refusal> {
    let crate::config::DomainMode::Static { root_dir } = mode else {
        return Ok(());
    };
    if matches!(current, Some(crate::config::DomainMode::Static { root_dir: stored }) if stored == root_dir)
    {
        return Ok(());
    }
    if !may_choose {
        return Err(Refusal::new(
            StatusCode::FORBIDDEN,
            "choosing the directory a site serves files from needs access to every domain",
        ));
    }
    crate::static_host::guard::check_new_root(root_dir).map_err(Refusal::unprocessable)
}

/// What a caller may change on a domain beyond the domain area itself.
#[derive(Clone, Copy)]
pub(super) struct DomainRights {
    certificate: bool,
    trust_monitors: bool,
    /// Someone limited to some domains must not read the node's other files through one of them.
    choose_files: bool,
}

impl DomainRights {
    pub(super) fn of(grant: Option<&TokenGrant>) -> Self {
        Self {
            certificate: may_set_certificate(grant),
            trust_monitors: may_trust_monitors(grant),
            choose_files: grant.is_none_or(|grant| !grant.is_limited()),
        }
    }

    pub(super) fn certificate(self) -> bool {
        self.certificate
    }
}

/// Stores `domain` in place of the one at `index`, or as a new one, with every check an edit of
/// the domain makes. Edits and restores both come through here, so neither reaches what the other
/// refuses.
pub(super) fn place_domain(
    config: &mut DitchConfig,
    index: Option<usize>,
    mut domain: DomainConfig,
    rights: DomainRights,
) -> Result<(), Refusal> {
    let current_tls = index.map(|index| config.domains[index].tls.clone());
    if !rights.certificate {
        domain.tls = current_tls.clone().unwrap_or_default();
    }
    check_certificate_files(&domain.tls, current_tls.as_ref(), &domain.domain)?;
    check_domain(&domain, config, index)?;
    check_files_directory(
        &domain.mode,
        index.map(|index| &config.domains[index].mode),
        rights.choose_files,
    )?;
    let trusted_before = crate::xdp::monitors_pass_by_address(config);
    match index {
        Some(index) => config.domains[index] = domain,
        None => config.domains.push(domain),
    }
    refuse_new_monitor_trust(trusted_before, config, rights.trust_monitors)
}

fn outside_token(grant: Option<&TokenGrant>, domain: &str) -> Result<(), Refusal> {
    match grant {
        Some(grant) if !grant.covers(domain) => Err(Refusal::new(
            StatusCode::FORBIDDEN,
            format!("this token does not cover {domain}"),
        )),
        _ => Ok(()),
    }
}

impl Panel {
    pub(super) async fn domains_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["domains"]) => reply(self.domains(grant)),
            (&Method::GET, ["domains", name]) => reply(self.domain(name)),
            (&Method::POST, ["domains"]) => reply(self.create_domain(req, grant).await),
            (&Method::PUT, ["domains", name]) => reply(self.update_domain(name, req, grant).await),
            (&Method::POST, ["domains", name, "preview"]) => {
                reply(self.preview_domain(name, req, grant).await)
            }
            (&Method::DELETE, ["domains", name]) => reply(self.delete_domain(name).await),
            (&Method::POST, ["domains", name, "purge"]) => {
                reply(self.purge(name, req.into_body()).await)
            }
            (&Method::GET, ["domains", name, "cache"]) => {
                reply(self.cache_entries(name, req.uri()).await)
            }
            (&Method::GET, ["domains", name, "connections"]) => {
                reply(self.connections(name, req.uri()).await)
            }
            (&Method::GET, ["domains", name, "error-pages", status]) => {
                self.error_page_preview(name, status).await
            }
            (&Method::POST, ["domains", name, "cache", "test"]) => match json_body(req).await {
                Ok(test_req) => reply(self.test_cache_rule(name, &test_req)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["domains", name, "under-attack"]) => match json_body(req).await {
                Ok(switch) => reply(self.switch_under_attack(Some(name), switch, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["domains", name, "certificate"]) => {
                reply(self.upload_certificate(name, req).await)
            }
            (&Method::POST, ["domains", name, "certificate", "renew"]) => {
                reply(self.renew_certificate(name).await)
            }
            (&Method::GET, ["domains", name, "certificate"]) => {
                reply(self.domain_certificate(name))
            }
            (&Method::GET, ["domains", name, "export"]) => {
                let redacted = query_param(req.uri(), "redact").as_deref() != Some("false");
                match self.export_domain(name, redacted) {
                    Ok(bytes) => download(
                        bytes,
                        "application/json",
                        &format!("{}.json", normalize_domain(name)),
                    ),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["domains", name, "restore", action @ ("preview" | "apply")]) => {
                let rights = DomainRights::of(grant);
                let source = match query_param(req.uri(), "point") {
                    Some(point) => self.read_restore_point(&point).await.map(Bytes::from),
                    None => read_body(req.into_body(), super::backup::MAX_IMPORT_BYTES).await,
                };
                match source {
                    Ok(source) if *action == "preview" => {
                        reply(self.preview_domain_restore(name, source, rights).await)
                    }
                    Ok(source) => reply(self.apply_domain_restore(name, source, rights).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["upstreams"]) => reply(Ok::<_, Refusal>(self.upstreams().await)),
            (&Method::PUT, ["domains", name, "tls"]) => match json_body(req).await {
                Ok(update) => reply(self.update_tls_policy(name, update, grant).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn domains(&self, grant: Option<&TokenGrant>) -> Result<Vec<DomainView>, Refusal> {
        self.context
            .engine
            .load()
            .domains
            .iter()
            .filter(|domain| grant.is_none_or(|grant| grant.covers(&domain.domain)))
            .map(|domain| domain_view(domain, self.notifier.domain_counters(&domain.domain)))
            .collect()
    }

    fn domain(&self, name: &str) -> Result<DomainView, Refusal> {
        let config = self.context.engine.load();
        let domain = &config.domains[find_domain_index(&config, name)?];
        domain_view(domain, self.notifier.domain_counters(&domain.domain))
    }

    async fn create_domain(
        &self,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<DomainView, Refusal> {
        let update: DomainUpdate = config_body(req).await?;
        let mut domain = update.domain;
        domain.domain = normalize_domain(&domain.domain).into_owned();
        outside_token(grant, &domain.domain)?;
        domain.challenge.turnstile_secret_key = domain
            .challenge
            .turnstile_secret_key
            .filter(|key| !key.is_empty());
        domain.access.oidc.client_secret = domain
            .access
            .oidc
            .client_secret
            .filter(|secret| !secret.is_empty());

        if !may_set_certificate(grant) {
            if update.certificate.is_some() {
                return Err(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "uploading a certificate needs the certificates area with write access",
                ));
            }
            domain.tls = crate::config::TlsCertConfig::default();
        }
        if let Some(upload) = &update.certificate {
            let config = self.context.engine.snapshot();
            if find_domain_index(&config, &domain.domain).is_ok() {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!("{} exists already", domain.domain),
                ));
            }
            let (cert_file, key_file) =
                self.store_certificate(&config, &domain.domain, None, upload)?;
            domain.tls = crate::config::TlsCertConfig::Custom {
                cert_path: cert_file.into(),
                key_path: key_file.into(),
                sync_to_workers: false,
            };
        }
        let rights = DomainRights::of(grant);

        let created = domain.clone();
        self.edit_config(move |config| place_domain(config, None, domain, rights))
            .await?;
        domain_view(&created, None)
    }

    async fn update_domain(
        &self,
        name: &str,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<DomainView, Refusal> {
        let update: DomainUpdate = config_body(req).await?;
        if update.certificate.is_some() {
            return Err(Refusal::unprocessable(
                "a certificate for an existing domain goes to PUT /api/domains/{name}/certificate",
            ));
        }
        let mut replacement = update.domain.clone();
        replacement.domain = normalize_domain(&replacement.domain).into_owned();
        outside_token(grant, &replacement.domain)?;

        let rights = DomainRights::of(grant);
        let mut stored = None;
        let result = &mut stored;
        self.check_rule_tests(name, &update, &replacement, rights)
            .await?;
        self.edit_config(move |config| {
            let revision = update.revision.as_deref();
            *result = Some(replace_domain(config, name, revision, replacement, rights)?);
            Ok(())
        })
        .await?;

        let stored = stored.ok_or_else(|| Refusal::internal("domain was not stored"))?;
        let counters = self.notifier.domain_counters(&stored.domain);
        domain_view(&stored, counters)
    }

    /// The configuration as it would be with `replacement` saved.
    async fn proposed(
        &self,
        name: &str,
        revision: Option<&str>,
        replacement: DomainConfig,
        rights: DomainRights,
    ) -> Result<(Arc<DitchConfig>, Arc<DitchConfig>, DomainConfig), Refusal> {
        let before = self.context.engine.snapshot();
        let mut next = Box::new((*before).clone());
        let domain = replace_domain(&mut next, name, revision, replacement, rights)?;
        let next = tokio::task::spawn_blocking(move || {
            crate::config_check::validate_config(&next).map(|()| next)
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;
        Ok((before, Arc::from(next), domain))
    }

    /// Refuses a change that breaks a saved test which holds now. One that failed already does not
    /// stand in the way of other changes.
    async fn check_rule_tests(
        &self,
        name: &str,
        update: &DomainUpdate,
        replacement: &DomainConfig,
        rights: DomainRights,
    ) -> Result<(), Refusal> {
        if update.ignore_rule_tests || replacement.rule_tests.is_empty() {
            return Ok(());
        }
        let (before, after, domain) = self
            .proposed(
                name,
                update.revision.as_deref(),
                replacement.clone(),
                rights,
            )
            .await?;
        let checked = self
            .compare_rule_tests(before, after, name, &domain)
            .await?;
        let broken: Vec<&str> = checked
            .iter()
            .filter(|check| check.broken)
            .map(|check| check.result.name.as_str())
            .collect();
        if broken.is_empty() {
            return Ok(());
        }
        Err(Refusal::new(
            StatusCode::PRECONDITION_FAILED,
            format!("this change breaks saved rule tests: {}", broken.join(", ")),
        ))
    }

    /// What saving the domain would change: its saved tests, and the traffic of the last day.
    async fn preview_domain(
        &self,
        name: &str,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        let update: DomainUpdate = config_body(req).await?;
        let mut replacement = update.domain;
        replacement.domain = normalize_domain(&replacement.domain).into_owned();
        outside_token(grant, &replacement.domain)?;
        let (before, after, domain) = self
            .proposed(
                name,
                update.revision.as_deref(),
                replacement,
                DomainRights::of(grant),
            )
            .await?;
        let tests = self
            .compare_rule_tests(Arc::clone(&before), after, name, &domain)
            .await?;
        let (traffic, nodes) = self.replay(before, name, domain, grant).await?;
        Ok(json!({ "tests": tests, "traffic": traffic, "nodes": nodes }))
    }

    async fn delete_domain(&self, name: &str) -> Result<serde_json::Value, Refusal> {
        self.edit_config(|config| {
            let index = find_domain_index(config, name)?;
            config.domains.remove(index);
            Ok(())
        })
        .await?;
        Ok(json!({}))
    }

    async fn purge(&self, name: &str, body: Incoming) -> Result<Vec<NodeOutcome>, Refusal> {
        let bytes = read_body(body, MAX_JSON_BYTES).await?;
        let target: crate::optimization::PurgeRequest = if bytes.is_empty() {
            crate::optimization::PurgeRequest::default()
        } else {
            serde_json::from_slice(&bytes).map_err(Refusal::bad_request)?
        };

        let config = self.context.engine.snapshot();
        let domain = &config.domains[find_domain_index(&config, name)?].domain;

        if let Some(local) = &self.context.local {
            local.cache.purge_off_reactor(domain, &target).await;
        }
        Ok(outcomes(
            self.context
                .manager
                .purge_cache_matching(domain, &target)
                .await,
        ))
    }

    /// This node first, then every worker, each with what it holds for the domain.
    async fn cache_entries(&self, name: &str, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = config.domains[find_domain_index(&config, name)?]
            .domain
            .clone();
        let search = query_param(uri, "search").unwrap_or_default();
        let mut nodes = Vec::new();
        if let Some(local) = &self.context.local {
            nodes.push(json!({
                "node": config.node_id,
                "listing": local
                    .cache
                    .entries_off_reactor(&domain, &search, crate::optimization::MAX_CACHE_LISTING)
                    .await,
            }));
        }
        for reply in self.context.manager.cache_entries(&domain, &search).await {
            nodes.push(match reply.result {
                Ok(listing) => json!({ "node": reply.url, "listing": listing }),
                Err(error) => json!({ "node": reply.url, "error": error }),
            });
        }
        Ok(json!({ "domain": domain, "nodes": nodes }))
    }

    async fn connections(&self, name: &str, uri: &Uri) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = config.domains[find_domain_index(&config, name)?]
            .domain
            .clone();
        let filter = query_param(uri, "filter").unwrap_or_default();
        let mut nodes = Vec::new();
        if self.context.local.is_some() {
            nodes.push(json!({
                "node": config.node_id,
                "listing": LiveConnections::listing_off_reactor(domain.clone(), filter.clone()).await,
            }));
        }
        for reply in self.context.manager.connections(&domain, &filter).await {
            nodes.push(match reply.result {
                Ok(listing) => json!({ "node": reply.url, "listing": listing }),
                Err(error) => json!({ "node": reply.url, "error": error }),
            });
        }
        Ok(json!({
            "domain": domain,
            "limit": crate::server::live::MAX_CONNECTION_LISTING,
            "nodes": nodes,
        }))
    }

    async fn error_page_preview(&self, name: &str, status: &str) -> ApiResponse {
        let page = async {
            let status = status
                .parse::<u16>()
                .ok()
                .and_then(|code| StatusCode::from_u16(code).ok())
                .filter(|status| status.is_client_error() || status.is_server_error())
                .ok_or_else(|| Refusal::not_found("no error page for that status"))?;
            let config = self.context.engine.snapshot();
            let domain = &config.domains[find_domain_index(&config, name)?];
            let html = match &domain.error_pages {
                crate::config::ErrorPageConfig::EmptyBody => String::new(),
                crate::config::ErrorPageConfig::DefaultTemplate { show_client_ip } => {
                    crate::error_pages::preview(None, *show_client_ip, status)
                }
                crate::config::ErrorPageConfig::CustomHtml { templates } => {
                    let source = match templates.get(&status.as_u16()) {
                        Some(path) => {
                            let path = path.to_string_lossy().into_owned();
                            self.on_files(move |files| files.read(FileKind::Template, &path))
                                .await
                                .ok()
                                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                        }
                        None => None,
                    };
                    crate::error_pages::preview(source.as_deref(), false, status)
                }
            };
            Ok::<_, Refusal>(html)
        };
        match page.await {
            Ok(html) => {
                let mut response = Response::new(Full::new(Bytes::from(html)));
                let headers = response.headers_mut();
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert(
                    CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(PREVIEW_POLICY),
                );
                headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
                response
            }
            Err(refused) => reply(Err::<(), _>(refused)),
        }
    }

    fn test_cache_rule(
        &self,
        name: &str,
        test_req: &crate::optimization::CacheTestRequest,
    ) -> Result<crate::optimization::CacheTestResult, Refusal> {
        let config = self.context.engine.snapshot();
        let domain = &config.domains[find_domain_index(&config, name)?];
        Ok(crate::optimization::evaluate_request_for_test(
            domain, test_req,
        ))
    }
}
