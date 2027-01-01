//! Made-up answers in place of refusals: files full of fake credentials for probes of `.env`,
//! `.git` and the like, and an endless maze of generated pages for AI crawlers. Each answer is
//! derived from the host and path with a key drawn at start, so a client that asks again sees the
//! same "file", while nothing in it is real or reused across restarts.

use super::{WafDecision, WafVerdict};
use crate::config::DecoyConfig;
use crate::server::handler::{ReqBody, RespBody, empty_response_body};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use ring::hmac;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::OnceLock;

pub const BAIT_RULE_ID: &str = "decoy:bait";
pub const LABYRINTH_RULE_ID: &str = "decoy:labyrinth";

const AI_SCRAPER_RULE_ID: &str = "bot:ai-scraper";
const EXPRESSION_RULE_PREFIX: &str = "expr:";
/// Decisions about what a request is, which a bait file may replace. Bans, lists, rate limits and
/// Under Attack keep their answer, so bait never opens a way around them.
const BAITABLE_RULE_PREFIXES: &[&str] = &["path:", "lfi-", "bot:", "agents:", "ua:"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoy {
    Bait(Bait),
    Labyrinth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bait {
    Dotenv,
    GitConfig,
    GitHead,
    GitObject,
    GitCredentials,
    Htpasswd,
    Htaccess,
    WpConfig,
    SqlDump,
    AwsCredentials,
    PrivateKey,
    Npmrc,
}

impl Decoy {
    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Bait(_) => BAIT_RULE_ID,
            Self::Labyrinth => LABYRINTH_RULE_ID,
        }
    }
}

/// The decoy to answer with, if the domain wants one and the request earned it. `path` is the
/// normalized path, so `/%2Eenv` and `/app/./.env` are caught as `/.env`. `ai_crawler` tells
/// whether the User-Agent is in the `ai_crawler` category, asked only when an expression rule
/// stopped the request, since in advanced mode those replace the bot rules.
#[must_use]
pub fn choose(
    config: DecoyConfig,
    path: &str,
    decision: Option<&WafDecision>,
    ai_crawler: impl FnOnce() -> bool,
) -> Option<Decoy> {
    if decision.is_some_and(|decision| decision.verdict == WafVerdict::Bypass) {
        return None;
    }
    if config.bait_files
        && let Some(bait) = bait_for(path)
        && decision.is_none_or(|decision| {
            !decision.verdict.stops_pipeline()
                || BAITABLE_RULE_PREFIXES
                    .iter()
                    .any(|prefix| decision.rule_id.starts_with(prefix))
        })
    {
        return Some(Decoy::Bait(bait));
    }
    let decision = decision.filter(|decision| decision.verdict.stops_pipeline())?;
    (config.ai_labyrinth
        && (decision.rule_id.as_str() == AI_SCRAPER_RULE_ID
            || (decision.rule_id.starts_with(EXPRESSION_RULE_PREFIX) && ai_crawler())))
    .then_some(Decoy::Labyrinth)
}

/// What a probe for this path hopes to find. Only names no site serves on purpose.
#[must_use]
pub fn bait_for(path: &str) -> Option<Bait> {
    // Nearly every request ends here, without the copy below.
    let bytes = path.as_bytes();
    let may_be_bait = bytes
        .split(|&byte| byte == b'/')
        .any(|segment| matches!(segment.first(), Some(b'.' | b'w' | b'W' | b'i' | b'I')))
        || bytes
            .windows(4)
            .any(|part| part.eq_ignore_ascii_case(b".sql"));
    if !may_be_bait {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    let named = |segment: &str, name: &str| {
        segment
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '~', '_', '-']))
    };
    for (index, segment) in segments.iter().enumerate() {
        let bait = match *segment {
            ".git-credentials" => Bait::GitCredentials,
            ".git" => match segments.get(index + 1..).unwrap_or_default() {
                [] | ["config"] => Bait::GitConfig,
                ["head"] | ["orig_head"] | ["fetch_head"] => Bait::GitHead,
                _ => Bait::GitObject,
            },
            ".aws" => Bait::AwsCredentials,
            ".npmrc" => Bait::Npmrc,
            s if named(s, ".env") => Bait::Dotenv,
            s if named(s, ".htpasswd") => Bait::Htpasswd,
            s if named(s, ".htaccess") => Bait::Htaccess,
            s if named(s, "wp-config.php") || named(s, "wp-config") => Bait::WpConfig,
            s if ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]
                .iter()
                .any(|key| named(s, key))
                && !s.ends_with(".pub") =>
            {
                Bait::PrivateKey
            }
            s if index + 1 == segments.len()
                && [".sql", ".sql.gz", ".sql.bak", ".sql.zip"]
                    .iter()
                    .any(|ext| s.ends_with(ext)) =>
            {
                Bait::SqlDump
            }
            _ => continue,
        };
        return Some(bait);
    }
    None
}

/// The answer and the decision that reports it, in place of the refusal.
#[must_use]
pub fn respond(
    decoy: Decoy,
    req: &Request<ReqBody>,
    host: &str,
    tarpit_secs: u32,
    server_secret: &str,
) -> (Response<RespBody>, WafDecision) {
    let path = req.uri().path();
    let mut rng = Rng::for_request(host, path, BaitKey::new(server_secret));
    let (content_type, body): (&'static str, Vec<u8>) = match decoy {
        Decoy::Bait(bait) => bait_file(bait, host, &mut rng),
        Decoy::Labyrinth => (
            "text/html; charset=utf-8",
            labyrinth_page(path, &mut rng).into_bytes(),
        ),
    };
    let mut resp = Response::new(if *req.method() == Method::HEAD {
        empty_response_body()
    } else {
        tarpit::body(body, tarpit_secs)
    });
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if decoy == Decoy::Labyrinth {
        // Crawlers that honour this are not the ones sent here; it keeps the maze out of indexes
        // should a search engine ever reach it.
        headers.insert(
            HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
    }
    let decision = WafDecision::new(
        decoy.rule_id(),
        WafVerdict::Drop {
            status: StatusCode::OK,
        },
    );
    (resp, decision)
}

mod tarpit {
    use crate::config::MAX_TARPIT_SECS;
    use crate::server::handler::{BodyError, RespBody, full_response_body};
    use bytes::Bytes;
    use http_body::{Body, Frame, SizeHint};
    use http_body_util::BodyExt;
    use std::pin::Pin;
    use std::sync::{Arc, LazyLock};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tokio::time::Sleep;

    /// Each slow answer holds a connection and a timer, so past this many at once the rest are sent
    /// whole: a flood of probes must not turn the tarpit against the node.
    const MAX_HELD: usize = 512;
    const PIECES_PER_SEC: u32 = 2;
    const MIN_PIECE: usize = 8;

    static HELD: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_HELD)));

    pub(super) fn body(bytes: Vec<u8>, secs: u32) -> RespBody {
        let secs = secs.min(MAX_TARPIT_SECS);
        if secs == 0 || bytes.is_empty() {
            return full_response_body(bytes);
        }
        let Ok(permit) = Arc::clone(&HELD).try_acquire_owned() else {
            return full_response_body(bytes);
        };
        let pieces = (secs * PIECES_PER_SEC) as usize;
        let piece = bytes.len().div_ceil(pieces).max(MIN_PIECE);
        Drip {
            rest: Bytes::from(bytes),
            piece,
            interval: Duration::from_millis(u64::from(1000 / PIECES_PER_SEC)),
            sleep: None,
            _permit: permit,
        }
        .boxed()
    }

    #[cfg(test)]
    pub(super) fn held() -> usize {
        MAX_HELD - HELD.available_permits()
    }

    struct Drip {
        rest: Bytes,
        piece: usize,
        interval: Duration,
        sleep: Option<Pin<Box<Sleep>>>,
        _permit: OwnedSemaphorePermit,
    }

    impl Body for Drip {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            if self.rest.is_empty() {
                return Poll::Ready(None);
            }
            if let Some(sleep) = self.sleep.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            let interval = self.interval;
            self.sleep = Some(Box::pin(tokio::time::sleep(interval)));
            let take = self.piece.min(self.rest.len());
            let piece = self.rest.split_to(take);
            Poll::Ready(Some(Ok(Frame::data(piece))))
        }

        fn is_end_stream(&self) -> bool {
            self.rest.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.rest.len() as u64)
        }
    }
}

/// Marks the secrets in bait files, so that any node of the cluster knows one when it is used, after
/// a restart too, without keeping what it handed out.
pub(super) struct BaitKey(hmac::Key);

impl BaitKey {
    const TAG: usize = 10;
    const LEN: std::ops::RangeInclusive<usize> = 16..=80;
    const ALPHABETS: &[&[u8]] = &[ALNUM, UPPER32, BASE64, HEX, PASSWORD];
    /// What the kinds of key start with ahead of the part drawn here.
    const PREFIXES: &[&str] = &[
        "ghp_", "glpat-", "npm_", "AKIA", "pk_live_", "sk_live_", "base64:",
    ];
    const PATH_PREFIXES: &[&str] = &["admin-", "backup-"];

    pub(super) fn new(server_secret: &str) -> Self {
        let mut material = b"ditchddos bait\0".to_vec();
        material.extend_from_slice(server_secret.as_bytes());
        Self(hmac::Key::new(hmac::HMAC_SHA256, &material))
    }

    pub(super) fn sign(&self, head: &str, alphabet: &[u8]) -> String {
        let tag = hmac::sign(&self.0, head.as_bytes());
        let tail = tag.as_ref()[..Self::TAG]
            .iter()
            .map(|&byte| char::from(alphabet[usize::from(byte) % alphabet.len()]));
        head.chars().chain(tail).collect()
    }

    /// The cheap test ahead of [`Self::issued`], on a value that may still be percent-encoded.
    pub(super) fn may_be_issued(value: &str) -> bool {
        (*Self::LEN.start()..=3 * (Self::LEN.end() + 8)).contains(&value.len())
    }

    fn without_prefix(value: &str) -> &str {
        Self::PREFIXES
            .iter()
            .find_map(|prefix| value.strip_prefix(prefix))
            .unwrap_or(value)
    }

    /// Whether [`Self::issued`] would have to compute anything.
    pub(super) fn fits(value: &str) -> bool {
        let value = Self::without_prefix(value);
        value.is_ascii() && Self::LEN.contains(&value.len())
    }

    pub(super) fn issued(&self, value: &str) -> bool {
        if !Self::fits(value) {
            return false;
        }
        let value = Self::without_prefix(value);
        let (head, tail) = value.split_at(value.len() - Self::TAG);
        let tag = hmac::sign(&self.0, head.as_bytes());
        Self::ALPHABETS.iter().any(|alphabet| {
            tag.as_ref()
                .iter()
                .zip(tail.as_bytes())
                .all(|(&byte, &shown)| alphabet[usize::from(byte) % alphabet.len()] == shown)
        })
    }

    /// What may be a secret in the name of a made-up directory that bait files point to.
    pub(super) fn secret_in_path(segment: &str) -> Option<&str> {
        let rest = Self::PATH_PREFIXES
            .iter()
            .find_map(|prefix| segment.strip_prefix(prefix))?;
        Some(rest.strip_suffix(".php").unwrap_or(rest))
    }
}

/// SplitMix64: fast, and good enough to make text that only has to look varied.
struct Rng(u64, BaitKey);

impl Rng {
    fn for_request(host: &str, path: &str, key: BaitKey) -> Self {
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let mut hasher = KEY.get_or_init(RandomState::new).build_hasher();
        host.to_ascii_lowercase().hash(&mut hasher);
        path.hash(&mut hasher);
        Self(hasher.finish(), key)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n.max(1) as u64).unwrap_or(0)
    }

    fn range(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn chars(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }

    /// Like [`Self::chars`], for what an attacker would try to sign in with.
    fn secret(&mut self, alphabet: &[u8], len: usize) -> String {
        let head = self.chars(alphabet, len - BaitKey::TAG);
        self.1.sign(&head, alphabet)
    }
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX: &[u8] = b"0123456789abcdef";
const PASSWORD: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%*+=?@^_";
const BCRYPT: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The site's own name, so the file looks like it belongs to it.
fn site_name(host: &str) -> String {
    let label = host
        .trim_start_matches("www.")
        .split(['.', ':'])
        .next()
        .filter(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .unwrap_or("app");
    label.replace('-', "_").to_ascii_lowercase()
}

fn private_ip(rng: &mut Rng) -> String {
    format!(
        "10.{}.{}.{}",
        rng.range(0, 31),
        rng.range(0, 254),
        rng.range(2, 250)
    )
}

fn bait_file(bait: Bait, host: &str, rng: &mut Rng) -> (&'static str, Vec<u8>) {
    const TEXT: &str = "text/plain; charset=utf-8";
    let site = site_name(host);
    let user = rng
        .pick(&["admin", "deploy", "forge", "app", "root", "www-data"])
        .to_owned();
    let db_user = rng
        .pick(&["forge", "app", "admin", "root", site.as_str()])
        .to_owned();
    let password_len = rng.range(16, 24);
    let db_password = rng.secret(PASSWORD, password_len);
    let text = match bait {
        Bait::Dotenv => dotenv(&site, host, &db_user, &db_password, rng),
        Bait::GitConfig => format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\t\
             logallrefupdates = true\n[remote \"origin\"]\n\turl = https://{user}:ghp_{token}@github.com/{site}-dev/{site}.git\n\t\
             fetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\t\
             merge = refs/heads/main\n[user]\n\tname = {user}\n\temail = {user}@{host}\n",
            token = rng.secret(ALNUM, 36),
        ),
        Bait::GitHead => "ref: refs/heads/main\n".to_owned(),
        Bait::GitObject => {
            // Looks like a zlib stream and is not one, so a dumper spends its time on it.
            let len = rng.range(512, 4096);
            let mut bytes = vec![0x78, 0x9c];
            bytes.extend((0..len).map(|_| rng.next().to_le_bytes()[0]));
            return ("application/octet-stream", bytes);
        }
        Bait::GitCredentials => format!(
            "https://{user}:ghp_{}@github.com\nhttps://{db_user}:glpat-{}@gitlab.com\n",
            rng.secret(ALNUM, 36),
            rng.secret(ALNUM, 20),
        ),
        Bait::Htpasswd => {
            let mut out = String::new();
            for name in [user.as_str(), "backup", "monitor", db_user.as_str()] {
                let _ = writeln!(
                    out,
                    "{name}:$apr1${}${}",
                    rng.chars(BCRYPT, 8),
                    rng.chars(BCRYPT, 22)
                );
            }
            out
        }
        Bait::Htaccess => format!(
            "Options -Indexes\nRewriteEngine On\n\n<Files \"admin-{panel}.php\">\n  AuthType Basic\n  \
             AuthName \"Restricted\"\n  AuthUserFile /var/www/{site}/.htpasswd\n  Require valid-user\n</Files>\n\n\
             RewriteRule ^backup/(.*)$ /storage/backup-{backup}/$1 [L]\nRewriteCond %{{REQUEST_FILENAME}} !-f\n\
             RewriteRule ^ index.php [L]\n",
            panel = rng.secret(HEX, 20),
            backup = rng.secret(HEX, 20),
        ),
        Bait::WpConfig => wp_config(&site, &db_user, &db_password, rng),
        Bait::SqlDump => sql_dump(&site, host, rng),
        Bait::AwsCredentials => format!(
            "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = {}\n\n\
             [backup]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n",
            rng.secret(UPPER32, 16),
            rng.secret(BASE64, 40),
            rng.pick(&["eu-central-1", "us-east-1", "eu-west-1"]),
            rng.secret(UPPER32, 16),
            rng.secret(BASE64, 40),
        ),
        Bait::PrivateKey => {
            let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
            out.push_str(
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n",
            );
            for _ in 0..rng.range(24, 36) {
                out.push_str(&rng.chars(BASE64, 70));
                out.push('\n');
            }
            out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
            out
        }
        Bait::Npmrc => format!(
            "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_{}\n\
             @{site}:registry=https://npm.pkg.github.com/\n//npm.pkg.github.com/:_authToken=ghp_{}\n",
            rng.secret(ALNUM, 36),
            rng.secret(ALNUM, 36),
        ),
    };
    (TEXT, text.into_bytes())
}

fn dotenv(site: &str, host: &str, db_user: &str, db_password: &str, rng: &mut Rng) -> String {
    let domain = host.split(':').next().unwrap_or(host);
    let title: String = site
        .split('_')
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect();
    format!(
        "APP_NAME={title}\nAPP_ENV=production\nAPP_KEY=base64:{app_key}=\nAPP_DEBUG=false\n\
         APP_URL=https://{domain}\nADMIN_URL=https://{domain}/admin-{admin}\n\nDB_CONNECTION={driver}\nDB_HOST={db_host}\nDB_PORT={port}\n\
         DB_DATABASE={site}_prod\nDB_USERNAME={db_user}\nDB_PASSWORD={db_password}\n\n\
         REDIS_HOST={redis}\nREDIS_PASSWORD={redis_password}\nREDIS_PORT=6379\n\n\
         MAIL_MAILER=smtp\nMAIL_HOST=smtp.{mail}\nMAIL_PORT=587\nMAIL_USERNAME=postmaster@mg.{domain}\n\
         MAIL_PASSWORD={mail_password}\n\nAWS_ACCESS_KEY_ID=AKIA{aws_id}\nAWS_SECRET_ACCESS_KEY={aws_secret}\n\
         AWS_DEFAULT_REGION=eu-central-1\nAWS_BUCKET={site}-backups\n\n\
         STRIPE_KEY=pk_live_{stripe_public}\nSTRIPE_SECRET=sk_live_{stripe_secret}\n\
         JWT_SECRET={jwt}\nSENTRY_LARAVEL_DSN=https://{sentry}@o{org}.ingest.sentry.io/{project}\n",
        admin = rng.secret(HEX, 20),
        app_key = rng.secret(BASE64, 43),
        driver = rng.pick(&["mysql", "pgsql"]),
        db_host = private_ip(rng),
        port = rng.pick(&["3306", "5432"]),
        redis = private_ip(rng),
        redis_password = rng.secret(ALNUM, 32),
        mail = rng.pick(&["mailgun.org", "sendgrid.net", "eu.mailgun.org"]),
        mail_password = rng.secret(HEX, 32),
        aws_id = rng.secret(UPPER32, 16),
        aws_secret = rng.secret(BASE64, 40),
        stripe_public = rng.secret(ALNUM, 24),
        stripe_secret = rng.secret(ALNUM, 24),
        jwt = rng.secret(HEX, 64),
        sentry = rng.secret(HEX, 32),
        org = rng.range(100_000, 999_999),
        project = rng.range(1_000_000, 9_999_999),
    )
}

fn wp_config(site: &str, db_user: &str, db_password: &str, rng: &mut Rng) -> String {
    let mut out = format!(
        "<?php\n/** The base configuration for WordPress */\n\ndefine( 'DB_NAME', 'wp_{site}' );\n\
         define( 'DB_USER', '{db_user}' );\ndefine( 'DB_PASSWORD', '{db_password}' );\n\
         define( 'DB_HOST', '{host}' );\ndefine( 'DB_CHARSET', 'utf8mb4' );\ndefine( 'DB_COLLATE', '' );\n\n",
        host = private_ip(rng),
    );
    for key in [
        "AUTH_KEY",
        "SECURE_AUTH_KEY",
        "LOGGED_IN_KEY",
        "NONCE_KEY",
        "AUTH_SALT",
        "SECURE_AUTH_SALT",
        "LOGGED_IN_SALT",
        "NONCE_SALT",
    ] {
        let _ = writeln!(out, "define( '{key}', '{}' );", rng.secret(PASSWORD, 64));
    }
    let _ = write!(
        out,
        "\n$table_prefix = 'wp_{}_';\n\ndefine( 'WP_DEBUG', false );\n\n\
         if ( ! defined( 'ABSPATH' ) ) {{\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}}\n\n\
         require_once ABSPATH . 'wp-settings.php';\n",
        rng.chars(HEX, 4)
    );
    out
}

fn sql_dump(site: &str, host: &str, rng: &mut Rng) -> String {
    let mut out = format!(
        "-- MySQL dump 10.13  Distrib 8.0.{minor}, for Linux (x86_64)\n--\n-- Host: localhost    \
         Database: {site}_prod\n-- ------------------------------------------------------\n\n\
         DROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (\n  `id` int unsigned NOT NULL AUTO_INCREMENT,\n  \
         `email` varchar(255) NOT NULL,\n  `password` varchar(255) NOT NULL,\n  `role` varchar(32) NOT NULL,\n  \
         `api_token` char(64) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n\
         LOCK TABLES `users` WRITE;\nINSERT INTO `users` VALUES ",
        minor = rng.range(28, 39),
    );
    let domain = host.split(':').next().unwrap_or(host);
    let rows = rng.range(40, 120);
    for id in 1..=rows {
        let name = format!(
            "{}.{}{}",
            rng.pick(FIRST_NAMES),
            rng.pick(LAST_NAMES),
            rng.below(100)
        );
        let role = if id <= 2 { "admin" } else { "customer" };
        let _ = write!(
            out,
            "({id},'{name}@{domain}','$2y$10${}','{role}','{}'){}",
            rng.chars(BCRYPT, 53),
            rng.secret(HEX, 64),
            if id == rows { ";\n" } else { "," }
        );
    }
    out.push_str("UNLOCK TABLES;\n");
    out
}

const FIRST_NAMES: &[&str] = &[
    "anna", "jan", "maria", "piotr", "kasia", "tomasz", "ewa", "michal", "john", "emma", "lucas",
    "olivia", "noah", "sofia", "liam", "mia", "adam", "julia", "pawel", "zofia",
];
const LAST_NAMES: &[&str] = &[
    "nowak",
    "kowalski",
    "wisniewska",
    "smith",
    "jones",
    "miller",
    "garcia",
    "muller",
    "schmidt",
    "novak",
    "dvorak",
    "rossi",
    "martin",
    "bernard",
    "lewandowski",
    "zielinska",
];

const ADJECTIVES: &[&str] = &[
    "adaptive",
    "ancient",
    "asynchronous",
    "boundless",
    "calibrated",
    "coastal",
    "cognitive",
    "crystalline",
    "decentralized",
    "dormant",
    "emergent",
    "ethereal",
    "federated",
    "fractal",
    "granular",
    "harmonic",
    "hidden",
    "holistic",
    "hyperlocal",
    "iterative",
    "latent",
    "liminal",
    "lunar",
    "modular",
    "nocturnal",
    "orbital",
    "parametric",
    "peripheral",
    "quantum",
    "recursive",
    "regenerative",
    "resonant",
    "seasonal",
    "semantic",
    "stochastic",
    "subterranean",
    "synthetic",
    "tectonic",
    "temporal",
    "volcanic",
];
const NOUNS: &[&str] = &[
    "archive",
    "algorithm",
    "basalt",
    "bureaucracy",
    "canal",
    "cathedral",
    "cipher",
    "compost",
    "constellation",
    "corridor",
    "dialect",
    "ecosystem",
    "estuary",
    "fermentation",
    "folklore",
    "framework",
    "glacier",
    "harbour",
    "heuristic",
    "infrastructure",
    "lattice",
    "ledger",
    "lichen",
    "manuscript",
    "membrane",
    "migration",
    "monastery",
    "observatory",
    "orchard",
    "paradigm",
    "pipeline",
    "plateau",
    "protocol",
    "quarry",
    "reservoir",
    "ritual",
    "sediment",
    "signal",
    "spreadsheet",
    "supply chain",
    "taxonomy",
    "telescope",
    "tide",
    "turbine",
    "vineyard",
    "watershed",
    "workflow",
];
const VERBS: &[&str] = &[
    "absorbs",
    "amplifies",
    "anticipates",
    "calibrates",
    "challenges",
    "complements",
    "constrains",
    "decodes",
    "destabilizes",
    "documents",
    "echoes",
    "enriches",
    "erodes",
    "frames",
    "governs",
    "illuminates",
    "inherits",
    "mirrors",
    "nourishes",
    "obscures",
    "outlasts",
    "predicts",
    "reconciles",
    "redefines",
    "reshapes",
    "sustains",
    "synchronizes",
    "transforms",
    "underpins",
    "unlocks",
];
const OPENERS: &[&str] = &[
    "Historically,",
    "In practice,",
    "Moreover,",
    "As a result,",
    "Paradoxically,",
    "According to several accounts,",
    "In the long run,",
    "By contrast,",
    "Notably,",
    "Some researchers argue that",
    "It is widely believed that",
    "Under certain conditions,",
];
const INSTITUTIONS: &[&str] = &[
    "Institute",
    "Foundation",
    "Observatory",
    "Consortium",
    "Society",
    "Laboratory",
    "Academy",
];

fn noun_phrase(rng: &mut Rng) -> String {
    format!("the {} {}", rng.pick(ADJECTIVES), rng.pick(NOUNS))
}

fn sentence(rng: &mut Rng) -> String {
    match rng.below(5) {
        0 => format!(
            "In {}, the {} {} of {} reported that {}% of {} {} {}.",
            rng.range(1871, 2023),
            capitalize(rng.pick(ADJECTIVES)),
            rng.pick(INSTITUTIONS),
            capitalize(rng.pick(NOUNS)),
            rng.range(3, 97),
            plural(rng.pick(NOUNS)),
            base_verb(rng.pick(VERBS)),
            noun_phrase(rng),
        ),
        1 => format!(
            "{} {} {} {}, which in turn {} {}.",
            rng.pick(OPENERS),
            noun_phrase(rng),
            rng.pick(VERBS),
            noun_phrase(rng),
            rng.pick(VERBS),
            noun_phrase(rng),
        ),
        2 => format!(
            "{} {} rarely {} {} without first consulting {}.",
            rng.pick(OPENERS),
            noun_phrase(rng),
            base_verb(rng.pick(VERBS)),
            noun_phrase(rng),
            noun_phrase(rng),
        ),
        3 => format!(
            "This is why {} is often described as {} of {}.",
            noun_phrase(rng),
            noun_phrase(rng),
            plural(rng.pick(NOUNS)),
        ),
        _ => capitalize(&format!(
            "{} {} {} across {} {}.",
            noun_phrase(rng),
            rng.pick(VERBS),
            noun_phrase(rng),
            rng.range(2, 40),
            plural(rng.pick(NOUNS)),
        )),
    }
}

/// `nourishes` to `nourish`, `reshapes` to `reshape`, for a plural subject.
fn base_verb(verb: &str) -> &str {
    ["shes", "ches", "sses", "xes"]
        .iter()
        .find(|ending| verb.ends_with(*ending))
        .map_or_else(
            || verb.strip_suffix('s').unwrap_or(verb),
            |_| &verb[..verb.len() - 2],
        )
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_uppercase().to_string() + chars.as_str()
    })
}

fn plural(noun: &str) -> String {
    if noun.ends_with('s') || noun.ends_with("ch") {
        format!("{noun}es")
    } else if let Some(stem) = noun.strip_suffix('y')
        && !stem.ends_with(['a', 'e', 'o'])
    {
        format!("{stem}ies")
    } else {
        format!("{noun}s")
    }
}

fn slug(rng: &mut Rng) -> String {
    format!(
        "{}-{}",
        rng.pick(ADJECTIVES),
        rng.pick(NOUNS).replace(' ', "-")
    )
}

/// Every link leads to another page of the maze, under the same host, since the crawler that
/// follows it meets the same anti-bot rule there.
fn labyrinth_page(path: &str, rng: &mut Rng) -> String {
    let title = format!(
        "{} {}: {}",
        capitalize(rng.pick(ADJECTIVES)),
        capitalize(rng.pick(NOUNS)),
        capitalize(&noun_phrase(rng)),
    );
    let section = path
        .split('/')
        .find(|segment| !segment.is_empty())
        .filter(|segment| segment.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        .map_or_else(|| slug(rng), str::to_owned);
    let mut out = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"robots\" content=\"noindex, nofollow\">\n<title>{title}</title>\n</head>\n\
         <body>\n<article>\n<h1>{title}</h1>\n"
    );
    for part in 0..rng.range(4, 7) {
        if part > 0 && rng.below(2) == 0 {
            let _ = writeln!(out, "<h2>{}</h2>", capitalize(&noun_phrase(rng)));
        }
        out.push_str("<p>");
        for index in 0..rng.range(3, 6) {
            if index > 0 {
                out.push(' ');
            }
            out.push_str(&sentence(rng));
        }
        out.push_str("</p>\n");
    }
    out.push_str("</article>\n<nav>\n<h2>Further reading</h2>\n<ul>\n");
    for _ in 0..rng.range(8, 12) {
        let target = if rng.below(3) == 0 {
            format!("/{}/{}-{}", slug(rng), slug(rng), rng.chars(HEX, 6))
        } else {
            format!("/{section}/{}-{}", slug(rng), rng.chars(HEX, 6))
        };
        let _ = writeln!(
            out,
            "<li><a href=\"{target}\">{}</a></li>",
            capitalize(&noun_phrase(rng))
        );
    }
    out.push_str("</ul>\n</nav>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn request(path: &str) -> Request<ReqBody> {
        Request::builder()
            .uri(path)
            .body(empty_response_body())
            .expect("request")
    }

    fn on() -> DecoyConfig {
        DecoyConfig {
            bait_files: true,
            ai_labyrinth: true,
            tarpit_secs: 0,
        }
    }

    fn decision(rule_id: &'static str, verdict: WafVerdict) -> WafDecision {
        WafDecision::new(rule_id, verdict)
    }

    const DROP: WafVerdict = WafVerdict::Drop {
        status: StatusCode::FORBIDDEN,
    };

    #[test]
    fn verbs_agree_with_a_plural_subject() {
        assert_eq!(base_verb("nourishes"), "nourish");
        assert_eq!(base_verb("reshapes"), "reshape");
        assert_eq!(base_verb("absorbs"), "absorb");
    }

    #[test]
    fn probes_are_told_apart_by_what_they_look_for() {
        for (path, bait) in [
            ("/.env", Bait::Dotenv),
            ("/app/.env.production", Bait::Dotenv),
            ("/.ENV~", Bait::Dotenv),
            ("/.git", Bait::GitConfig),
            ("/.git/config", Bait::GitConfig),
            ("/.git/HEAD", Bait::GitHead),
            ("/.git/objects/ab/cdef", Bait::GitObject),
            ("/.git-credentials", Bait::GitCredentials),
            ("/.htpasswd", Bait::Htpasswd),
            ("/.htaccess", Bait::Htaccess),
            ("/wp-config.php.bak", Bait::WpConfig),
            ("/backup.sql", Bait::SqlDump),
            ("/db/dump.sql.gz", Bait::SqlDump),
            ("/.aws/credentials", Bait::AwsCredentials),
            ("/home/.ssh/id_rsa", Bait::PrivateKey),
            ("/.npmrc", Bait::Npmrc),
        ] {
            assert_eq!(bait_for(path), Some(bait), "{path}");
        }
        for path in [
            "/",
            "/environment",
            "/.envoy",
            "/docs/git-guide",
            "/id_rsa.pub",
            "/sql/report.html",
            "/blog/.sql-tips/post",
        ] {
            assert_eq!(bait_for(path), None, "{path}");
        }
    }

    #[test]
    fn bait_replaces_what_a_request_is_but_never_a_ban_list_or_limit() {
        let path_rule = decision("path:sensitive-file", DROP);
        assert_eq!(
            choose(on(), "/.env", Some(&path_rule), || false),
            Some(Decoy::Bait(Bait::Dotenv))
        );
        assert_eq!(
            choose(on(), "/.env", None, || false),
            Some(Decoy::Bait(Bait::Dotenv))
        );
        assert_eq!(
            choose(on(), "/.env", Some(&decision("bot:scanner", DROP)), || {
                false
            }),
            Some(Decoy::Bait(Bait::Dotenv))
        );
        for kept in [
            "rate-limit:soft",
            "ipset:spamhaus",
            "geo:CN",
            "under-attack",
        ] {
            assert_eq!(
                choose(on(), "/.env", Some(&decision(kept, DROP)), || false),
                None,
                "{kept}"
            );
        }
        assert_eq!(
            choose(
                on(),
                "/.env",
                Some(&decision("ip:whitelist", WafVerdict::Bypass)),
                || false
            ),
            None
        );
        let off = DecoyConfig::default();
        assert_eq!(choose(off, "/.env", Some(&path_rule), || false), None);
    }

    #[test]
    fn only_a_stopped_ai_crawler_enters_the_labyrinth() {
        let stopped = decision("bot:ai-scraper", DROP);
        assert_eq!(
            choose(on(), "/blog", Some(&stopped), || false),
            Some(Decoy::Labyrinth)
        );
        let challenged = decision("bot:ai-scraper", WafVerdict::Challenge(None));
        assert_eq!(
            choose(on(), "/", Some(&challenged), || false),
            Some(Decoy::Labyrinth)
        );
        assert_eq!(
            choose(
                on(),
                "/",
                Some(&decision("bot:ai-scraper", WafVerdict::Pass)),
                || true
            ),
            None
        );
        assert_eq!(
            choose(on(), "/", Some(&decision("bot:scanner", DROP)), || false),
            None
        );
        assert_eq!(choose(on(), "/", None, || false), None);
        let bait_only = DecoyConfig {
            bait_files: true,
            ai_labyrinth: false,
            tarpit_secs: 0,
        };
        assert_eq!(choose(bait_only, "/", Some(&stopped), || false), None);
    }

    #[test]
    fn an_expression_rule_leads_only_ai_crawlers_into_the_labyrinth() {
        let expression = decision("expr:no bots", DROP);
        assert_eq!(
            choose(on(), "/", Some(&expression), || true),
            Some(Decoy::Labyrinth)
        );
        assert_eq!(choose(on(), "/", Some(&expression), || false), None);
        assert_eq!(
            choose(on(), "/", Some(&decision("ipset:x", DROP)), || panic!(
                "not asked"
            )),
            None
        );
    }

    async fn body_of(resp: Response<RespBody>) -> String {
        use http_body_util::BodyExt;
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn a_bait_file_is_the_same_on_every_ask_and_differs_by_site() {
        let req = request("/.env");
        let (first, decision) = respond(
            Decoy::Bait(Bait::Dotenv),
            &req,
            "shop.example.com",
            0,
            SECRET,
        );
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(decision.rule_id.as_str(), BAIT_RULE_ID);
        assert_eq!(first.headers()[CACHE_CONTROL], "no-store");
        let first = body_of(first).await;
        assert!(first.contains("APP_NAME=Shop\n"), "{first}");
        assert!(first.contains("APP_URL=https://shop.example.com\n"));
        assert!(first.contains("DB_PASSWORD="));
        assert!(first.contains("AWS_ACCESS_KEY_ID=AKIA"));

        let again = body_of(
            respond(
                Decoy::Bait(Bait::Dotenv),
                &req,
                "shop.example.com",
                0,
                SECRET,
            )
            .0,
        )
        .await;
        assert_eq!(first, again);
        let other = body_of(
            respond(
                Decoy::Bait(Bait::Dotenv),
                &req,
                "blog.example.com",
                0,
                SECRET,
            )
            .0,
        )
        .await;
        assert_ne!(first, other);
    }

    #[tokio::test]
    async fn the_secrets_in_a_bait_file_are_known_again() {
        let key = BaitKey::new(SECRET);
        let body = body_of(
            respond(
                Decoy::Bait(Bait::Dotenv),
                &request("/.env"),
                "example.com",
                0,
                SECRET,
            )
            .0,
        )
        .await;
        for name in [
            "DB_PASSWORD",
            "REDIS_PASSWORD",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "STRIPE_SECRET",
            "JWT_SECRET",
        ] {
            let value = body
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .expect(name);
            assert!(key.issued(value), "{name}={value}");
            assert!(!BaitKey::new("another secret").issued(value));
        }
        let admin = body
            .lines()
            .find_map(|line| line.strip_prefix("ADMIN_URL=https://example.com/"))
            .expect("admin");
        assert!(
            BaitKey::secret_in_path(admin).is_some_and(|secret| key.issued(secret)),
            "{admin}"
        );
    }

    #[tokio::test]
    async fn every_bait_answers_with_something() {
        for path in [
            "/.git/config",
            "/.git/HEAD",
            "/.git/index",
            "/.git-credentials",
            "/.htpasswd",
            "/.htaccess",
            "/wp-config.php",
            "/backup.sql",
            "/.aws/credentials",
            "/.ssh/id_rsa",
            "/.npmrc",
        ] {
            let bait = bait_for(path).expect(path);
            let (resp, _) = respond(
                Decoy::Bait(bait),
                &request(path),
                "a-b.example.com",
                0,
                SECRET,
            );
            assert!(body_of(resp).await.len() > 16, "{path}");
        }
    }

    #[tokio::test]
    async fn the_labyrinth_links_only_to_more_of_itself() {
        let req = request("/research/latent-ledger-1a2b3c");
        let (resp, decision) = respond(Decoy::Labyrinth, &req, "example.com", 0, SECRET);
        assert_eq!(decision.rule_id.as_str(), LABYRINTH_RULE_ID);
        assert_eq!(resp.headers()["x-robots-tag"], "noindex, nofollow");
        let page = body_of(resp).await;
        assert!(page.starts_with("<!DOCTYPE html>"));
        let links: Vec<&str> = page
            .split("href=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap_or_default())
            .collect();
        assert!(links.len() >= 8, "{page}");
        assert!(
            links
                .iter()
                .all(|link| link.starts_with('/') && !link.starts_with("//"))
        );
        assert!(links.iter().any(|link| link.starts_with("/research/")));
        assert!(!page.contains("<script"));
    }

    #[tokio::test]
    async fn a_tarpit_spreads_the_answer_over_time_and_keeps_it_whole() {
        let req = request("/.env");
        let whole =
            body_of(respond(Decoy::Bait(Bait::Dotenv), &req, "example.com", 0, SECRET).0).await;
        let started = std::time::Instant::now();
        let (resp, _) = respond(Decoy::Bait(Bait::Dotenv), &req, "example.com", 1, SECRET);
        assert_eq!(
            http_body::Body::size_hint(resp.body()).exact(),
            Some(whole.len() as u64)
        );
        let slow = body_of(resp).await;
        assert_eq!(slow, whole);
        assert!(started.elapsed() >= std::time::Duration::from_millis(400));
        assert_eq!(tarpit::held(), 0);
    }

    #[tokio::test]
    async fn head_requests_get_no_body() {
        let req = Request::builder()
            .method(Method::HEAD)
            .uri("/.env")
            .body(empty_response_body())
            .expect("request");
        let (resp, _) = respond(Decoy::Bait(Bait::Dotenv), &req, "example.com", 0, SECRET);
        assert!(body_of(resp).await.is_empty());
    }
}
