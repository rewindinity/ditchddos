//! The server's score of the signals a managed challenge page collects.

use http::HeaderMap;
use http::header::{ACCEPT_LANGUAGE, USER_AGENT};
use serde::Deserialize;

/// Points of doubt at which a client gets the interactive fallback instead of a clearance.
const DOUBTFUL_AT: u32 = 3;
const MAX_SIGNALS_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Pass,
    Doubtful,
    /// Plainly a driven browser: no clearance, as for an unsolved challenge.
    Automated,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UaData {
    mobile: bool,
    brands: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Signals {
    webdriver: bool,
    ua: String,
    uad: Option<UaData>,
    plugins: i64,
    languages: Vec<String>,
    tz: String,
    webgl: bool,
    canvas: bool,
    screen: Vec<i64>,
    chrome: bool,
    notification: String,
    permission: Option<String>,
    raf_ms: f64,
}

fn primary(tag: &str) -> String {
    tag.split(['-', '_', ';', ','])
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

pub(super) fn score(signals: Option<&str>, headers: &HeaderMap) -> Verdict {
    let Some(raw) = signals.filter(|raw| !raw.is_empty() && raw.len() <= MAX_SIGNALS_BYTES) else {
        return Verdict::Doubtful;
    };
    let Ok(signals) = serde_json::from_str::<Signals>(raw) else {
        return Verdict::Doubtful;
    };
    let header_ua = headers
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if signals.webdriver || signals.ua.contains("HeadlessChrome") || header_ua.contains("Headless")
    {
        return Verdict::Automated;
    }
    if signals.ua != header_ua {
        return Verdict::Automated;
    }
    // Headless Chromium answers the permission query `prompt` while it has denied notifications.
    if signals.notification == "denied" && signals.permission.as_deref() == Some("prompt") {
        return Verdict::Automated;
    }

    let claims_chromium = header_ua.contains("Chrome/") || header_ua.contains("Chromium/");
    let claims_firefox = header_ua.contains("Firefox/");
    let mobile = header_ua.contains("Mobile");
    let mut doubt = 0;
    match &signals.uad {
        Some(uad) => {
            if claims_firefox {
                doubt += 2;
            }
            if claims_chromium
                && !uad.brands.iter().any(|brand| {
                    brand.contains("Chrom")
                        || brand.contains("Edge")
                        || brand.contains("Opera")
                        || brand.contains("Brave")
                })
            {
                doubt += 2;
            }
            if uad.mobile != mobile {
                doubt += 1;
            }
        }
        None if claims_chromium && !header_ua.contains("iPhone") && !header_ua.contains("iPad") => {
            doubt += 1;
        }
        None => {}
    }
    if claims_chromium && !mobile && !signals.chrome {
        doubt += 1;
    }
    if claims_chromium && !mobile && signals.plugins == 0 {
        doubt += 1;
    }
    if signals.languages.is_empty() {
        doubt += 2;
    } else if let Some(accept) = headers
        .get(ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        && primary(accept) != primary(&signals.languages[0])
    {
        doubt += 1;
    }
    if signals.tz.is_empty() {
        doubt += 1;
    }
    if !signals.canvas {
        doubt += 1;
    }
    if !signals.webgl {
        doubt += 1;
    }
    if signals.screen.len() < 2 || signals.screen.iter().take(2).any(|side| *side <= 0) {
        doubt += 2;
    }
    if signals.raf_ms < 0.0 {
        doubt += 1;
    }
    if doubt >= DOUBTFUL_AT {
        Verdict::Doubtful
    } else {
        Verdict::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use serde_json::json;

    const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";

    fn headers(ua: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_str(ua).unwrap());
        headers.insert(
            ACCEPT_LANGUAGE,
            HeaderValue::from_static("pl-PL,pl;q=0.9,en;q=0.8"),
        );
        headers
    }

    fn chrome() -> serde_json::Value {
        json!({
            "webdriver": false, "ua": CHROME, "plugins": 5, "languages": ["pl-PL", "pl", "en"],
            "tz": "Europe/Warsaw", "webgl": true, "canvas": true, "screen": [1920, 1080, 24],
            "chrome": true, "notification": "default", "permission": "prompt", "raf_ms": 16.7,
            "uad": { "mobile": false, "platform": "Linux", "brands": ["Chromium", "Google Chrome", "Not?A_Brand"] },
        })
    }

    fn verdict(signals: &serde_json::Value, ua: &str) -> Verdict {
        score(Some(&signals.to_string()), &headers(ua))
    }

    #[test]
    fn real_browsers_pass() {
        assert_eq!(verdict(&chrome(), CHROME), Verdict::Pass);
        let firefox = json!({
            "webdriver": false, "ua": FIREFOX, "plugins": 5, "languages": ["pl", "en-US"],
            "tz": "Europe/Warsaw", "webgl": true, "canvas": true, "screen": [2560, 1440, 24],
            "chrome": false, "notification": "default", "permission": "prompt", "raf_ms": 8.3,
        });
        assert_eq!(verdict(&firefox, FIREFOX), Verdict::Pass);
    }

    #[test]
    fn a_driven_or_headless_browser_is_automated() {
        let mut driven = chrome();
        driven["webdriver"] = json!(true);
        assert_eq!(verdict(&driven, CHROME), Verdict::Automated);
        let headless_ua = CHROME.replace("Chrome/", "HeadlessChrome/");
        let mut headless = chrome();
        headless["ua"] = json!(headless_ua);
        assert_eq!(verdict(&headless, &headless_ua), Verdict::Automated);
        let mut denied = chrome();
        denied["notification"] = json!("denied");
        assert_eq!(verdict(&denied, CHROME), Verdict::Automated);
        assert_eq!(
            verdict(&chrome(), FIREFOX),
            Verdict::Automated,
            "a different User-Agent"
        );
    }

    #[test]
    fn a_stripped_down_environment_is_doubtful() {
        let mut bare = chrome();
        bare["languages"] = json!([]);
        bare["webgl"] = json!(false);
        bare["screen"] = json!([0, 0, 24]);
        assert_eq!(verdict(&bare, CHROME), Verdict::Doubtful);
        assert_eq!(score(None, &headers(CHROME)), Verdict::Doubtful);
        assert_eq!(score(Some("not json"), &headers(CHROME)), Verdict::Doubtful);
        let mut spoofed = chrome();
        spoofed["uad"]["brands"] = json!(["Not?A_Brand"]);
        spoofed["plugins"] = json!(0);
        assert_eq!(verdict(&spoofed, CHROME), Verdict::Doubtful);
    }
}
