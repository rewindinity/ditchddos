use serde::{Deserialize, Serialize};

pub const MAX_CRS_EXCLUSIONS: usize = 500;
pub const MAX_CRS_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrsMode {
    #[default]
    Off,
    /// Scores every request and logs those over the threshold, refusing none.
    Log,
    Enforce,
}

/// Rules left out, all of them or only under a path prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrsExclusion {
    /// One id, or a range as `942100-942999`.
    pub rules: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl CrsExclusion {
    /// The inclusive range of ids, or `None` when `rules` is neither form.
    #[must_use]
    pub fn range(&self) -> Option<(u32, u32)> {
        match self.rules.split_once('-') {
            Some((low, high)) => {
                let (low, high) = (low.trim().parse().ok()?, high.trim().parse().ok()?);
                (low <= high).then_some((low, high))
            }
            None => {
                let id = self.rules.trim().parse().ok()?;
                Some((id, id))
            }
        }
    }

    #[must_use]
    pub fn covers(&self, id: u32, path: &str) -> bool {
        self.range()
            .is_some_and(|(low, high)| (low..=high).contains(&id))
            && self
                .path
                .as_deref()
                .is_none_or(|prefix| path.starts_with(prefix))
    }
}

/// The OWASP CRS subset on one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CrsConfig {
    pub mode: CrsMode,
    /// 1 or 2: rules tagged with a higher paranoia level are skipped.
    pub paranoia: u8,
    /// A request whose rules add up to this score is refused.
    pub inbound_threshold: u32,
    pub exclusions: Vec<CrsExclusion>,
    /// How much of a form or JSON body is read for `ARGS` and `REQUEST_BODY`.
    pub body_bytes: usize,
}

impl Default for CrsConfig {
    fn default() -> Self {
        Self {
            mode: CrsMode::Off,
            paranoia: 1,
            inbound_threshold: 5,
            exclusions: Vec::new(),
            body_bytes: 128 * 1024,
        }
    }
}

impl CrsConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Where newer rules come from. Without a URL the bundled release is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CrsFeedConfig {
    pub url: Option<String>,
    pub refresh_hours: u64,
    pub allow_insecure: bool,
}

impl Default for CrsFeedConfig {
    fn default() -> Self {
        Self {
            url: None,
            refresh_hours: 24,
            allow_insecure: false,
        }
    }
}

impl CrsFeedConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// # Errors
/// A paranoia level other than 1 or 2, a zero threshold, too large a body, or an exclusion that
/// names no rule.
pub fn validate_crs(config: &CrsConfig, domain: &str) -> Result<(), String> {
    let name = format!("{domain}: waf.crs");
    if !(1..=2).contains(&config.paranoia) {
        return Err(format!("{name}.paranoia must be 1 or 2"));
    }
    if config.inbound_threshold == 0 {
        return Err(format!("{name}.inbound_threshold must be at least 1"));
    }
    if config.body_bytes > MAX_CRS_BODY_BYTES {
        return Err(format!("{name}.body_bytes is at most {MAX_CRS_BODY_BYTES}"));
    }
    if config.exclusions.len() > MAX_CRS_EXCLUSIONS {
        return Err(format!(
            "{name}.exclusions holds more than {MAX_CRS_EXCLUSIONS} entries"
        ));
    }
    if let Some(bad) = config.exclusions.iter().find(|exclusion| {
        exclusion.range().is_none()
            || exclusion
                .path
                .as_ref()
                .is_some_and(|path| !path.starts_with('/'))
    }) {
        return Err(format!(
            "{name}: exclusion `{}` needs an id or a range and a path from /",
            bad.rules
        ));
    }
    Ok(())
}

/// # Errors
/// A feed URL that is not HTTP(S), or a refresh more often than hourly.
pub fn validate_crs_feed(config: &CrsFeedConfig) -> Result<(), String> {
    if let Some(url) = &config.url
        && !url.starts_with("https://")
        && !(config.allow_insecure && url.starts_with("http://"))
    {
        return Err("crs_feed.url must be https:// unless allow_insecure is true".to_string());
    }
    if config.refresh_hours == 0 {
        return Err("crs_feed.refresh_hours must be at least 1".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_take_ids_ranges_and_paths() {
        let one = CrsExclusion {
            rules: "942100".into(),
            path: None,
        };
        let range = CrsExclusion {
            rules: "941000-941999".into(),
            path: Some("/editor/".into()),
        };
        assert!(one.covers(942100, "/x") && !one.covers(942101, "/x"));
        assert!(range.covers(941160, "/editor/save") && !range.covers(941160, "/other"));
        let bad = CrsExclusion {
            rules: "9-1".into(),
            path: None,
        };
        let config = CrsConfig {
            exclusions: vec![bad],
            ..CrsConfig::default()
        };
        assert!(validate_crs(&config, "d").is_err());
        assert!(validate_crs(&CrsConfig::default(), "d").is_ok());
    }
}
