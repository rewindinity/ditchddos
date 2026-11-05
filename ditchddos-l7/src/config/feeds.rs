use super::Ratio;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

/// Shared, so every node knows which files a feed owns, and which of them stay out of the file
/// sync when each node fetches for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FeedsConfig {
    pub fetch_on: FetchOn,
    pub sources: Vec<FeedSourceConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FetchOn {
    /// One download per cluster, sent to workers as ordinary set files.
    #[default]
    Panel,
    EachNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedCategory {
    Uptime,
    Malicious,
    Geoip,
    Proxies,
}

impl FeedCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uptime => "uptime",
            Self::Malicious => "malicious",
            Self::Geoip => "geoip",
            Self::Proxies => "proxies",
        }
    }

    /// Lists whose entries are dropped, so non-global and protected addresses must leave them.
    #[must_use]
    pub const fn drops(self) -> bool {
        matches!(self, Self::Malicious | Self::Geoip)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    /// The `.cidr` grammar, dashed ranges included.
    Plain,
    /// The first whitespace-separated field of each line that is an address or prefix.
    Columns,
}

/// Every field but `name` may come from `preset`; a field given here wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSourceConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<FeedCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<FeedFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<FeedSchedule>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_prefix_v4: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_prefix_v6: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_entries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_shrink_ratio: Option<Ratio>,
}

impl FeedSourceConfig {
    #[must_use]
    pub fn from_preset(name: &str, preset: &str) -> Self {
        Self {
            name: name.to_owned(),
            preset: Some(preset.to_owned()),
            category: None,
            url: None,
            format: None,
            schedule: None,
            allow_insecure: false,
            max_bytes: None,
            min_prefix_v4: None,
            min_prefix_v6: None,
            min_entries: None,
            max_shrink_ratio: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronZone {
    #[default]
    Utc,
    Local,
}

/// `"manual"`, `{"every": "12h"}` or `{"cron": "15 */6 * * *", "timezone": "local"}`. The text is
/// kept as written and checked by `validate_config`, which can say which source is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedSchedule {
    Manual,
    Every(String),
    Cron { expression: String, zone: CronZone },
}

impl Serialize for FeedSchedule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Manual => serializer.serialize_str("manual"),
            Self::Every(every) => {
                let mut map = Map::new();
                map.insert("every".into(), Value::String(every.clone()));
                map.serialize(serializer)
            }
            Self::Cron { expression, zone } => {
                let mut map = Map::new();
                map.insert("cron".into(), Value::String(expression.clone()));
                if *zone == CronZone::Local {
                    map.insert("timezone".into(), Value::String("local".into()));
                }
                map.serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for FeedSchedule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = Value::deserialize(deserializer)?;
        let mut map = match value {
            Value::String(text) if text == "manual" => return Ok(Self::Manual),
            Value::Object(map) => map,
            other => {
                return Err(D::Error::custom(format!(
                    "a schedule is \"manual\", {{\"every\": ...}} or {{\"cron\": ...}}, not {other}"
                )));
            }
        };
        let text = |map: &mut Map<String, Value>, key: &str| match map.remove(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(other) => Err(D::Error::custom(format!(
                "`{key}` must be text, not {other}"
            ))),
        };
        let every = text(&mut map, "every")?;
        let cron = text(&mut map, "cron")?;
        let zone = match text(&mut map, "timezone")?.as_deref() {
            None | Some("utc" | "UTC") => CronZone::Utc,
            Some("local") => CronZone::Local,
            Some(other) => {
                return Err(D::Error::custom(format!(
                    "`timezone` is \"utc\" or \"local\", not \"{other}\""
                )));
            }
        };
        if let Some(key) = map.keys().next() {
            return Err(D::Error::custom(format!("unknown schedule field `{key}`")));
        }
        match (every, cron) {
            (Some(every), None) if zone == CronZone::Utc => Ok(Self::Every(every)),
            (Some(_), None) => Err(D::Error::custom("`timezone` applies to `cron` only")),
            (None, Some(expression)) => Ok(Self::Cron { expression, zone }),
            (Some(_), Some(_)) => Err(D::Error::custom("give `every` or `cron`, not both")),
            (None, None) => Err(D::Error::custom("a schedule needs `every` or `cron`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schedules_round_trip_in_all_three_shapes() {
        for (raw, want) in [
            (json!("manual"), FeedSchedule::Manual),
            (json!({"every": "12h"}), FeedSchedule::Every("12h".into())),
            (
                json!({"cron": "15 */6 * * *"}),
                FeedSchedule::Cron {
                    expression: "15 */6 * * *".into(),
                    zone: CronZone::Utc,
                },
            ),
            (
                json!({"cron": "@daily", "timezone": "local"}),
                FeedSchedule::Cron {
                    expression: "@daily".into(),
                    zone: CronZone::Local,
                },
            ),
        ] {
            let parsed: FeedSchedule = serde_json::from_value(raw.clone()).expect("schedule");
            assert_eq!(parsed, want);
            assert_eq!(serde_json::to_value(&parsed).expect("serialize"), raw);
        }
    }

    #[test]
    fn malformed_schedules_are_refused_with_a_reason() {
        for (raw, needle) in [
            (json!("hourly"), "manual"),
            (json!({"every": "1h", "cron": "@daily"}), "not both"),
            (json!({}), "needs"),
            (json!({"every": 5}), "text"),
            (json!({"every": "1h", "at": "now"}), "unknown"),
            (
                json!({"cron": "@daily", "timezone": "Europe/Warsaw"}),
                "timezone",
            ),
            (json!({"every": "1h", "timezone": "local"}), "applies to"),
        ] {
            let err = serde_json::from_value::<FeedSchedule>(raw.clone())
                .expect_err("refused")
                .to_string();
            assert!(err.contains(needle), "{raw}: {err}");
        }
    }

    #[test]
    fn a_preset_source_serializes_without_its_empty_overrides() {
        let source = FeedSourceConfig::from_preset("hetrixtools", "hetrixtools");
        assert_eq!(
            serde_json::to_value(&source).expect("serialize"),
            json!({"name": "hetrixtools", "preset": "hetrixtools"})
        );
    }
}
