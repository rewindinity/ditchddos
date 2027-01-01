//! An upper bound for every duration of the configuration. They are added to the current time all
//! over the node, which panics past the clock's range.

use super::DitchConfig;
use serde_json::Value;
use tracing::warn;

const YEARS: u64 = 100;
const DAYS: u64 = YEARS * 365;

/// The largest value of a key, by the unit its name ends with.
fn most(key: &str) -> Option<u64> {
    [
        ("_ms", DAYS * 86_400_000),
        ("_secs", DAYS * 86_400),
        ("_minutes", DAYS * 1_440),
        ("_hours", DAYS * 24),
        ("_days", DAYS),
    ]
    .into_iter()
    .find_map(|(unit, most)| key.ends_with(unit).then_some(most))
}

fn visit_excess(value: &mut Value, path: &str, found: &mut impl FnMut(&str, &mut Value, u64)) {
    let below = |key: &str| {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    };
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                match (most(key), child.as_u64()) {
                    (Some(most), Some(held)) if held > most => found(&below(key), child, most),
                    _ => visit_excess(child, &below(key), found),
                }
            }
        }
        Value::Array(list) => {
            for (index, child) in list.iter_mut().enumerate() {
                visit_excess(child, &below(&index.to_string()), found);
            }
        }
        _ => {}
    }
}

/// `config` with longer durations cut to the bound. For what was saved elsewhere or by an earlier
/// release, where a huge value stood for "never" and must not stop the node.
pub(crate) fn clamp_durations(config: DitchConfig, origin: &str) -> DitchConfig {
    let Ok(mut value) = serde_json::to_value(&config) else {
        return config;
    };
    let mut cut = false;
    visit_excess(&mut value, "", &mut |path, held, most| {
        warn!(origin, key = %path, most, "A duration is over {YEARS} years; using that");
        *held = most.into();
        cut = true;
    });
    if !cut {
        return config;
    }
    serde_json::from_value(value).unwrap_or(config)
}

/// # Errors
/// A duration over the bound, by its key.
pub fn check_durations(config: &DitchConfig) -> Result<(), String> {
    let mut value = serde_json::to_value(config).map_err(|err| err.to_string())?;
    let mut refused = Ok(());
    visit_excess(&mut value, "", &mut |path, _, most| {
        if refused.is_ok() {
            refused = Err(format!("{path} is at most {most} ({YEARS} years)"));
        }
    });
    refused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_durations_are_cut_on_load_and_refused_on_save() {
        let mut config = DitchConfig::default();
        assert_eq!(check_durations(&config), Ok(()));
        assert_eq!(clamp_durations(config.clone(), "test"), config);

        config.config_poll_secs = u64::MAX;
        config.panel.session_ttl_secs = u64::MAX;
        config.domains = vec![
            serde_json::from_value(serde_json::json!({
                "domain": "a.example",
                "mode": crate::config::DomainMode::proxy("http://127.0.0.1:9"),
            }))
            .expect("domain"),
        ];
        config.domains[0].waf.rate_limit.window_secs = u64::MAX;
        let refused = check_durations(&config).expect_err("refused");
        assert!(refused.contains("_secs is at most"), "{refused}");

        let cut = clamp_durations(config, "test");
        assert_eq!(check_durations(&cut), Ok(()));
        for secs in [
            cut.config_poll_secs,
            cut.panel.session_ttl_secs,
            cut.domains[0].waf.rate_limit.window_secs,
        ] {
            assert_eq!(secs, DAYS * 86_400);
            let twice = std::time::Duration::from_secs(secs * 2);
            assert!(std::time::Instant::now().checked_add(twice).is_some());
        }
    }
}
