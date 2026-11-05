use super::cron::Cron;
use crate::config::{CronZone, FeedSchedule};

pub const MIN_INTERVAL_SECS: u64 = 15 * 60;
const MAX_JITTER_SECS: u64 = 5 * 60;
/// Enough fires to see the shortest gap of any expression that repeats within a day.
const GAPS_CHECKED: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Schedule {
    Manual,
    Every(u64),
    Cron(Cron, CronZone),
}

impl Schedule {
    pub fn parse(schedule: &FeedSchedule) -> Result<Self, String> {
        match schedule {
            FeedSchedule::Manual => Ok(Self::Manual),
            FeedSchedule::Every(every) => parse_interval(every).map(Self::Every),
            FeedSchedule::Cron { expression, zone } => {
                Cron::parse(expression).map(|cron| Self::Cron(cron, *zone))
            }
        }
    }

    #[must_use]
    pub fn next_after(&self, after: i64) -> Option<i64> {
        match self {
            Self::Manual => None,
            Self::Every(secs) => after.checked_add(i64::try_from(*secs).ok()?),
            Self::Cron(cron, zone) => cron.next_after(after, *zone),
        }
    }

    /// The time between runs from `from` on, which sizes the jitter and decides when a source
    /// counts as overdue.
    #[must_use]
    pub fn interval(&self, from: i64) -> Option<u64> {
        match self {
            Self::Manual => None,
            Self::Every(secs) => Some(*secs),
            Self::Cron(..) => {
                let first = self.next_after(from)?;
                let second = self.next_after(first)?;
                u64::try_from(second - first).ok()
            }
        }
    }

    /// The shortest wait between two runs, or `None` for a schedule that never runs.
    #[must_use]
    pub fn shortest_gap(&self, from: i64) -> Option<u64> {
        match self {
            Self::Manual => None,
            Self::Every(secs) => Some(*secs),
            Self::Cron(..) => {
                let mut previous = self.next_after(from)?;
                let mut shortest = u64::MAX;
                for _ in 0..GAPS_CHECKED {
                    let Some(next) = self.next_after(previous) else {
                        break;
                    };
                    shortest = shortest.min(u64::try_from(next - previous).unwrap_or(0));
                    previous = next;
                }
                Some(shortest)
            }
        }
    }
}

/// `15m`, `6h`, `7d`: a whole number and one unit.
pub fn parse_interval(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let split = raw.len().saturating_sub(1);
    let (number, unit) = (raw.get(..split).unwrap_or_default(), raw.get(split..));
    let unit_secs = match unit {
        Some("m") => 60,
        Some("h") => 3600,
        Some("d") => 86_400,
        _ => return Err(format!("`{raw}` needs a unit: m, h or d, as in `12h`")),
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "`{raw}` is not a whole number of {}",
            &raw[split..]
        ));
    }
    number
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(unit_secs))
        .filter(|secs| *secs > 0)
        .ok_or_else(|| format!("`{raw}` is not a usable interval"))
}

/// Spreads a cluster's requests to one source over a few minutes, the same on every restart.
#[must_use]
pub fn jitter(node_id: &str, source: &str, interval: u64) -> u64 {
    let window = (interval / 10).min(MAX_JITTER_SECS);
    if window == 0 {
        return 0;
    }
    let hash = node_id
        .bytes()
        .chain([0])
        .chain(source.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    hash % window
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_take_minutes_hours_and_days() {
        assert_eq!(parse_interval("15m"), Ok(900));
        assert_eq!(parse_interval("12h"), Ok(43_200));
        assert_eq!(parse_interval(" 7d "), Ok(604_800));
        for raw in [
            "",
            "h",
            "12",
            "1.5h",
            "-1h",
            "0h",
            "1w",
            "1 h",
            "+1h",
            "99999999999999999999d",
        ] {
            assert!(parse_interval(raw).is_err(), "accepted `{raw}`");
        }
    }

    #[test]
    fn jitter_is_stable_bounded_and_differs_between_nodes() {
        let day = 86_400;
        let a = jitter("node-a", "bitwire", day);
        assert_eq!(a, jitter("node-a", "bitwire", day));
        assert!(a < MAX_JITTER_SECS);
        assert!(jitter("node-a", "x", 600) < 60);
        assert_eq!(jitter("node-a", "x", 5), 0);
        let spread: std::collections::HashSet<u64> = (0..20)
            .map(|node| jitter(&format!("node-{node}"), "bitwire", day))
            .collect();
        assert!(spread.len() > 10);
    }

    #[test]
    fn cron_gaps_and_intervals_follow_the_expression() {
        let schedule = Schedule::Cron(Cron::parse("15 */6 * * *").expect("cron"), CronZone::Utc);
        assert_eq!(schedule.interval(1_793_881_200), Some(6 * 3600));
        assert_eq!(schedule.shortest_gap(1_793_881_200), Some(6 * 3600));

        let uneven = Schedule::Cron(Cron::parse("0,5 * * * *").expect("cron"), CronZone::Utc);
        assert_eq!(uneven.shortest_gap(1_793_881_200), Some(300));

        let never = Schedule::Cron(Cron::parse("0 0 31 2 *").expect("cron"), CronZone::Utc);
        assert_eq!(never.shortest_gap(0), None);
        assert_eq!(Schedule::Manual.next_after(0), None);
    }
}
