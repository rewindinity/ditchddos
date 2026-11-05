use crate::config::CronZone;

const MAX_YEARS_AHEAD: i64 = 5;

/// Five fields as in Vixie cron: minute, hour, day of month, month, day of week.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    /// A restricted day of month and day of week match on either, as in Vixie cron; a field that
    /// starts with `*` leaves the other one alone in charge.
    days_or_weekdays: bool,
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

impl Cron {
    pub fn parse(expression: &str) -> Result<Self, String> {
        let expression = expression.trim();
        let expanded = match expression.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            other if other.starts_with('@') => {
                return Err(format!("`{expression}` is not a known cron shorthand"));
            }
            _ => expression,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err(format!(
                "`{expression}` has {} fields; cron needs five: minute hour day month weekday",
                fields.len()
            ));
        };
        let mut weekdays =
            parse_field(weekday, 0, 7, &WEEKDAYS).map_err(|e| field("weekday", &e))?;
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays & !(1 << 7)) | 1;
        }
        Ok(Self {
            minutes: parse_field(minute, 0, 59, &[]).map_err(|e| field("minute", &e))?,
            hours: parse_field(hour, 0, 23, &[]).map_err(|e| field("hour", &e))?,
            days: parse_field(day, 1, 31, &[]).map_err(|e| field("day of month", &e))?,
            months: parse_field(month, 1, 12, &MONTHS).map_err(|e| field("month", &e))?,
            weekdays,
            days_or_weekdays: !day.starts_with('*') && !weekday.starts_with('*'),
        })
    }

    fn day_matches(&self, year: i64, month: u32, day: u32) -> bool {
        let weekday = weekday(days_from_civil(year, month, day));
        let by_day = self.days & (1 << day) != 0;
        let by_weekday = self.weekdays & (1 << weekday) != 0;
        if self.days_or_weekdays {
            by_day || by_weekday
        } else {
            by_day && by_weekday
        }
    }

    /// The first matching minute strictly after `after`. `None` for a date that never comes, such
    /// as 31 February.
    #[must_use]
    pub fn next_after(&self, after: i64, zone: CronZone) -> Option<i64> {
        let start = after.div_euclid(60) * 60 + 60;
        let mut at = to_civil(start, zone)?;
        let last_year = at.year + MAX_YEARS_AHEAD;
        while at.year <= last_year {
            if self.months & (1 << at.month) == 0 {
                at.next_month();
                continue;
            }
            if at.day > days_in_month(at.year, at.month) {
                at.next_month();
                continue;
            }
            if !self.day_matches(at.year, at.month, at.day) {
                at.next_day();
                continue;
            }
            if self.hours & (1 << at.hour) == 0 {
                at.next_hour();
                continue;
            }
            if self.minutes & (1 << at.minute) == 0 {
                at.next_minute();
                continue;
            }
            // A local time inside a daylight-saving gap may map to an earlier instant.
            match from_civil(&at, zone) {
                Some(unix) if unix > after => return Some(unix),
                _ => at.next_minute(),
            }
        }
        None
    }
}

fn field(name: &str, error: &str) -> String {
    format!("{name}: {error}")
}

fn parse_field(raw: &str, min: u32, max: u32, names: &[&str]) -> Result<u64, String> {
    let value = |text: &str| -> Result<u32, String> {
        let lower = text.to_ascii_lowercase();
        if let Some(index) = names.iter().position(|name| *name == lower) {
            let base = if names.len() == 12 { 1 } else { 0 };
            return Ok(index as u32 + base);
        }
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("`{text}` is not a number"));
        }
        let number: u32 = text.parse().map_err(|_| format!("`{text}` is too large"))?;
        if number < min || number > max {
            return Err(format!("{number} is outside {min}-{max}"));
        }
        Ok(number)
    };

    let mut bits = 0u64;
    for item in raw.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => {
                let step: u32 = step
                    .parse()
                    .ok()
                    .filter(|step| *step > 0)
                    .ok_or_else(|| format!("`{step}` is not a step of at least 1"))?;
                (range, Some(step))
            }
            None => (item, None),
        };
        let (low, high) = if range == "*" {
            (min, max)
        } else if let Some((low, high)) = range.split_once('-') {
            let (low, high) = (value(low)?, value(high)?);
            if low > high {
                return Err(format!("`{range}` runs backwards"));
            }
            (low, high)
        } else {
            let low = value(range)?;
            // Vixie cron reads `5/15` as `5-max/15`.
            (low, if step.is_some() { max } else { low })
        };
        for number in (low..=high).step_by(step.unwrap_or(1) as usize) {
            bits |= 1 << number;
        }
    }
    Ok(bits)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Civil {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
}

impl Civil {
    fn next_month(&mut self) {
        self.month += 1;
        if self.month > 12 {
            self.month = 1;
            self.year += 1;
        }
        self.day = 1;
        self.hour = 0;
        self.minute = 0;
    }

    fn next_day(&mut self) {
        self.day += 1;
        self.hour = 0;
        self.minute = 0;
    }

    fn next_hour(&mut self) {
        self.hour += 1;
        self.minute = 0;
        if self.hour > 23 {
            self.next_day();
        }
    }

    fn next_minute(&mut self) {
        self.minute += 1;
        if self.minute > 59 {
            self.next_hour();
        }
    }
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar (Howard Hinnant's algorithm).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// 0 is Sunday.
fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

pub(crate) fn utc_civil(unix: i64) -> Civil {
    let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
    let seconds = unix.rem_euclid(86_400);
    Civil {
        year,
        month,
        day,
        hour: (seconds / 3600) as u32,
        minute: (seconds % 3600 / 60) as u32,
        second: (seconds % 60) as u32,
    }
}

fn to_civil(unix: i64, zone: CronZone) -> Option<Civil> {
    match zone {
        CronZone::Utc => Some(utc_civil(unix)),
        CronZone::Local => local_civil(unix),
    }
}

fn from_civil(at: &Civil, zone: CronZone) -> Option<i64> {
    match zone {
        CronZone::Utc => Some(
            days_from_civil(at.year, at.month, at.day) * 86_400
                + i64::from(at.hour) * 3600
                + i64::from(at.minute) * 60,
        ),
        CronZone::Local => local_unix(at),
    }
}

#[cfg(unix)]
fn local_civil(unix: i64) -> Option<Civil> {
    let time = libc::time_t::try_from(unix).ok()?;
    // SAFETY: `localtime_r` writes only into the `tm` it is given and reads `time`.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&raw const time, &raw mut tm).is_null() {
            return None;
        }
        tm
    };
    Some(Civil {
        year: i64::from(tm.tm_year) + 1900,
        month: u32::try_from(tm.tm_mon + 1).ok()?,
        day: u32::try_from(tm.tm_mday).ok()?,
        hour: u32::try_from(tm.tm_hour).ok()?,
        minute: u32::try_from(tm.tm_min).ok()?,
        second: u32::try_from(tm.tm_sec).ok()?,
    })
}

#[cfg(unix)]
#[allow(
    clippy::useless_conversion,
    reason = "`time_t` is 32 bits on some targets"
)]
fn local_unix(at: &Civil) -> Option<i64> {
    // SAFETY: `mktime` reads and normalizes the `tm` it is given and nothing else.
    let unix = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        tm.tm_year = i32::try_from(at.year - 1900).ok()?;
        tm.tm_mon = i32::try_from(at.month).ok()? - 1;
        tm.tm_mday = i32::try_from(at.day).ok()?;
        tm.tm_hour = i32::try_from(at.hour).ok()?;
        tm.tm_min = i32::try_from(at.minute).ok()?;
        tm.tm_isdst = -1;
        libc::mktime(&raw mut tm)
    };
    (unix != -1).then(|| i64::from(unix))
}

#[cfg(not(unix))]
fn local_civil(unix: i64) -> Option<Civil> {
    Some(utc_civil(unix))
}

#[cfg(not(unix))]
fn local_unix(at: &Civil) -> Option<i64> {
    from_civil(at, CronZone::Utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn next(expression: &str, after: i64) -> Option<i64> {
        Cron::parse(expression)
            .expect("valid cron")
            .next_after(after, CronZone::Utc)
    }

    #[test]
    fn next_runs_match_known_times() {
        for (expression, after, want) in [
            ("15 */6 * * *", 1_793_881_200, 1_793_902_500),
            ("0 0 29 2 *", 1_772_323_200, 1_835_395_200),
            ("0 9 * * mon-fri", 1_793_959_200, 1_794_214_800),
            ("0 0 13 * fri", 1_793_491_200, 1_793_923_200),
            ("0 0 13 * fri", 1_793_923_200, 1_794_528_000),
            ("30 2 1 jan,jul *", 1_793_836_800, 1_798_770_600),
            ("*/20 * * * *", 1_793_923_170, 1_793_923_200),
            ("0 12 * * 7", 1_793_836_800, 1_794_139_200),
            ("5-10/5 1 * * *", 1_798_679_220, 1_798_679_400),
            ("0 0 */10 * *", 1_793_836_800, 1_794_355_200),
            ("0 0 31 * *", 1_793_836_800, 1_798_675_200),
            ("0 0 * * */2", 1_793_836_800, 1_794_009_600),
        ] {
            assert_eq!(
                next(expression, after),
                Some(want),
                "{expression} after {after}"
            );
        }
    }

    #[test]
    fn shorthands_expand_to_their_five_fields() {
        let after = 1_793_881_200;
        for (shorthand, fields) in [
            ("@hourly", "0 * * * *"),
            ("@daily", "0 0 * * *"),
            ("@midnight", "0 0 * * *"),
            ("@weekly", "0 0 * * 0"),
            ("@monthly", "0 0 1 * *"),
            ("@yearly", "0 0 1 1 *"),
            ("@ANNUALLY", "0 0 1 1 *"),
        ] {
            assert_eq!(next(shorthand, after), next(fields, after), "{shorthand}");
        }
    }

    #[test]
    fn names_ignore_case_and_seven_means_sunday() {
        assert_eq!(Cron::parse("0 0 * JAN SUN"), Cron::parse("0 0 * 1 0"));
        assert_eq!(Cron::parse("0 0 * * 7"), Cron::parse("0 0 * * 0"));
        assert_eq!(Cron::parse("0 0 * * 5-7"), Cron::parse("0 0 * * 0,5,6"));
    }

    #[test]
    fn a_run_exactly_at_the_start_is_not_repeated() {
        let at = 1_793_902_500;
        assert_eq!(next("15 */6 * * *", at), Some(at + 6 * 3600));
        assert_eq!(next("15 */6 * * *", at - 1), Some(at));
    }

    #[test]
    fn a_date_that_never_comes_has_no_next_run() {
        assert_eq!(next("0 0 31 2 *", 1_793_836_800), None);
        assert_eq!(next("0 0 30 2 *", 1_793_836_800), None);
    }

    #[test]
    fn malformed_expressions_say_what_is_wrong() {
        for (expression, needle) in [
            ("* * * *", "five"),
            ("* * * * * *", "five"),
            ("60 * * * *", "minute"),
            ("* 24 * * *", "hour"),
            ("* * 0 * *", "day of month"),
            ("* * * 13 *", "month"),
            ("* * * * 8", "weekday"),
            ("*/0 * * * *", "step"),
            ("5-1 * * * *", "backwards"),
            ("a * * * *", "number"),
            ("@reboot", "shorthand"),
            ("1,,2 * * * *", "number"),
        ] {
            let err = Cron::parse(expression).expect_err(expression);
            assert!(err.contains(needle), "{expression}: {err}");
        }
    }

    #[test]
    fn civil_dates_round_trip_across_eras() {
        for days in [-719_468, -1, 0, 1, 10_957, 20_397, 2_932_896] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_397), (2025, 11, 5));
        assert_eq!(weekday(0), 4);
    }

    #[test]
    fn local_time_finds_a_later_run() {
        let after = 1_793_881_200;
        let cron = Cron::parse("@hourly").expect("cron");
        let local = cron.next_after(after, CronZone::Local).expect("next");
        assert!(local > after && local <= after + 3600, "{local}");
        assert_eq!(local % 60, 0);
    }
}
