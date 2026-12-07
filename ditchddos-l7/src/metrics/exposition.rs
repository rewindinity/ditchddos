use super::catalog::Family;
use super::{Histogram, LATENCY_BUCKET_LABELS};
use std::fmt::{Display, Write};

/// Prometheus text format 0.0.4.
#[derive(Default)]
pub(crate) struct Exposition {
    out: String,
}

impl Exposition {
    pub(crate) fn family(&mut self, family: &Family) {
        self.header(family.name, family.kind, family.help);
    }

    fn header(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
    }

    pub(crate) fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl Display) {
        self.out.push_str(name);
        self.labels(labels, None);
        let _ = writeln!(self.out, " {value}");
    }

    pub(crate) fn histogram(&mut self, name: &str, labels: &[(&str, &str)], histogram: &Histogram) {
        let mut cumulative = 0u64;
        for (count, bound) in histogram.counts().zip(LATENCY_BUCKET_LABELS) {
            cumulative += count;
            self.sample_suffixed(name, "_bucket", labels, Some(bound), cumulative);
        }

        let sum = histogram.sum_micros() as f64 / 1e6;
        self.sample_suffixed(name, "_sum", labels, None, sum);
        self.sample_suffixed(name, "_count", labels, None, cumulative);
    }

    fn sample_suffixed(
        &mut self,
        name: &str,
        suffix: &str,
        labels: &[(&str, &str)],
        le: Option<&str>,
        value: impl Display,
    ) {
        self.out.push_str(name);
        self.out.push_str(suffix);
        self.labels(labels, le);
        let _ = writeln!(self.out, " {value}");
    }

    fn labels(&mut self, labels: &[(&str, &str)], le: Option<&str>) {
        if labels.is_empty() && le.is_none() {
            return;
        }
        self.out.push('{');
        let all = labels.iter().copied().chain(le.map(|le| ("le", le)));
        for (index, (key, value)) in all.enumerate() {
            if index > 0 {
                self.out.push(',');
            }
            self.out.push_str(key);
            self.out.push_str("=\"");
            for c in value.chars() {
                match c {
                    '\\' => self.out.push_str("\\\\"),
                    '"' => self.out.push_str("\\\""),
                    '\n' => self.out.push_str("\\n"),
                    c => self.out.push(c),
                }
            }
            self.out.push('"');
        }
        self.out.push('}');
    }

    pub(crate) fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn label_values_are_escaped() {
        let mut out = Exposition::default();
        out.sample("m", &[("domain", "a\"b\\c\nd")], 1);

        assert_eq!(out.finish(), "m{domain=\"a\\\"b\\\\c\\nd\"} 1\n");
    }

    #[test]
    fn a_sample_without_labels_has_no_braces() {
        let mut out = Exposition::default();
        out.header("m", "counter", "Help.");
        out.sample("m", &[], 7);

        assert_eq!(out.finish(), "# HELP m Help.\n# TYPE m counter\nm 7\n");
    }

    #[test]
    fn a_histogram_puts_each_bound_in_its_own_bucket_and_one_nanosecond_more_in_the_next() {
        let histogram = Histogram::default();
        histogram.observe(Duration::ZERO);
        for ms in [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000] {
            let bound = Duration::from_millis(ms);
            histogram.observe(bound);
            histogram.observe(bound + Duration::from_nanos(1));
        }
        histogram.observe(Duration::from_secs(60));

        let mut out = Exposition::default();
        out.histogram("h", &[("domain", "a")], &histogram);

        let mut expected = String::new();
        let labels = [
            "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
            "+Inf",
        ];
        for (index, le) in labels.iter().enumerate() {
            let cumulative = 2 * (index + 1);
            expected.push_str(&format!(
                "h_bucket{{domain=\"a\",le=\"{le}\"}} {cumulative}\n"
            ));
        }
        expected.push_str("h_sum{domain=\"a\"} 98.882\nh_count{domain=\"a\"} 26\n");
        assert_eq!(out.finish(), expected);
    }
}
