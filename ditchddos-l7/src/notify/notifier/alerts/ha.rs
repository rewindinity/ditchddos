use crate::config::NotificationEvent;
use crate::notify::NodeReport;
use crate::notify::discord::{COLOR_ALERT, COLOR_RESOLVED, COLOR_WARNING, escape_markdown};
use crate::notify::notifier::{Book, Outgoing, alert};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Who holds one shared address, as told last and as seen last.
#[derive(Debug, Default)]
pub(in crate::notify::notifier) struct Holders {
    told: Option<BTreeSet<String>>,
    seen: BTreeSet<String>,
}

impl Book {
    /// Tells of a change once two polls in a row agree on it, as an address on its way is with
    /// nobody, or with two nodes, for a moment.
    pub(in crate::notify::notifier) fn ha_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut holders: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
        for (url, report) in reports {
            let Ok(report) = report else { continue };
            match &report.ha {
                Some(ha) => {
                    for shared in &ha.addresses {
                        let held = holders.entry(shared.address).or_default();
                        if shared.held {
                            held.insert(report.node_id.clone());
                        }
                    }
                    self.ha
                        .insert(url.clone(), (now, report.node_id.clone(), (**ha).clone()));
                }
                None => {
                    self.ha.remove(url);
                }
            }
        }
        self.ha
            .retain(|url, _| reports.iter().any(|(name, _)| name == url));
        // A node that does not answer may hold what nobody else does.
        let silent = reports
            .iter()
            .any(|(url, report)| report.is_err() && self.ha.contains_key(url));
        self.ha_holders
            .retain(|address, _| holders.contains_key(address) || silent);

        let mut outgoing = Vec::new();
        for (address, nodes) in holders {
            let known = self.ha_holders.entry(address).or_default();
            let settled = known.seen == nodes;
            known.seen.clone_from(&nodes);
            if !settled || (nodes.is_empty() && silent) || known.told.as_ref() == Some(&nodes) {
                continue;
            }
            let first = known.told.replace(nodes.clone()).is_none();
            if first && nodes.len() == 1 {
                continue;
            }
            let names = nodes
                .iter()
                .map(|node| escape_markdown(node, 100))
                .collect::<Vec<_>>()
                .join(", ");
            let (color, urgent) = match nodes.len() {
                0 => (COLOR_ALERT, true),
                1 => (COLOR_RESOLVED, false),
                _ => (COLOR_WARNING, true),
            };
            let count = nodes.len();
            outgoing.push(alert(
                NotificationEvent::HaChanged,
                None,
                color,
                urgent,
                move |l| {
                    let values: [(&str, &dyn std::fmt::Display); 2] =
                        [("address", &address), ("node", &names)];
                    match count {
                        0 => (
                            l.trf("No node holds {address}", &values),
                            l.tr("The shared address is on none of the nodes, so what points at it is down. Check keepalived and `ditchddos ha status` on each node.").to_string(),
                        ),
                        1 => (
                            l.trf("{node} now holds {address}", &values),
                            l.tr("The shared address moved. Connections that were open on the other node were cut.").to_string(),
                        ),
                        _ => (
                            l.trf("Several nodes hold {address}", &values),
                            l.trf("{node} all have the shared address, so they do not hear each other. Check that VRRP (IP protocol 112) passes between them.", &values),
                        ),
                    }
                },
            ));
        }
        outgoing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defense::ha::{HaReport, SharedAddress};

    fn report(node: &str, held: bool) -> (String, Result<NodeReport, String>) {
        let ha = HaReport {
            draining: false,
            addresses: vec![SharedAddress {
                address: "203.0.113.10".parse().expect("address"),
                held,
            }],
            networks: Vec::new(),
            announced: false,
        };
        let mut report: NodeReport = serde_json::from_value(serde_json::json!({
            "node_id": node, "incidents": [], "xdp_active": false, "xdp_enforced": null,
            "telemetry_failing": false, "certificates": [],
        }))
        .expect("a report");
        report.ha = Some(Box::new(ha));
        (format!("https://{node}"), Ok(report))
    }

    #[test]
    fn a_move_a_gap_and_a_split_are_told_once_they_last() {
        let mut book = Book::default();
        let mut poll =
            |a: bool, b: bool| book.ha_alerts(&[report("a", a), report("b", b)], 1).len();
        assert_eq!([poll(true, false), poll(true, false)], [0, 0], "as found");
        assert_eq!(poll(false, false), 0, "on its way");
        assert_eq!([poll(false, true), poll(false, true)], [0, 1], "moved");
        assert_eq!([poll(true, true), poll(true, true)], [0, 1], "split");
        assert_eq!([poll(true, true), poll(false, false)], [0, 0]);
        assert_eq!([poll(false, false), poll(false, false)], [1, 0], "gone");
        let silent = ("https://a".to_string(), Err("timed out".to_string()));
        for _ in 0..3 {
            assert!(
                book.ha_alerts(&[silent.clone(), report("b", false)], 1)
                    .is_empty()
            );
        }
    }
}
