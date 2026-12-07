use crate::config::NotificationEvent;
use crate::notify::NodeReport;
use crate::notify::discord::{COLOR_ALERT, COLOR_WARNING, Message, escape_markdown};
use crate::notify::notifier::messages::nodes_line;
use crate::notify::notifier::{Book, EXPIRY_REPEAT_SECS, EXPIRY_WARNING_SECS, Outgoing};
use std::collections::BTreeMap;

impl Book {
    pub(in crate::notify::notifier) fn certificate_alerts(
        &mut self,
        reports: &[(String, Result<NodeReport, String>)],
        now: u64,
    ) -> Vec<Outgoing> {
        let mut failed: BTreeMap<String, (Vec<String>, String)> = BTreeMap::new();
        let mut expiring: BTreeMap<String, (Vec<String>, i64)> = BTreeMap::new();
        let now_signed = i64::try_from(now).unwrap_or(i64::MAX);

        for (node, report) in reports {
            let Ok(report) = report else {
                continue;
            };
            for status in &report.certificates {
                let key = (node.clone(), status.domain.clone());
                if let (Some(error), Some(attempt)) = (&status.last_error, status.last_attempt)
                    && self.renewal_failures.get(&key) != Some(&attempt)
                {
                    self.renewal_failures.insert(key.clone(), attempt);
                    let entry = failed
                        .entry(status.domain.clone())
                        .or_insert_with(|| (Vec::new(), error.clone()));
                    entry.0.push(node.clone());
                }
                if status.last_error.is_none() {
                    self.renewal_failures.remove(&key);
                }
            }

            let held = report
                .certificates
                .iter()
                .map(|status| (&status.domain, status.expires_at))
                .chain(
                    report
                        .custom_certificates
                        .iter()
                        .map(|custom| (&custom.domain, Some(custom.expires_at))),
                );
            for (domain, expires_at) in held {
                let key = (node.clone(), domain.clone());
                let Some(expires_at) =
                    expires_at.filter(|at| at - now_signed < EXPIRY_WARNING_SECS)
                else {
                    self.expiry_warnings.remove(&key);
                    continue;
                };
                let due = self
                    .expiry_warnings
                    .get(&key)
                    .is_none_or(|at| now.saturating_sub(*at) >= EXPIRY_REPEAT_SECS);
                if due {
                    self.expiry_warnings.insert(key, now);
                    let entry = expiring
                        .entry(domain.clone())
                        .or_insert_with(|| (Vec::new(), expires_at));
                    entry.0.push(node.clone());
                    entry.1 = entry.1.min(expires_at);
                }
            }
        }

        let mut outgoing = Vec::new();
        for (domain, (nodes, error)) in failed {
            let name = escape_markdown(&domain, 200);
            let error = escape_markdown(&error, 1000);
            let nodes = nodes_line(&nodes);
            outgoing.push(Outgoing {
                event: NotificationEvent::CertRenewalFailed,
                domain: Some(domain),
                message: Box::new(move |l| {
                    Message {
                        title: l.trf(
                            "Certificate renewal failed for {domain}",
                            &[("domain", &name)],
                        ),
                        description: error.clone(),
                        color: COLOR_WARNING,
                        mention: true,
                        ..Message::default()
                    }
                    .field(l.tr("Nodes"), nodes.clone(), false)
                }),
            });
        }
        for (domain, (nodes, expires_at)) in expiring {
            let name = escape_markdown(&domain, 200);
            let expired = expires_at <= now_signed;
            let nodes = nodes_line(&nodes);
            outgoing.push(Outgoing {
                event: NotificationEvent::CertExpiring,
                domain: Some(domain),
                message: Box::new(move |l| {
                    let title = if expired {
                        l.trf("Certificate expired for {domain}", &[("domain", &name)])
                    } else {
                        l.trf(
                            "Certificate expires soon for {domain}",
                            &[("domain", &name)],
                        )
                    };
                    Message {
                        title,
                        description: l.trf("Expires <t:{at}:R>.", &[("at", &expires_at)]),
                        color: COLOR_ALERT,
                        mention: true,
                        ..Message::default()
                    }
                    .field(l.tr("Nodes"), nodes.clone(), false)
                }),
            });
        }
        outgoing
    }
}
