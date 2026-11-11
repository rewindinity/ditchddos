use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until};
use tracing::{debug, warn};

const QUEUE_PER_CHANNEL: usize = 64;
const MAX_ATTEMPTS: u32 = 5;
const FIRST_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

pub(crate) enum Attempt {
    Sent,
    /// Waits at least this long, and never less than the doubling backoff.
    Retry(Duration, String),
    Failed(String),
}

type Deliver<J> = Arc<dyn Fn(J) -> BoxFuture<'static, Attempt> + Send + Sync>;
type Done = oneshot::Sender<Result<(), String>>;
type Queues<J> = Arc<Mutex<HashMap<String, mpsc::Sender<(J, Option<Done>)>>>>;

/// One queue and task per named channel, sending one message at a time and at most one every
/// `spacing`, so that a slow server holds up no other channel.
pub(crate) struct Outbox<J> {
    kind: &'static str,
    spacing: Duration,
    deliver: Deliver<J>,
    queues: Queues<J>,
}

impl<J> Clone for Outbox<J> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            spacing: self.spacing,
            deliver: Arc::clone(&self.deliver),
            queues: Arc::clone(&self.queues),
        }
    }
}

impl<J: Clone + Send + 'static> Outbox<J> {
    pub(crate) fn new(kind: &'static str, spacing: Duration, deliver: Deliver<J>) -> Self {
        Self {
            kind,
            spacing,
            deliver,
            queues: Arc::default(),
        }
    }

    /// A queue of a channel no longer configured ends once it has sent what it holds.
    pub(crate) fn retain(&self, keep: impl Fn(&str) -> bool) {
        if let Ok(mut queues) = self.queues.lock() {
            queues.retain(|name, _| keep(name));
        }
    }

    pub(crate) fn send(&self, name: &str, job: J) -> bool {
        self.enqueue(name, job, None)
    }

    /// Waits for the delivery, retries included.
    pub(crate) async fn send_and_wait(&self, name: &str, job: J) -> Result<(), String> {
        let (done, delivered) = oneshot::channel();
        if !self.enqueue(name, job, Some(done)) {
            return Err(format!("the queue of this {} channel is full", self.kind));
        }
        delivered
            .await
            .unwrap_or_else(|_| Err("the message was dropped".to_string()))
    }

    fn enqueue(&self, name: &str, job: J, done: Option<Done>) -> bool {
        let Ok(mut queues) = self.queues.lock() else {
            return false;
        };
        let sender = queues
            .entry(name.to_owned())
            .or_insert_with(|| {
                let (sender, jobs) = mpsc::channel(QUEUE_PER_CHANNEL);
                tokio::spawn(self.clone().drain(name.to_owned(), jobs));
                sender
            })
            .clone();
        drop(queues);
        if sender.try_send((job, done)).is_ok() {
            true
        } else {
            warn!(
                kind = self.kind,
                channel = name,
                "The notification queue is full; dropping a message"
            );
            false
        }
    }

    async fn drain(self, name: String, mut jobs: mpsc::Receiver<(J, Option<Done>)>) {
        let mut next_send = Instant::now();
        while let Some((job, done)) = jobs.recv().await {
            let result = self.deliver(&name, job, &mut next_send).await;
            if let Some(done) = done {
                let _ = done.send(result);
            }
        }
    }

    async fn deliver(&self, name: &str, job: J, next_send: &mut Instant) -> Result<(), String> {
        let mut backoff = FIRST_RETRY;
        let mut last_error = String::new();
        for _ in 0..MAX_ATTEMPTS {
            sleep_until(*next_send).await;
            *next_send = Instant::now() + self.spacing;
            match (self.deliver)(job.clone()).await {
                Attempt::Sent => return Ok(()),
                Attempt::Failed(reason) => {
                    warn!(kind = self.kind, channel = name, %reason, "A notification was refused");
                    return Err(reason);
                }
                Attempt::Retry(after, reason) => {
                    debug!(kind = self.kind, channel = name, %reason, "Retrying a notification");
                    last_error = reason;
                    let wait = after.max(backoff).min(MAX_RETRY_AFTER);
                    *next_send = (*next_send).max(Instant::now() + wait);
                    backoff = backoff.saturating_mul(2);
                }
            }
        }
        warn!(kind = self.kind, channel = name, %last_error, "Gave up on a notification after retries");
        Err(last_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test(start_paused = true)]
    async fn transient_failures_are_retried_and_permanent_ones_are_not() {
        let calls = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&calls);
        let outbox: Outbox<&'static str> = Outbox::new(
            "test",
            Duration::from_millis(10),
            Arc::new(move |job| {
                let call = counted.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    match (job, call) {
                        ("flaky", 0) => Attempt::Retry(Duration::ZERO, "busy".into()),
                        ("flaky", _) => Attempt::Sent,
                        _ => Attempt::Failed("no such mailbox".into()),
                    }
                })
            }),
        );

        assert_eq!(outbox.send_and_wait("a", "flaky").await, Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            outbox.send_and_wait("a", "refused").await,
            Err("no such mailbox".to_string())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
