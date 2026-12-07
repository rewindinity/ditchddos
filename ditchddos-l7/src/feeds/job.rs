use std::sync::Mutex;

const MAX_ERRORS_SHOWN: usize = 5;

/// `PL: reason; DE: reason; and 3 more`.
pub(super) fn summarize_errors<R>(
    results: &[R],
    entry: impl Fn(&R) -> (&str, Option<&str>),
) -> Option<String> {
    let failed: Vec<String> = results
        .iter()
        .filter_map(|result| {
            let (label, error) = entry(result);
            Some(format!("{label}: {}", error?))
        })
        .collect();
    if failed.is_empty() {
        return None;
    }
    let mut text = failed
        .iter()
        .take(MAX_ERRORS_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if failed.len() > MAX_ERRORS_SHOWN {
        text.push_str(&format!("; and {} more", failed.len() - MAX_ERRORS_SHOWN));
    }
    Some(text)
}

/// One RIPEstat job at a time, and its progress for the panel.
pub(super) struct JobSlot<P> {
    lock: tokio::sync::Mutex<()>,
    progress: Mutex<Option<P>>,
}

impl<P> Default for JobSlot<P> {
    fn default() -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            progress: Mutex::new(None),
        }
    }
}

impl<P: Clone + Default> JobSlot<P> {
    pub(super) async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lock.lock().await
    }

    pub(super) fn running(&self) -> bool {
        self.lock.try_lock().is_err()
    }

    pub(super) fn begin(&self, progress: P) {
        *self.progress.lock().expect("progress lock") = Some(progress);
    }

    pub(super) fn update(&self, change: impl FnOnce(&mut P)) {
        let mut progress = self.progress.lock().expect("progress lock");
        change(progress.get_or_insert_with(P::default));
    }

    pub(super) fn progress(&self) -> Option<P> {
        self.progress.lock().expect("progress lock").clone()
    }
}
