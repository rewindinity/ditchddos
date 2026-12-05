use super::files::{check_collision, copy_into_place, join_error};
use super::{Feeds, HeldResult, Outcome, RunRecord, StateKey, Trigger, signed_delta, unix_now};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use tracing::info;

impl Feeds {
    /// "Apply anyway" for a result the shrink guard held.
    pub async fn apply_held(&self, name: &str) -> Result<RunRecord, String> {
        self.require_fetching()?;
        if self.is_agent_source(name) {
            return self.apply_held_agent(name).await;
        }
        let (config, source) = self.source(name)?;
        let lock = self.run_lock(name);
        let _running = lock.lock().await;
        let before = self.state(name);
        let held = before
            .held
            .clone()
            .ok_or_else(|| format!("`{name}` has no held result"))?;
        let started_at = unix_now();
        let clock = Instant::now();
        let (from, to) = (self.held_path(name), self.output_path(&source));
        self.place_held(&StateKey::Source(name.to_owned()), &held, from, to)
            .await?;
        let published = self.publish().await;
        let record = RunRecord {
            started_at,
            duration_ms: u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX),
            trigger: Trigger::ApplyHeld,
            outcome: if published.is_ok() {
                Outcome::Updated
            } else {
                Outcome::Failed
            },
            bytes: 0,
            entries_before: before.entries,
            entries_after: held.entries,
            removed: held.removed,
            invalid_lines: 0,
            error: published.err(),
        };
        self.finish(&config, &source, &record);
        self.save().await;
        info!(feed = %name, entries = held.entries, "Applied a held feed update");
        Ok(record)
    }

    pub(super) async fn place_held(
        &self,
        key: &StateKey,
        held: &HeldResult,
        from: PathBuf,
        to: PathBuf,
    ) -> Result<(), String> {
        check_collision(&to)?;
        let held_file = from.clone();
        let copied = tokio::task::spawn_blocking(move || copy_into_place(&from, &to)).await;
        if let Some(err) = join_error(copied) {
            return Err(format!("could not apply the held result: {err}"));
        }
        let now = unix_now();
        self.update_key(key, |state| {
            state.last_change_entries = signed_delta(held.entries, state.entries);
            state.digest = Some(held.digest.clone());
            state.etag.clone_from(&held.etag);
            state.last_modified.clone_from(&held.last_modified);
            state.entries = held.entries;
            state.prefixes_v4 = held.prefixes_v4;
            state.prefixes_v6 = held.prefixes_v6;
            state.removed = held.removed;
            state.last_change = Some(now);
            state.held = None;
        });
        let _ = fs::remove_file(held_file);
        Ok(())
    }
}
