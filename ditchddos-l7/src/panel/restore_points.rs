use super::Panel;
use crate::cluster::files::atomic_write_private;
use crate::server::admin::Refusal;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub(crate) const DIR: &str = "backups";
const SUFFIX: &str = ".tar.gz";
const CHECK_EVERY: Duration = Duration::from_secs(60);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Origin {
    Automatic,
    Manual,
}

impl Origin {
    const fn label(self) -> &'static str {
        match self {
            Self::Automatic => "auto",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct RestorePoint {
    pub(super) name: String,
    pub(super) created: u64,
    pub(super) origin: Origin,
    pub(super) bytes: u64,
}

/// Only names this module writes, `<unix seconds>-<auto|manual>.tar.gz`, so a name taken from a
/// URL can never leave the directory.
fn parse_name(name: &str) -> Option<(u64, Origin)> {
    let stem = name.strip_suffix(SUFFIX)?;
    let (created, origin) = stem.split_once('-')?;
    if created.is_empty() || !created.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let origin = match origin {
        "auto" => Origin::Automatic,
        "manual" => Origin::Manual,
        _ => return None,
    };
    Some((created.parse().ok()?, origin))
}

fn list_dir(dir: &Path) -> Vec<RestorePoint> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut points: Vec<RestorePoint> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (created, origin) = parse_name(&name)?;
            let bytes = entry.metadata().ok().filter(|meta| meta.is_file())?.len();
            Some(RestorePoint {
                name,
                created,
                origin,
                bytes,
            })
        })
        .collect();
    points.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| b.name.cmp(&a.name)));
    points
}

/// Leaves the newest `keep` automatic points. Points made by hand are never pruned.
fn prune(dir: &Path, keep: usize) -> std::io::Result<()> {
    for point in list_dir(dir)
        .into_iter()
        .filter(|point| point.origin == Origin::Automatic)
        .skip(keep)
    {
        std::fs::remove_file(dir.join(&point.name))?;
    }
    Ok(())
}

/// Whether an automatic point is due, given the newest one and the interval.
fn due(newest_automatic: Option<u64>, every_hours: u32, now: u64) -> bool {
    every_hours > 0
        && newest_automatic
            .is_none_or(|created| now.saturating_sub(created) >= u64::from(every_hours) * 3600)
}

impl Panel {
    fn restore_dir(&self) -> PathBuf {
        self.context.layout.state_dir().join(DIR)
    }

    pub(super) fn restore_points(&self) -> serde_json::Value {
        let config = self.context.engine.load();
        let points = list_dir(&self.restore_dir());
        let next_automatic = (config.panel.backups.every_hours > 0).then(|| {
            points
                .iter()
                .find(|point| point.origin == Origin::Automatic)
                .map_or_else(unix_now, |point| {
                    point.created + u64::from(config.panel.backups.every_hours) * 3600
                })
        });
        serde_json::json!({
            "schedule": config.panel.backups,
            "points": points,
            "next_automatic": next_automatic,
        })
    }

    /// Restore points keep their secrets: they never leave this node's state directory unless an
    /// administrator downloads one, the same trust as `config.json` beside them.
    pub(super) async fn create_restore_point(
        &self,
        origin: Origin,
    ) -> Result<RestorePoint, Refusal> {
        let schedule = self.context.engine.load().panel.backups.clone();
        let archive = self
            .export_archive(false, schedule.include_sets, schedule.include_templates)
            .await?;
        let dir = self.restore_dir();
        let mut created = unix_now();
        // Two points in one second would otherwise share a name.
        while list_dir(&dir)
            .iter()
            .any(|point| point.created == created && point.origin == origin)
        {
            created += 1;
        }
        let name = format!("{created}-{}{SUFFIX}", origin.label());
        let bytes = archive.len() as u64;
        let path = dir.join(&name);
        let keep = schedule.keep as usize;
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&dir)?;
            atomic_write_private(&path, &archive)?;
            prune(&dir, keep)
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::internal)?;
        Ok(RestorePoint {
            name,
            created,
            origin,
            bytes,
        })
    }

    pub(super) async fn read_restore_point(&self, name: &str) -> Result<Vec<u8>, Refusal> {
        if parse_name(name).is_none() {
            return Err(Refusal::not_found("no restore point with that name"));
        }
        tokio::fs::read(self.restore_dir().join(name))
            .await
            .map_err(|_| Refusal::not_found("no restore point with that name"))
    }

    pub(super) async fn delete_restore_point(
        &self,
        name: &str,
    ) -> Result<serde_json::Value, Refusal> {
        if parse_name(name).is_none() {
            return Err(Refusal::not_found("no restore point with that name"));
        }
        tokio::fs::remove_file(self.restore_dir().join(name))
            .await
            .map_err(|_| Refusal::not_found("no restore point with that name"))?;
        Ok(self.restore_points())
    }

    pub(super) async fn save_backup_schedule(
        &self,
        schedule: crate::config::BackupScheduleConfig,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            config.panel.backups = schedule;
            Ok(())
        })
        .await?;
        let keep = self.context.engine.load().panel.backups.keep as usize;
        let dir = self.restore_dir();
        tokio::task::spawn_blocking(move || prune(&dir, keep))
            .await
            .map_err(Refusal::internal)?
            .map_err(Refusal::internal)?;
        Ok(self.restore_points())
    }

    async fn automatic_tick(&self) {
        let every_hours = self.context.engine.load().panel.backups.every_hours;
        let newest = list_dir(&self.restore_dir())
            .into_iter()
            .find(|point| point.origin == Origin::Automatic)
            .map(|point| point.created);
        if !due(newest, every_hours, unix_now()) {
            return;
        }
        match self.create_restore_point(Origin::Automatic).await {
            Ok(point) => info!(name = %point.name, bytes = point.bytes, "Wrote a restore point"),
            Err(Refusal(_, error)) => warn!(%error, "Could not write a restore point"),
        }
    }
}

pub(super) fn spawn_schedule(
    panel: Arc<Panel>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            panel.automatic_tick().await;
            tokio::select! {
                () = tokio::time::sleep(CHECK_EVERY) => {}
                _ = shutdown.changed() => return,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_this_module_writes_are_accepted() {
        assert_eq!(
            parse_name("1700000000-auto.tar.gz"),
            Some((1_700_000_000, Origin::Automatic))
        );
        assert_eq!(parse_name("5-manual.tar.gz"), Some((5, Origin::Manual)));
        for bad in [
            "../1-auto.tar.gz",
            "1-auto.tar",
            "-auto.tar.gz",
            "1-other.tar.gz",
            "1a-auto.tar.gz",
            "1-auto.tar.gz/..",
        ] {
            assert_eq!(parse_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_point_is_due_once_the_interval_has_passed() {
        assert!(!due(None, 0, 100));
        assert!(due(None, 1, 100));
        assert!(!due(Some(100), 1, 100 + 3599));
        assert!(due(Some(100), 1, 100 + 3600));
    }

    #[test]
    fn pruning_keeps_the_newest_automatic_points_and_every_manual_one() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        for name in [
            "1-auto.tar.gz",
            "2-auto.tar.gz",
            "3-auto.tar.gz",
            "1-manual.tar.gz",
            "notes.txt",
        ] {
            std::fs::write(tmp.path().join(name), b"x").expect("write");
        }

        prune(tmp.path(), 2).expect("prune");

        let left: Vec<String> = list_dir(tmp.path())
            .into_iter()
            .map(|point| point.name)
            .collect();
        assert_eq!(left, ["3-auto.tar.gz", "2-auto.tar.gz", "1-manual.tar.gz"]);
        assert!(tmp.path().join("notes.txt").exists());
    }
}
