//! Keeps DitchDDoS' own files, such as `config.json` with the password hashes and signing keys,
//! out of what a static domain serves, wherever its document root points.

use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, RwLock};

use crate::layout::DirectoryLayout;

/// The kernel's views of processes and devices, the environment of this one among them.
const SYSTEM: [&str; 3] = ["/proc", "/sys", "/dev"];

/// One entry per node this process runs; only tests run more than one.
static PLACES: LazyLock<RwLock<Vec<Place>>> = LazyLock::new(RwLock::default);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// Files directly in here are off limits; an operator's own directory, such as `www`, is not.
    base: PathBuf,
    config: PathBuf,
    trees: Vec<PathBuf>,
    state: PathBuf,
    /// What this node itself keeps in `base` and `state`.
    own: Vec<PathBuf>,
}

impl Place {
    fn of(layout: &DirectoryLayout) -> Self {
        Self {
            base: real(layout.base_dir()),
            config: real(layout.config_file()),
            trees: [
                layout.certs_dir(),
                layout.state_dir(),
                layout.ipsets_dir(),
                layout.agents_dir(),
                layout.templates_dir(),
            ]
            .map(real)
            .to_vec(),
            state: real(layout.state_dir()),
            own: layout.own_files().iter().map(|path| real(path)).collect(),
        }
    }

    fn holds(&self, path: &Path) -> bool {
        path == self.base
            || path.parent() == Some(&self.base) && !path.is_dir()
            || self.trees.iter().any(|tree| path.starts_with(tree))
            || self.is_config(path)
    }

    /// One of [`DirectoryLayout::own_files`], something in one that is a directory, or a copy
    /// beside it such as `activity.jsonl.1`.
    fn is_own(&self, path: &Path) -> bool {
        let copy = |own: &Path| {
            // Without an extension it is a directory or a marker, and `reports.jsonl` no copy of
            // `reports`.
            own.extension().is_some()
                && path.parent() == own.parent()
                && path
                    .file_name()
                    .zip(own.file_name())
                    .is_some_and(|(name, own)| {
                        name.as_encoded_bytes()
                            .strip_prefix(own.as_encoded_bytes())
                            .is_some_and(|rest| rest.starts_with(b"."))
                    })
        };
        self.own
            .iter()
            .any(|own| path.starts_with(own) || copy(own))
    }

    /// The configuration, and copies of it beside it such as `config.json.bak`.
    fn is_config(&self, path: &Path) -> bool {
        let name = |path: &Path| {
            path.file_name()
                .map(|name| name.as_encoded_bytes().to_vec())
        };
        path.parent() == self.config.parent()
            && name(path)
                .zip(name(&self.config))
                .is_some_and(|(name, config)| {
                    name.strip_prefix(b".")
                        .unwrap_or(&name)
                        .starts_with(&config)
                })
    }

    fn is_below(&self, root: &Path) -> bool {
        self.config.starts_with(root)
            || self.base.starts_with(root)
            || self.trees.iter().any(|tree| tree.starts_with(root))
    }
}

/// Called before the node serves anything.
pub(crate) fn protect(layout: &DirectoryLayout) {
    let place = Place::of(layout);
    let mut places = PLACES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !places.contains(&place) {
        places.push(place);
    }
}

/// Whether the file at this resolved path is one no site may serve.
pub(super) fn is_protected(path: &Path) -> bool {
    SYSTEM.iter().any(|tree| path.starts_with(tree))
        || PLACES
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|place| place.holds(path))
}

/// Whether protected files can be reached from this resolved document root. Any other root needs
/// no look at the files served from it, as the lookup never leaves the root.
pub(super) fn reaches_protected(root: &Path) -> bool {
    is_protected(root)
        || SYSTEM.iter().any(|tree| Path::new(tree).starts_with(root))
        || PLACES
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|place| place.is_below(root))
}

/// Whether an exported event file here would write over the configuration, a certificate or a set
/// this node loads, or a file that steers it, such as the emergency marker. The base directory
/// itself and `state` may hold one under a name of its own.
pub(crate) fn holds_what_is_loaded(path: &Path) -> bool {
    let path = real(path);
    PLACES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|place| {
            place.is_config(&path)
                || place.is_own(&path)
                || place
                    .trees
                    .iter()
                    .any(|tree| *tree != place.state && path.starts_with(tree))
        })
}

/// Refuses a document root from which DitchDDoS' own files could be reached.
pub(crate) fn check_new_root(root: &Path) -> Result<(), String> {
    if root.components().any(|part| part == Component::ParentDir) {
        return Err("the files directory must not contain `..`".to_owned());
    }
    if reaches_protected(&real(root)) {
        return Err(format!(
            "`{}` holds DitchDDoS' own files or the system's; give the site a directory of its own",
            root.display()
        ));
    }
    Ok(())
}

/// Where an open file really is.
#[cfg(target_os = "linux")]
pub(super) fn path_of(file: &std::fs::File) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Resolves the links of as much of `path` as exists.
fn real(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for existing in absolute.ancestors() {
        if let Ok(resolved) = std::fs::canonicalize(existing) {
            return match absolute.strip_prefix(existing) {
                Ok(rest) if !rest.as_os_str().is_empty() => resolved.join(rest),
                _ => resolved,
            };
        }
    }
    absolute
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_files_are_protected_and_a_directory_beside_them_is_not() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = std::fs::canonicalize(tmp.path())
            .expect("canonical")
            .join("node");
        let layout = DirectoryLayout::new(&base);
        layout.ensure_directories().expect("directories");
        std::fs::create_dir_all(base.join("www/certs")).expect("mkdir");
        std::fs::create_dir(tmp.path().join("site")).expect("mkdir");
        std::os::unix::fs::symlink(&base, tmp.path().join("link")).expect("link");
        protect(&layout);

        for file in [
            "config.json",
            "config.json.bak",
            "panel-initial-password",
            "state/activity.jsonl",
            "certs/custom/a.key",
            "ipsets/x.txt",
        ] {
            assert!(is_protected(&base.join(file)), "{file}");
        }
        for file in ["www", "www/index.html", "www/certs/a.pem"] {
            assert!(!is_protected(&base.join(file)), "{file}");
        }
        assert!(is_protected(Path::new("/proc/self/environ")));
        for file in [
            "config.json",
            "certs/custom/a.key",
            "ipsets/geoip/PL.cidr",
            "emergency-off",
            "./emergency-off",
            "setup-token",
            "panel-initial-password",
            "state/bans.json",
            "state/under_attack.json",
            "state/cluster-sync.json",
            "state/activity.jsonl",
            "state/activity.jsonl.1",
            "state/reports/new.jsonl",
        ] {
            assert!(holds_what_is_loaded(&base.join(file)), "{file}");
        }
        for file in [
            "events.jsonl",
            "events",
            "state/events.jsonl",
            "state/events.json",
            "state/reports.jsonl",
            "www/events.jsonl",
        ] {
            assert!(!holds_what_is_loaded(&base.join(file)), "{file}");
        }

        for root in [
            "node",
            "node/state",
            "node/certs/custom",
            "node/state/new",
            "link",
            "",
        ] {
            let root = tmp.path().join(root);
            assert!(check_new_root(&root).is_err(), "{}", root.display());
        }
        for root in ["/", "/proc/self", "/dev", "/srv/../proc"] {
            assert!(check_new_root(Path::new(root)).is_err(), "{root}");
        }
        for root in ["node/www", "link/www", "site", "missing/yet"] {
            let root = tmp.path().join(root);
            assert_eq!(check_new_root(&root), Ok(()), "{}", root.display());
        }
    }

    #[test]
    fn a_configuration_elsewhere_is_protected_with_its_copies_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = std::fs::canonicalize(tmp.path()).expect("canonical");
        let layout = DirectoryLayout::with_config_path(dir.join("base"), dir.join("etc/node.json"));
        layout.ensure_directories().expect("directories");
        protect(&layout);

        assert!(is_protected(&dir.join("etc/node.json")));
        assert!(is_protected(&dir.join("etc/.node.json.tmp")));
        assert!(!is_protected(&dir.join("etc/index.html")));
    }
}
