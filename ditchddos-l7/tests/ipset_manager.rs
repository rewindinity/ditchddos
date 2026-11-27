use ditchddos_l7::ipset::{IpSetCategory, IpSetError, IpSetManager};
use ditchddos_l7::layout::DirectoryLayout;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

struct Fixture {
    _tmp: TempDir,
    layout: DirectoryLayout,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("directories");
        Self { _tmp: tmp, layout }
    }

    fn geoip(&self, file: &str, content: &str) {
        write(self.layout.ipsets_geoip_dir(), file, content);
    }

    fn malicious(&self, file: &str, content: &str) {
        write(self.layout.ipsets_malicious_dir(), file, content);
    }

    fn uptime(&self, file: &str, content: &str) {
        write(self.layout.ipsets_uptime_dir(), file, content);
    }

    async fn manager(&self) -> IpSetManager {
        IpSetManager::load_from_layout(&self.layout)
            .await
            .expect("load IP sets")
    }
}

fn write(dir: &Path, file: &str, content: &str) {
    fs::write(dir.join(file), content).expect("write .cidr file");
}

fn write_atomically(dir: &Path, file: &str, content: &str) {
    let tmp = dir.join(format!("{file}.tmp"));
    fs::write(&tmp, content).expect("write temporary file");
    fs::rename(tmp, dir.join(file)).expect("rename into place");
}

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("valid test IP")
}

#[tokio::test]
async fn loads_every_category_from_its_directory() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n2001:db8:1::/48\n");
    fixture.geoip("DE.cidr", "198.51.100.0/24\n");
    fixture.malicious("spamhaus.cidr", "192.0.2.128/25 ; SBL1\n");
    fixture.malicious("tor_exit.cidr", "203.0.113.5\n");
    fixture.uptime("betterstack.cidr", "192.0.2.7\n");

    let manager = fixture.manager().await;
    let snapshot = manager.load();

    let bad = snapshot.lookup(ip("192.0.2.200"));
    assert_eq!(bad.country(), Some("PL"));
    assert!(bad.is_malicious());
    assert!(bad.contains("spamhaus.cidr"));
    assert!(!bad.is_uptime_monitor());

    let monitor = snapshot.lookup(ip("192.0.2.7"));
    assert_eq!(monitor.country(), Some("PL"));
    assert!(monitor.is_uptime_monitor());
    assert!(monitor.contains("betterstack"));

    assert_eq!(snapshot.lookup(ip("2001:db8:1::1")).country(), Some("PL"));
    assert_eq!(snapshot.lookup(ip("198.51.100.1")).country(), Some("DE"));

    let unlisted_country = snapshot.lookup(ip("203.0.113.5"));
    assert_eq!(unlisted_country.country(), None);
    assert!(unlisted_country.is_malicious());

    assert_eq!(snapshot.lookup(ip("8.8.8.8")).sets().count(), 0);
    assert_eq!(snapshot.generation(), 1);
}

#[tokio::test]
async fn reports_per_file_subnet_counts_for_the_panel() {
    let fixture = Fixture::new();
    fixture.geoip(
        "pl.cidr",
        "192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32\nbogus\n",
    );
    fixture.malicious("list.cidr", "203.0.113.0/24\n203.0.113.0/24\n");

    let manager = fixture.manager().await;
    let snapshot = manager.snapshot();
    let sets = snapshot.sets();
    assert_eq!(sets.len(), 2);

    assert_eq!(sets[0].category, IpSetCategory::GeoIp);
    assert_eq!(sets[0].name, "PL");
    assert_eq!(
        sets[0].path,
        fixture.layout.ipsets_geoip_dir().join("pl.cidr")
    );
    assert_eq!((sets[0].ipv4_prefixes, sets[0].ipv6_prefixes), (2, 1));
    assert_eq!(sets[0].invalid_lines, 1);

    assert_eq!(sets[1].category, IpSetCategory::Malicious);
    assert_eq!(sets[1].name, "list");
    assert_eq!((sets[1].ipv4_prefixes, sets[1].ipv6_prefixes), (1, 0));

    assert_eq!(snapshot.prefix_counts(), (3, 1));
}

#[tokio::test]
async fn no_ipset_files_is_a_valid_empty_state() {
    let fixture = Fixture::new();

    let manager = fixture.manager().await;

    assert!(manager.load().sets().is_empty());
    assert_eq!(manager.load().lookup(ip("192.0.2.1")).country(), None);
}

#[tokio::test]
async fn only_visible_cidr_files_are_loaded() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    fixture.geoip("UPPER.CIDR", "198.51.100.0/24\n");
    fixture.geoip("README.txt", "this is not a list\n");
    fixture.geoip("noextension", "not a list\n");
    fixture.geoip("PL.cidr.tmp", "not a list\n");
    fixture.geoip(".#PL.cidr", "not a list\n");
    fs::create_dir(fixture.layout.ipsets_geoip_dir().join("nested.cidr")).expect("mkdir");
    write(
        &fixture.layout.ipsets_geoip_dir().join("nested.cidr"),
        "DE.cidr",
        "203.0.113.0/24\n",
    );

    let manager = fixture.manager().await;

    let names: Vec<_> = manager
        .load()
        .sets()
        .iter()
        .map(|s| s.name.clone())
        .collect();
    assert_eq!(names, ["PL", "UPPER"]);
}

#[tokio::test]
async fn files_with_real_world_formatting_load_fully() {
    let fixture = Fixture::new();
    fixture.malicious(
        "drop.cidr",
        "\u{feff}; Spamhaus DROP List 2026/11/01\r\n\
         ; Copyright 2026\r\n\
         1.10.16.0/20 ; SBL256894\r\n\
         2.56.192.0/22 ; SBL459831\r\n",
    );
    let latin1_comment: &[u8] = b"# Liste de r\xe9seaux\n192.0.2.0/24\n";
    fs::write(
        fixture.layout.ipsets_malicious_dir().join("latin1.cidr"),
        latin1_comment,
    )
    .expect("write");

    let manager = fixture.manager().await;

    assert!(manager.load().lookup(ip("1.10.20.1")).contains("drop"));
    assert!(manager.load().lookup(ip("2.56.195.255")).contains("drop"));
    assert!(manager.load().lookup(ip("192.0.2.1")).contains("latin1"));
    assert!(manager.load().sets().iter().all(|s| s.invalid_lines == 0));
}

#[tokio::test]
async fn same_stem_in_two_categories_is_allowed() {
    let fixture = Fixture::new();
    fixture.malicious("shared.cidr", "192.0.2.0/24\n");
    fixture.uptime("shared.cidr", "198.51.100.0/24\n");

    let manager = fixture.manager().await;

    assert!(manager.load().lookup(ip("192.0.2.1")).is_malicious());
    assert!(!manager.load().lookup(ip("192.0.2.1")).is_uptime_monitor());
    assert!(
        manager
            .load()
            .lookup(ip("198.51.100.1"))
            .is_uptime_monitor()
    );
}

#[tokio::test]
async fn reload_applies_additions_changes_and_removals_without_a_restart() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    fixture.malicious("old.cidr", "198.51.100.0/24\n");
    let manager = fixture.manager().await;
    assert_eq!(manager.load().lookup(ip("192.0.2.1")).country(), Some("PL"));
    assert!(manager.load().lookup(ip("198.51.100.1")).is_malicious());

    fixture.geoip("PL.cidr", "203.0.113.0/24\n");
    fixture.geoip("DE.cidr", "192.0.2.0/25\n");
    fs::remove_file(fixture.layout.ipsets_malicious_dir().join("old.cidr")).expect("remove");
    fixture.uptime("hetrixtools.cidr", "2001:db8::1\n");

    let report = manager.reload().await.expect("reload");

    assert_eq!(report.generation, 2);
    assert_eq!(report.sets, 3);
    assert_eq!(report.ipv4_prefixes, 2);
    assert_eq!(report.ipv6_prefixes, 1);
    assert_eq!(report.invalid_lines, 0);

    let snapshot = manager.load();
    assert_eq!(snapshot.generation(), 2);
    assert_eq!(snapshot.lookup(ip("203.0.113.1")).country(), Some("PL"));
    assert_eq!(snapshot.lookup(ip("192.0.2.1")).country(), Some("DE"));
    assert_eq!(snapshot.lookup(ip("192.0.2.200")).country(), None);
    assert!(!snapshot.lookup(ip("198.51.100.1")).is_malicious());
    assert!(snapshot.lookup(ip("2001:db8::1")).is_uptime_monitor());
}

fn backdate(dir: &Path) {
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            backdate(&path);
        } else {
            fs::File::options()
                .append(true)
                .open(&path)
                .and_then(|file| file.set_modified(old))
                .expect("backdate");
        }
    }
}

#[tokio::test]
async fn a_reload_with_no_changed_file_keeps_the_snapshot() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    backdate(fixture.layout.base_dir());
    let manager = fixture.manager().await;
    let held = manager.snapshot();

    let report = manager.reload().await.expect("reload");
    assert_eq!(report.generation, 1);
    assert!(Arc::ptr_eq(&held, &manager.snapshot()));

    fixture.geoip("PL.cidr", "198.51.100.0/24\n");
    backdate(fixture.layout.base_dir());
    assert_eq!(manager.reload().await.expect("reload").generation, 2);
    assert_eq!(
        manager.load().lookup(ip("198.51.100.1")).country(),
        Some("PL")
    );
}

#[tokio::test]
async fn clones_share_reloaded_state() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    let manager = fixture.manager().await;
    let clone = manager.clone();

    fixture.geoip("PL.cidr", "198.51.100.0/24\n");
    manager.reload().await.expect("reload");

    assert_eq!(clone.load().generation(), 2);
    assert_eq!(
        clone.load().lookup(ip("198.51.100.1")).country(),
        Some("PL")
    );
}

#[tokio::test]
async fn in_flight_snapshot_is_unaffected_by_a_reload() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    let manager = fixture.manager().await;

    let held = manager.snapshot();
    fixture.geoip("PL.cidr", "198.51.100.0/24\n");
    manager.reload().await.expect("reload");

    assert_eq!(held.generation(), 1);
    assert_eq!(held.lookup(ip("192.0.2.1")).country(), Some("PL"));
    assert_eq!(held.lookup(ip("198.51.100.1")).country(), None);
    assert_eq!(manager.load().lookup(ip("192.0.2.1")).country(), None);
}

async fn assert_reload_keeps_active_sets(manager: &IpSetManager, err: &IpSetError) {
    let snapshot = manager.load();
    assert_eq!(snapshot.generation(), 1, "reload error was {err}");
    assert_eq!(snapshot.lookup(ip("192.0.2.1")).country(), Some("PL"));
    assert!(snapshot.lookup(ip("198.51.100.1")).is_malicious());
}

async fn protected_fixture() -> (Fixture, IpSetManager) {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    fixture.malicious("spamhaus.cidr", "198.51.100.0/24\n");
    let manager = fixture.manager().await;
    (fixture, manager)
}

#[tokio::test]
async fn failed_reload_of_a_garbage_file_keeps_the_active_sets_then_recovers() {
    let (fixture, manager) = protected_fixture().await;

    fixture.malicious(
        "spamhaus.cidr",
        "<html>\n<body>503 Service Unavailable</body>\n</html>\n",
    );
    let err = manager.reload().await.unwrap_err();

    match &err {
        IpSetError::NoValidEntries {
            path,
            invalid_lines,
            first_invalid,
        } => {
            assert!(path.ends_with("spamhaus.cidr"));
            assert_eq!(*invalid_lines, 3);
            assert_eq!(first_invalid.line, 1);
            assert_eq!(first_invalid.text, "<html>");
        }
        other => panic!("unexpected error: {other}"),
    }
    assert_reload_keeps_active_sets(&manager, &err).await;

    fixture.malicious("spamhaus.cidr", "203.0.113.0/24\n");
    let report = manager.reload().await.expect("recovery reload");

    assert_eq!(report.generation, 2);
    assert!(manager.load().lookup(ip("203.0.113.1")).is_malicious());
}

#[tokio::test]
async fn emptied_list_is_applied_because_it_may_be_intentional() {
    let (fixture, manager) = protected_fixture().await;

    fixture.malicious("spamhaus.cidr", "# no entries this week\n");
    manager.reload().await.expect("reload");

    assert!(!manager.load().lookup(ip("198.51.100.1")).is_malicious());
}

#[tokio::test]
async fn failed_reload_when_a_directory_vanishes_keeps_the_active_sets() {
    let (fixture, manager) = protected_fixture().await;

    fs::remove_dir_all(fixture.layout.ipsets_uptime_dir()).expect("remove dir");
    let err = manager.reload().await.unwrap_err();

    assert!(matches!(err, IpSetError::ReadDir { .. }), "{err}");
    assert_reload_keeps_active_sets(&manager, &err).await;
}

#[cfg(unix)]
#[tokio::test]
async fn failed_reload_on_a_dangling_symlink_keeps_the_active_sets() {
    let (fixture, manager) = protected_fixture().await;

    std::os::unix::fs::symlink(
        fixture.layout.base_dir().join("gone.cidr"),
        fixture.layout.ipsets_malicious_dir().join("linked.cidr"),
    )
    .expect("symlink");
    let err = manager.reload().await.unwrap_err();

    assert!(matches!(err, IpSetError::ReadFile { .. }), "{err}");
    assert_reload_keeps_active_sets(&manager, &err).await;
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_lists_are_followed() {
    let fixture = Fixture::new();
    let target = fixture.layout.base_dir().join("downloaded.list");
    fs::write(&target, "192.0.2.0/24\n").expect("write target");
    std::os::unix::fs::symlink(&target, fixture.layout.ipsets_geoip_dir().join("PL.cidr"))
        .expect("symlink");

    let manager = fixture.manager().await;

    assert_eq!(manager.load().lookup(ip("192.0.2.1")).country(), Some("PL"));
}

#[tokio::test]
async fn names_differing_only_by_case_are_rejected_as_ambiguous() {
    let (fixture, manager) = protected_fixture().await;

    fixture.geoip("pl.cidr", "203.0.113.0/24\n");
    let err = manager.reload().await.unwrap_err();

    match &err {
        IpSetError::DuplicateSet {
            name,
            first,
            second,
        } => {
            assert_eq!(name, "PL");
            assert_ne!(first, second);
        }
        other => panic!("unexpected error: {other}"),
    }
    assert_reload_keeps_active_sets(&manager, &err).await;

    let fresh = IpSetManager::load_from_layout(&fixture.layout).await;
    assert!(matches!(fresh, Err(IpSetError::DuplicateSet { .. })));
}

#[tokio::test]
async fn concurrent_reloads_are_serialized() {
    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", "192.0.2.0/24\n");
    let manager = fixture.manager().await;

    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let manager = manager.clone();
            tokio::spawn(async move { manager.reload().await.expect("reload").generation })
        })
        .collect();

    let mut generations = Vec::new();
    for task in tasks {
        generations.push(task.await.expect("join"));
    }
    generations.sort_unstable();

    assert_eq!(generations, (2..=17).collect::<Vec<u64>>());
    assert_eq!(manager.load().generation(), 17);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_only_ever_see_complete_snapshots_during_reloads() {
    const FIRST: &str = "192.0.2.0/24\n198.51.100.0/24\n";
    const SECOND: &str = "# moved\n203.0.113.0/24\n2001:db8::/32\n";

    let fixture = Fixture::new();
    fixture.geoip("PL.cidr", FIRST);
    let manager = fixture.manager().await;
    let stop = Arc::new(AtomicBool::new(false));

    let readers: Vec<_> = (0..4)
        .map(|_| {
            let manager = manager.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let (a, b, c, d) = (
                    ip("192.0.2.1"),
                    ip("198.51.100.1"),
                    ip("203.0.113.1"),
                    ip("2001:db8::1"),
                );
                let mut checks = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let snapshot = manager.load();
                    let first = snapshot.lookup(a).country().is_some();
                    assert_eq!(first, snapshot.lookup(b).country().is_some());
                    assert_eq!(!first, snapshot.lookup(c).country().is_some());
                    assert_eq!(!first, snapshot.lookup(d).country().is_some());
                    checks += 1;
                }
                checks
            })
        })
        .collect();

    for round in 0..40 {
        let content = if round % 2 == 0 { SECOND } else { FIRST };
        write_atomically(fixture.layout.ipsets_geoip_dir(), "PL.cidr", content);
        manager.reload().await.expect("reload");
    }

    stop.store(true, Ordering::Relaxed);
    let mut total_checks = 0;
    for reader in readers {
        total_checks += reader
            .join()
            .expect("reader must not observe a torn snapshot");
    }

    assert!(total_checks > 0);
    assert_eq!(manager.load().generation(), 41);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_list_loads_and_answers_correctly() {
    let fixture = Fixture::new();
    let mut content = String::new();
    for a in 1..=64 {
        for b in 0..=255 {
            for c in (0..=255).step_by(4) {
                content.push_str(&format!("{a}.{b}.{c}.0/24\n"));
            }
        }
    }
    fixture.malicious("big.cidr", &content);

    let manager = fixture.manager().await;

    assert_eq!(manager.load().prefix_counts(), (64 * 256 * 64, 0));
    assert!(manager.load().lookup(ip("64.255.252.255")).is_malicious());
    assert!(!manager.load().lookup(ip("64.255.253.0")).is_malicious());
    assert!(!manager.load().lookup(ip("65.0.0.0")).is_malicious());
}
