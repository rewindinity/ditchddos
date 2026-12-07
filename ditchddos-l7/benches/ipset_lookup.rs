//! Probes are random so that the figures include the cache misses a real traffic mix causes.

use criterion::{Criterion, criterion_group, criterion_main};
use ditchddos_l7::ipset::IpSetManager;
use ditchddos_l7::layout::DirectoryLayout;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::runtime::Runtime;

const COUNTRIES: usize = 249;
const PROBES: usize = 1 << 20;

struct Scale {
    geoip_v4: usize,
    geoip_v6: usize,
    malicious_v4: usize,
    monitors_v4: usize,
}

const FULL_SCALE: Scale = Scale {
    geoip_v4: 500_000,
    geoip_v6: 200_000,
    malicious_v4: 100_000,
    monitors_v4: 1_000,
};

/// `cargo test --all-targets` also runs this binary, in debug mode.
const SMOKE_SCALE: Scale = Scale {
    geoip_v4: 500,
    geoip_v6: 200,
    malicious_v4: 100,
    monitors_v4: 10,
};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn ipv4(&mut self) -> Ipv4Addr {
        Ipv4Addr::from(self.next() as u32)
    }

    fn ipv6(&mut self) -> Ipv6Addr {
        let high = (0x2u128 << 124) | (u128::from(self.next()) << 60);
        Ipv6Addr::from(high | u128::from(self.next() >> 4))
    }
}

fn ipv4_prefix_len(rng: &mut XorShift) -> u8 {
    match rng.next() % 100 {
        0..=54 => 24,
        55..=74 => 22 + (rng.next() % 2) as u8,
        75..=94 => 16 + (rng.next() % 6) as u8,
        _ => 25 + (rng.next() % 8) as u8,
    }
}

fn ipv6_prefix_len(rng: &mut XorShift) -> u8 {
    match rng.next() % 100 {
        0..=59 => 48,
        60..=84 => 32 + (rng.next() % 16) as u8,
        _ => 49 + (rng.next() % 16) as u8,
    }
}

fn write_lists(dir: &Path, lists: &[(String, String)]) {
    for (name, content) in lists {
        fs::write(dir.join(format!("{name}.cidr")), content).expect("write list");
    }
}

fn generate_lists(layout: &DirectoryLayout, scale: &Scale, rng: &mut XorShift) {
    let mut countries = vec![String::new(); COUNTRIES];
    for _ in 0..scale.geoip_v4 {
        let index = (rng.next() as usize) % COUNTRIES;
        let (ip, len) = (rng.ipv4(), ipv4_prefix_len(rng));
        writeln!(countries[index], "{ip}/{len}").expect("write to string");
    }
    for _ in 0..scale.geoip_v6 {
        let index = (rng.next() as usize) % COUNTRIES;
        let (ip, len) = (rng.ipv6(), ipv6_prefix_len(rng));
        writeln!(countries[index], "{ip}/{len}").expect("write to string");
    }
    let countries: Vec<_> = countries
        .into_iter()
        .enumerate()
        .map(|(index, content)| (format!("C{index:03}"), content))
        .collect();
    write_lists(layout.ipsets_geoip_dir(), &countries);

    let mut malicious = vec![String::new(); 4];
    for _ in 0..scale.malicious_v4 {
        let index = (rng.next() as usize) % malicious.len();
        let ip = rng.ipv4();
        writeln!(malicious[index], "{ip}/{}", 24 + rng.next() % 9).expect("write to string");
    }
    let malicious: Vec<_> = malicious
        .into_iter()
        .enumerate()
        .map(|(index, content)| (format!("threat{index}"), content))
        .collect();
    write_lists(layout.ipsets_malicious_dir(), &malicious);

    let mut monitors = String::new();
    for _ in 0..scale.monitors_v4 {
        writeln!(monitors, "{}", rng.ipv4()).expect("write to string");
    }
    write_lists(layout.ipsets_uptime_dir(), &[("monitors".into(), monitors)]);
}

fn lookups(c: &mut Criterion) {
    let measuring = std::env::args().any(|arg| arg == "--bench");
    let scale = if measuring { FULL_SCALE } else { SMOKE_SCALE };

    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
    generate_lists(&layout, &scale, &mut rng);

    let runtime = Runtime::new().expect("tokio runtime");
    let started = Instant::now();
    let manager = runtime
        .block_on(IpSetManager::load_from_layout(&layout))
        .expect("load generated lists");
    let (ipv4_prefixes, ipv6_prefixes) = manager.load().prefix_counts();
    eprintln!(
        "loaded {ipv4_prefixes} IPv4 + {ipv6_prefixes} IPv6 prefixes in {:?}",
        started.elapsed()
    );

    let v4_probes: Vec<IpAddr> = (0..PROBES).map(|_| IpAddr::V4(rng.ipv4())).collect();
    let v6_probes: Vec<IpAddr> = (0..PROBES).map(|_| IpAddr::V6(rng.ipv6())).collect();

    let mut group = c.benchmark_group("ipset_lookup");
    group.measurement_time(Duration::from_secs(5));

    for (name, probes) in [("ipv4", &v4_probes), ("ipv6", &v6_probes)] {
        let snapshot = manager.snapshot();
        let mut cursor = 0;
        group.bench_function(format!("{name}/classify"), |b| {
            b.iter(|| {
                let probe = probes[cursor & (PROBES - 1)];
                cursor = cursor.wrapping_add(1);

                let result = snapshot.lookup(black_box(probe));
                black_box((
                    result.country(),
                    result.is_malicious(),
                    result.is_uptime_monitor(),
                ))
            });
        });

        let mut cursor = 0;
        group.bench_function(format!("{name}/classify_through_manager"), |b| {
            b.iter(|| {
                let probe = probes[cursor & (PROBES - 1)];
                cursor = cursor.wrapping_add(1);

                let guard = manager.load();
                let result = guard.lookup(black_box(probe));
                black_box(result.country());
                black_box((result.is_malicious(), result.is_uptime_monitor()));
            });
        });
    }

    group.finish();
}

/// `asn()` alone, on lookups taken up front: every probe sits in one AS and two groups.
fn asn_names(c: &mut Criterion) {
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("dirs");

    let mut lists = Vec::new();
    let mut groups = [String::new(), String::new()];
    for number in 1..=256u32 {
        let network = format!("10.{}.0.0/16\n", number - 1);
        groups[(number % 2) as usize].push_str(&network);
        lists.push((format!("AS{}", 64_000 + number), network));
    }
    groups[0].push_str("10.0.0.0/8\n");
    lists.push(("group-hosting".into(), groups[0].clone()));
    lists.push(("group-transit".into(), groups[1].clone()));
    write_lists(layout.ipsets_asn_dir(), &lists);

    let runtime = Runtime::new().expect("tokio runtime");
    let manager = runtime
        .block_on(IpSetManager::load_from_layout(&layout))
        .expect("load generated lists");
    let snapshot = manager.snapshot();
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let lookups: Vec<_> = (0..4096)
        .map(|_| {
            let ip = Ipv4Addr::from(0x0A00_0000 | (rng.next() as u32 & 0x00FF_FFFF));
            snapshot.lookup(IpAddr::V4(ip))
        })
        .collect();

    let mut cursor = 0;
    c.bench_function("ipset_lookup/asn", |b| {
        b.iter(|| {
            let lookup = &lookups[cursor & 4095];
            cursor = cursor.wrapping_add(1);
            black_box(black_box(lookup).asn())
        });
    });
}

criterion_group!(benches, lookups, asn_names);
criterion_main!(benches);
