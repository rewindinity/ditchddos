use super::{Validators, cron, guards};
use crate::ipset::RangeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

/// Two files that differ only in case would hold one set twice, which stops every reload.
pub(super) fn check_collision(path: &Path) -> Result<(), String> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(());
    };
    let name = name.to_string_lossy();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let other = entry.file_name();
        let other = other.to_string_lossy();
        if other != name && other.eq_ignore_ascii_case(&name) {
            return Err(format!(
                "`{other}` already holds a set of that name; remove it or rename the feed"
            ));
        }
    }
    Ok(())
}

pub(super) struct Header {
    lines: Vec<String>,
}

impl Header {
    pub(super) fn new(
        what: String,
        url: &str,
        validators: &Validators,
        fetched_at: u64,
        guarded: &guards::Guarded,
    ) -> Self {
        let mut lines = vec![
            format!("DitchDDoS {what}; the next update replaces this file."),
            format!("source: {url}"),
            format!("fetched_at: {}", rfc3339(fetched_at)),
        ];
        if let Some(etag) = &validators.etag {
            lines.push(format!("etag: {etag}"));
        }
        if let Some(last_modified) = &validators.last_modified {
            lines.push(format!("last_modified: {last_modified}"));
        }
        lines.push(format!(
            "prefixes: {} IPv4, {} IPv6, from {} listed entries",
            guarded.prefixes_v4, guarded.prefixes_v6, guarded.entries
        ));
        Self { lines }
    }
}

#[must_use]
pub fn rfc3339(unix: u64) -> String {
    let at = cron::utc_civil(i64::try_from(unix).unwrap_or(i64::MAX));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year, at.month, at.day, at.hour, at.minute, at.second
    )
}

pub(super) fn join_error<E: std::fmt::Display>(
    result: Result<io::Result<()>, E>,
) -> Option<String> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err.to_string()),
        Err(err) => Some(err.to_string()),
    }
}

/// Hidden while partial, so that a reload never mistakes it for a list.
fn part_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let mut part = std::ffi::OsString::from(".");
    part.push(name);
    part.push(".part");
    Ok(parent.join(part))
}

fn open_part(path: &Path, private: bool) -> io::Result<(PathBuf, File)> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let part = part_path(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let file = options.open(&part)?;
    Ok((part, file))
}

fn commit(part: &Path, path: &Path) -> io::Result<()> {
    fs::rename(part, path)?;
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

pub(super) fn write_text_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (part, file) = open_part(path, false)?;
    let mut out = BufWriter::new(file);
    out.write_all(bytes)?;
    out.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    commit(&part, path)
}

pub(super) fn write_list(
    path: &Path,
    header: &Header,
    set: &mut RangeSet,
    private: bool,
) -> io::Result<()> {
    let (part, file) = open_part(path, private)?;
    let mut out = BufWriter::with_capacity(256 * 1024, file);
    for line in &header.lines {
        writeln!(out, "# {line}")?;
    }
    let mut failed = None;
    set.for_each_network(|network| {
        if failed.is_none()
            && let Err(err) = write_network(&mut out, network)
        {
            failed = Some(err);
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    drop(file);
    commit(&part, path)
}

/// One line, as `Display` writes it. IPv4 skips the formatting machinery, which was most of the
/// cost of writing a list of millions of addresses.
fn write_network(out: &mut impl Write, network: ip_network::IpNetwork) -> io::Result<()> {
    let ip_network::IpNetwork::V4(v4) = network else {
        return writeln!(out, "{network}");
    };
    let mut line = [0u8; "255.255.255.255/32\n".len()];
    let mut len = 0;
    for (position, octet) in v4.network_address().octets().into_iter().enumerate() {
        if position > 0 {
            line[len] = b'.';
            len += 1;
        }
        len += push_decimal(&mut line[len..], octet);
    }
    line[len] = b'/';
    len += 1;
    len += push_decimal(&mut line[len..], v4.netmask());
    line[len] = b'\n';
    out.write_all(&line[..=len])
}

fn push_decimal(into: &mut [u8], value: u8) -> usize {
    let digits = [value / 100, value / 10 % 10, value % 10];
    let skip = match value {
        100.. => 0,
        10.. => 1,
        _ => 2,
    };
    for (slot, digit) in into.iter_mut().zip(&digits[skip..]) {
        *slot = b'0' + digit;
    }
    3 - skip
}

pub(super) fn copy_into_place(from: &Path, to: &Path) -> io::Result<()> {
    let (part, mut file) = open_part(to, false)?;
    io::copy(&mut File::open(from)?, &mut file)?;
    file.sync_all()?;
    drop(file);
    commit(&part, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_written_as_display_writes_them() {
        let samples = [
            "0.0.0.0/0",
            "1.2.3.4/32",
            "9.10.99.100/31",
            "100.64.0.0/10",
            "255.255.255.255/32",
            "192.168.10.0/24",
            "2001:db8::/32",
            "::1/128",
        ];
        for sample in samples {
            let network: ip_network::IpNetwork = sample.parse().expect("network");
            let mut written = Vec::new();
            write_network(&mut written, network).expect("write");
            assert_eq!(
                String::from_utf8(written).expect("utf-8"),
                format!("{network}\n")
            );
        }
        for octet in 0..=255u8 {
            let network = ip_network::IpNetwork::V4(
                ip_network::Ipv4Network::new(std::net::Ipv4Addr::new(octet, octet, 0, octet), 32)
                    .expect("network"),
            );
            let mut written = Vec::new();
            write_network(&mut written, network).expect("write");
            assert_eq!(
                String::from_utf8(written).expect("utf-8"),
                format!("{network}\n")
            );
        }
    }

    #[test]
    fn timestamps_format_as_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_793_902_500), "2026-11-05T18:15:00Z");
    }

    #[test]
    fn a_case_twin_blocks_the_write() {
        let dir = tempfile::TempDir::new().expect("dir");
        fs::write(dir.path().join("HetrixTools.cidr"), "1.1.1.1\n").expect("twin");
        let err = check_collision(&dir.path().join("hetrixtools.cidr")).expect_err("twin");
        assert!(err.contains("HetrixTools.cidr"));
        check_collision(&dir.path().join("HetrixTools.cidr")).expect("itself");
        check_collision(&dir.path().join("other.cidr")).expect("unrelated");
    }

    #[test]
    fn lists_are_written_whole_with_their_header() {
        let dir = tempfile::TempDir::new().expect("dir");
        let path = dir.path().join("x.cidr");
        let mut set = RangeSet::from_networks(
            ["45.1.1.0", "45.1.1.1", "2a01:4f8::1"]
                .iter()
                .map(|raw| crate::ipset::parse_cidr_entry(raw).expect("entry")),
        );
        let header = Header {
            lines: vec!["source: https://lists.example/x".into()],
        };
        write_list(&path, &header, &mut set, false).expect("write");
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "# source: https://lists.example/x\n45.1.1.0/31\n2a01:4f8::1/128\n"
        );
        assert!(!part_path(&path).expect("part").exists());
    }
}
