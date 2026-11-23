use flate2::read::{DeflateDecoder, GzDecoder};
use std::io::Read;

pub const BLOCK: usize = 512;
const ZIP_LOCAL: u32 = 0x0403_4b50;
const ZIP_CENTRAL: u32 = 0x0201_4b50;
const ZIP_END: u32 = 0x0605_4b50;

/// What a download or an upload turned out to be once its compression is taken off.
#[derive(Debug)]
pub enum Unpacked {
    Files(Vec<(String, Vec<u8>)>),
    Single(Vec<u8>),
}

/// Takes off gzip, then reads a ustar or zip archive. `limit` bounds every decompressed byte.
pub fn unpack(body: Vec<u8>, limit: u64) -> Result<Unpacked, String> {
    if body.starts_with(&ZIP_LOCAL.to_le_bytes()) {
        return zip_entries(&body, limit).map(Unpacked::Files);
    }
    let body = if body.starts_with(&[0x1f, 0x8b]) {
        gunzip(&body, limit)?
    } else {
        body
    };
    if body.len() >= BLOCK && &body[257..262] == b"ustar" {
        return tar_entries(&body).map(Unpacked::Files);
    }
    Ok(Unpacked::Single(body))
}

pub fn gunzip(bytes: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    read_limited(GzDecoder::new(bytes), limit)
        .map_err(|err| format!("the gzip data is damaged: {err}"))
}

fn read_limited(reader: impl Read, limit: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|err| err.to_string())?;
    if out.len() as u64 > limit {
        return Err(format!("it unpacks to more than {limit} bytes"));
    }
    Ok(out)
}

pub(crate) fn field_text(field: &[u8]) -> &str {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("").trim()
}

/// Regular files only; anything else in the archive is skipped.
pub fn tar_entries(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    Ok(tar_entry_ranges(archive)?
        .into_iter()
        .map(|(name, range)| (name, archive[range].to_vec()))
        .collect())
}

/// As [`tar_entries`], but each file is where it lies in `archive`, so nothing is copied.
pub fn tar_entry_ranges(archive: &[u8]) -> Result<Vec<(String, std::ops::Range<usize>)>, String> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset + BLOCK <= archive.len() {
        let header = &archive[offset..offset + BLOCK];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let size = usize::from_str_radix(field_text(&header[124..136]), 8)
            .map_err(|_| "the archive has a damaged header".to_string())?;
        let name = field_text(&header[..100]);
        let prefix = field_text(&header[345..500]);
        let name = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let start = offset + BLOCK;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= archive.len())
            .ok_or_else(|| "the archive is cut short".to_string())?;
        if matches!(header[156], b'0' | 0) {
            entries.push((name.trim_start_matches("./").to_owned(), start..end));
        }
        offset = start + size.next_multiple_of(BLOCK);
    }
    Ok(entries)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        bytes.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Stored and deflated files, read through the central directory. Zip64 is not supported, which
/// no country database comes near.
pub fn zip_entries(archive: &[u8], limit: u64) -> Result<Vec<(String, Vec<u8>)>, String> {
    let damaged = || "the zip archive is damaged".to_string();
    let search_from = archive.len().saturating_sub(22 + usize::from(u16::MAX));
    let end = (search_from..=archive.len().saturating_sub(22))
        .rev()
        .find(|at| u32_at(archive, *at) == Some(ZIP_END))
        .ok_or_else(damaged)?;
    let count = u16_at(archive, end + 10).ok_or_else(damaged)?;
    let mut at = u32_at(archive, end + 16).ok_or_else(damaged)? as usize;
    let mut entries = Vec::with_capacity(count);
    let mut total = 0u64;
    // Central entries that share local data would count it once each but copy it again each time.
    let mut locals = std::collections::HashSet::new();
    for _ in 0..count {
        if u32_at(archive, at) != Some(ZIP_CENTRAL) {
            return Err(damaged());
        }
        let field = |offset| u16_at(archive, at + offset).ok_or_else(damaged);
        let method = field(10)?;
        let compressed = u32_at(archive, at + 20).ok_or_else(damaged)? as usize;
        let size = u64::from(u32_at(archive, at + 24).ok_or_else(damaged)?);
        let (name_len, extra_len, comment_len) = (field(28)?, field(30)?, field(32)?);
        let local = u32_at(archive, at + 42).ok_or_else(damaged)? as usize;
        let name = archive
            .get(at + 46..at + 46 + name_len)
            .ok_or_else(damaged)?;
        let name = String::from_utf8_lossy(name).into_owned();
        at += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        total = total.saturating_add(size);
        if total > limit {
            return Err(format!("it unpacks to more than {limit} bytes"));
        }
        if u32_at(archive, local) != Some(ZIP_LOCAL) || !locals.insert(local) {
            return Err(damaged());
        }
        // A stored entry is copied as it sits, so its declared size must be what is copied.
        if method == 0 && compressed as u64 != size {
            return Err(damaged());
        }
        let start = local
            + 30
            + u16_at(archive, local + 26).ok_or_else(damaged)?
            + u16_at(archive, local + 28).ok_or_else(damaged)?;
        let data = archive
            .get(start..start.checked_add(compressed).ok_or_else(damaged)?)
            .ok_or_else(damaged)?;
        let bytes = match method {
            0 => data.to_vec(),
            8 => read_limited(DeflateDecoder::new(data), size)
                .map_err(|err| format!("`{name}` in the zip archive: {err}"))?,
            other => {
                return Err(format!(
                    "`{name}` uses zip compression method {other}; only stored and deflate are read"
                ));
            }
        };
        entries.push((name, bytes));
    }
    Ok(entries)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use std::io::Write;

    pub fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).expect("gzip");
        encoder.finish().expect("gzip")
    }

    /// One deflated entry per file, as `zip` writes them.
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, bytes) in files {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(bytes).expect("deflate");
            let data = encoder.finish().expect("deflate");
            let offset = out.len() as u32;
            let sizes = |buf: &mut Vec<u8>| {
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
                buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
                buf.extend_from_slice(&0u16.to_le_bytes());
            };
            out.extend_from_slice(&ZIP_LOCAL.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            sizes(&mut out);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);
            central.extend_from_slice(&ZIP_CENTRAL.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            sizes(&mut central);
            central.extend_from_slice(&[0; 10]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        let length = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&ZIP_END.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        let count = (files.len() as u16).to_le_bytes();
        out.extend_from_slice(&count);
        out.extend_from_slice(&count);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&[0; 2]);
        out
    }

    /// Byte offsets of the central directory entries.
    fn central_entries(archive: &[u8]) -> Vec<usize> {
        (0..archive.len().saturating_sub(4))
            .filter(|at| u32_at(archive, *at) == Some(ZIP_CENTRAL))
            .collect()
    }

    #[test]
    fn stored_entries_and_shared_local_data_cannot_pass_the_limit() {
        let body = vec![b'1'; 4096];
        let archive = zip(&[("a.cidr", &body), ("b.cidr", &body)]);
        let central = central_entries(&archive);
        assert_eq!(central.len(), 2);

        let mut stored = archive.clone();
        stored[central[0] + 10..central[0] + 12].copy_from_slice(&0u16.to_le_bytes());
        stored[central[0] + 24..central[0] + 28].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            zip_entries(&stored, 10_000).is_err(),
            "declared 1 byte, copies more"
        );

        let mut shared = archive.clone();
        shared[central[1] + 42..central[1] + 46].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            zip_entries(&shared, 10_000).is_err(),
            "two entries, one local file"
        );

        assert_eq!(zip_entries(&archive, 10_000).expect("intact").len(), 2);
    }

    #[test]
    fn zip_archives_read_back_their_files() {
        let archive = zip(&[("db/PL.cidr", b"45.1.1.0/24\n"), ("DE.txt", b"")]);
        let Unpacked::Files(files) = unpack(archive.clone(), 1024).expect("zip") else {
            panic!("not read as an archive");
        };
        assert_eq!(
            files,
            [
                ("db/PL.cidr".to_string(), b"45.1.1.0/24\n".to_vec()),
                ("DE.txt".to_string(), Vec::new())
            ]
        );
        assert!(unpack(archive.clone(), 4).is_err(), "over the limit");
        let cut = archive[..archive.len() - 30].to_vec();
        assert!(zip_entries(&cut, 1024).is_err());
    }

    #[test]
    fn gzip_is_taken_off_and_a_bomb_stops_at_the_limit() {
        let Unpacked::Single(plain) = unpack(gzip(b"1.2.3.4\n"), 64).expect("gzip") else {
            panic!("not plain");
        };
        assert_eq!(plain, b"1.2.3.4\n");
        let bomb = gzip(&vec![b'0'; 1 << 20]);
        assert!(unpack(bomb, 4096).expect_err("bomb").contains("more than"));
        let Unpacked::Single(text) = unpack(b"9.9.9.9\n".to_vec(), 64).expect("plain") else {
            panic!("not plain");
        };
        assert_eq!(text, b"9.9.9.9\n");
    }
}
