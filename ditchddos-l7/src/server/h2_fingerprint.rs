//! The HTTP/2 fingerprint of a client, in the published Akamai form
//! `settings|window_update|priority|pseudo_headers`, such as
//! `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`.
//!
//! It is read from the frames a client sends up to its first HEADERS frame. A tool that copies a
//! browser's TLS stack still tends to keep its own HTTP library, which this shows.

use std::fmt::Write as _;
use std::sync::OnceLock;

const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_ACK: u8 = 0x1;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

/// The largest frame a client may send before it could learn of a larger limit.
const MAX_HEADERS_BYTES: usize = 16 * 1024;
const MAX_SMALL_FRAME_BYTES: usize = 512;
/// Browsers send at most six; a client that sends more is told apart by the first ones.
const MAX_SETTINGS: usize = 24;
const MAX_PRIORITIES: usize = 16;

/// Filled in once per connection, before its first request is dispatched.
pub type Http2Fingerprint = OnceLock<String>;

#[derive(Debug, Default)]
pub(crate) struct Recorder {
    settings: Vec<(u16, u32)>,
    window_update: Option<u32>,
    priorities: Vec<String>,
    payload: Vec<u8>,
}

impl Recorder {
    /// How much of a frame's payload this wants to see.
    pub(crate) const fn wants(kind: u8) -> usize {
        match kind {
            FRAME_HEADERS => MAX_HEADERS_BYTES,
            FRAME_PRIORITY | FRAME_SETTINGS | FRAME_WINDOW_UPDATE => MAX_SMALL_FRAME_BYTES,
            _ => 0,
        }
    }

    pub(crate) fn payload(&mut self, kind: u8, data: &[u8]) {
        let room = Self::wants(kind).saturating_sub(self.payload.len());
        self.payload
            .extend_from_slice(&data[..data.len().min(room)]);
    }

    /// Takes a finished frame in. Returns the fingerprint at the first HEADERS frame.
    pub(crate) fn frame(&mut self, kind: u8, flags: u8, stream: u32) -> Option<String> {
        let payload = std::mem::take(&mut self.payload);
        match kind {
            FRAME_SETTINGS if flags & FLAG_ACK == 0 => {
                for entry in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([entry[0], entry[1]]);
                    // Reserved identifiers that Chromium sends at random (RFC 9113 grease).
                    if id & 0x0f0f == 0x0a0a || self.settings.len() == MAX_SETTINGS {
                        continue;
                    }
                    let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                    self.settings.push((id, value));
                }
            }
            FRAME_WINDOW_UPDATE if stream == 0 && self.window_update.is_none() => {
                self.window_update = payload
                    .first_chunk::<4>()
                    .map(|raw| u32::from_be_bytes(*raw) & 0x7fff_ffff);
            }
            FRAME_PRIORITY if self.priorities.len() < MAX_PRIORITIES => {
                if let Some([a, b, c, d, weight]) = payload.first_chunk::<5>() {
                    let raw = u32::from_be_bytes([*a, *b, *c, *d]);
                    self.priorities.push(format!(
                        "{stream}:{}:{}:{}",
                        raw >> 31,
                        raw & 0x7fff_ffff,
                        u16::from(*weight) + 1
                    ));
                }
            }
            FRAME_HEADERS => return Some(self.finish(flags, &payload)),
            _ => {}
        }
        None
    }

    fn finish(&self, flags: u8, payload: &[u8]) -> String {
        let mut out = String::with_capacity(64);
        for (index, (id, value)) in self.settings.iter().enumerate() {
            let separator = if index == 0 { "" } else { ";" };
            let _ = write!(out, "{separator}{id}:{value}");
        }
        match self.window_update {
            Some(increment) => {
                let _ = write!(out, "|{increment}|");
            }
            None => out.push_str("|00|"),
        }
        if self.priorities.is_empty() {
            out.push('0');
        } else {
            out.push_str(&self.priorities.join(","));
        }
        out.push('|');
        let order = pseudo_headers(header_block(flags, payload));
        for (index, letter) in order.chars().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push(letter);
        }
        out
    }
}

fn header_block(flags: u8, payload: &[u8]) -> &[u8] {
    let mut block = payload;
    if flags & FLAG_PADDED != 0 {
        block = block.get(1..).unwrap_or_default();
    }
    if flags & FLAG_PRIORITY != 0 {
        block = block.get(5..).unwrap_or_default();
    }
    block
}

/// An HPACK integer with an `N`-bit prefix (RFC 7541, 5.1).
fn integer(block: &mut &[u8], prefix_bits: u32) -> Option<usize> {
    let (&first, rest) = block.split_first()?;
    *block = rest;
    let max = (1usize << prefix_bits) - 1;
    let mut value = usize::from(first) & max;
    if value < max {
        return Some(value);
    }
    for shift in [0u32, 7, 14, 21] {
        let (&byte, rest) = block.split_first()?;
        *block = rest;
        value += usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn string<'a>(block: &mut &'a [u8]) -> Option<(bool, &'a [u8])> {
    let huffman = block.first()? & 0x80 != 0;
    let length = integer(block, 7)?;
    let text = block.get(..length)?;
    *block = &block[length..];
    Some((huffman, text))
}

/// The pseudo-header a static table entry names.
const fn static_pseudo(index: usize) -> Option<char> {
    match index {
        1 => Some('a'),
        2 | 3 => Some('m'),
        4 | 5 => Some('p'),
        6 | 7 => Some('s'),
        _ => None,
    }
}

/// A literal name, plain or as RFC 7541's Huffman code writes it.
fn literal_pseudo(huffman: bool, name: &[u8]) -> Option<char> {
    const METHOD: &[u8] = &[0xb9, 0x49, 0x53, 0x39, 0xe4];
    const SCHEME: &[u8] = &[0xb8, 0x82, 0x4e, 0x5a, 0x4b];
    const AUTHORITY: &[u8] = &[0xb8, 0x3b, 0x53, 0x39, 0xec, 0x32, 0x7d, 0x7f];
    const PATH: &[u8] = &[0xb9, 0x58, 0xd3, 0x3f];
    match (huffman, name) {
        (false, b":method") => Some('m'),
        (false, b":scheme") => Some('s'),
        (false, b":authority") => Some('a'),
        (false, b":path") => Some('p'),
        (true, name) if name == METHOD => Some('m'),
        (true, name) if name == SCHEME => Some('s'),
        (true, name) if name == AUTHORITY => Some('a'),
        (true, name) if name == PATH => Some('p'),
        _ => None,
    }
}

/// The order of the pseudo-headers of a connection's first request, which come before every other
/// field. The dynamic table is empty then, so a name is either static or spelled out.
fn pseudo_headers(mut block: &[u8]) -> String {
    let mut order = String::new();
    while order.len() < 8
        && let Some(&first) = block.first()
    {
        let found = if first & 0x80 != 0 {
            integer(&mut block, 7).and_then(static_pseudo)
        } else if first & 0xe0 == 0x20 {
            // A dynamic table size update, allowed ahead of the first field.
            if integer(&mut block, 5).is_none() {
                break;
            }
            continue;
        } else {
            let prefix = if first & 0x40 != 0 { 6 } else { 4 };
            let name = match integer(&mut block, prefix) {
                Some(0) => {
                    string(&mut block).and_then(|(huffman, name)| literal_pseudo(huffman, name))
                }
                Some(index) => static_pseudo(index),
                None => None,
            };
            // A value cut off by the end of the frame still leaves its name known.
            if string(&mut block).is_none() {
                block = &[];
            }
            name
        };
        match found {
            Some(letter) => order.push(letter),
            None => break,
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(pairs: &[(u16, u32)]) -> Vec<u8> {
        pairs
            .iter()
            .flat_map(|(id, value)| {
                let mut entry = id.to_be_bytes().to_vec();
                entry.extend(value.to_be_bytes());
                entry
            })
            .collect()
    }

    fn feed(
        recorder: &mut Recorder,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
    ) -> Option<String> {
        for chunk in payload.chunks(3) {
            recorder.payload(kind, chunk);
        }
        recorder.frame(kind, flags, stream)
    }

    #[test]
    fn the_frames_of_chrome_give_its_published_fingerprint() {
        let mut recorder = Recorder::default();
        let sent = settings(&[
            (1, 65536),
            (2, 0),
            (4, 6_291_456),
            (6, 262_144),
            (0x3a9a, 77),
        ]);
        assert_eq!(feed(&mut recorder, FRAME_SETTINGS, 0, 0, &sent), None);
        let increment = 15_663_105u32.to_be_bytes();
        assert_eq!(
            feed(&mut recorder, FRAME_WINDOW_UPDATE, 0, 0, &increment),
            None
        );
        // Priority fields, then :method GET, :authority literal, :scheme https, :path /.
        let mut headers = vec![0x80, 0, 0, 0, 255, 0x82, 0x41, 3];
        headers.extend(b"a.b");
        headers.extend([0x87, 0x84, 0x40, 1, b'x', 1, b'y']);
        assert_eq!(
            feed(
                &mut recorder,
                FRAME_HEADERS,
                FLAG_PRIORITY | 0x4,
                1,
                &headers
            )
            .as_deref(),
            Some("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p")
        );
    }

    #[test]
    fn priorities_and_missing_frames_are_written_as_published() {
        let mut recorder = Recorder::default();
        feed(
            &mut recorder,
            FRAME_SETTINGS,
            0,
            0,
            &settings(&[(4, 131_072)]),
        );
        feed(&mut recorder, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        feed(&mut recorder, FRAME_PRIORITY, 0, 3, &[0, 0, 0, 0, 200]);
        feed(&mut recorder, FRAME_PRIORITY, 0, 5, &[0x80, 0, 0, 3, 0]);
        assert_eq!(
            feed(&mut recorder, FRAME_HEADERS, 0x4, 15, &[0x82, 0x84, 0x86]).as_deref(),
            Some("4:131072|00|3:0:0:201,5:1:3:1|m,p,s")
        );
    }

    #[test]
    fn literal_names_and_truncated_blocks_are_read_as_far_as_they_go() {
        // `:path` in Huffman code, then `:method` in plain text with a value cut off.
        let mut block = vec![0x40, 0x84, 0xb9, 0x58, 0xd3, 0x3f, 1, b'/'];
        block.extend([0x00, 7]);
        block.extend(b":method");
        block.extend([100, b'G']);
        assert_eq!(pseudo_headers(&block), "pm");
        assert_eq!(pseudo_headers(&[]), "");
        assert_eq!(pseudo_headers(&[0x3f, 0xe1, 0x1f, 0x82]), "m");
        assert_eq!(pseudo_headers(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), "");
        assert_eq!(
            pseudo_headers(&[0x90, 0x82]),
            "",
            "a regular field ends them"
        );
    }

    #[test]
    fn a_flood_of_early_frames_costs_a_bounded_amount() {
        let mut recorder = Recorder::default();
        for _ in 0..1000 {
            feed(
                &mut recorder,
                FRAME_SETTINGS,
                0,
                0,
                &settings(&[(1, 1); 40]),
            );
            feed(&mut recorder, FRAME_PRIORITY, 0, 3, &[0; 5]);
        }
        recorder.payload(FRAME_HEADERS, &vec![0x82; 1 << 20]);
        assert!(recorder.payload.len() <= MAX_HEADERS_BYTES);
        let found = recorder.frame(FRAME_HEADERS, 0, 1).expect("fingerprint");
        assert!(found.len() < 1024, "{}", found.len());
    }
}
