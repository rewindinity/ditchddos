use super::archive::Unpacked;
use super::guards::ListParser;
use super::iso::country_code;
use crate::config::{CsvLayout, CsvOptions, FeedFormat};
use crate::ipset::parse_cidr_entry;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

const SAMPLE_ROWS: usize = 5;
const MAX_SAMPLE_CHARS: usize = 64;

/// A country database split per country, before the guards.
#[derive(Debug, Default)]
pub struct CountrySets {
    pub sets: BTreeMap<String, ListParser>,
    pub rows: u64,
    /// Rows or files whose code is no assigned country, such as `ZZ` for unassigned space.
    pub unknown_country: u64,
    /// Rows or files of countries nobody asked for.
    pub not_wanted: u64,
    pub invalid_rows: u64,
    pub first_invalid: Option<String>,
    pub sample: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DatabaseSummary {
    pub rows: u64,
    pub unknown_country: u64,
    pub not_wanted: u64,
    pub invalid_rows: u64,
    pub first_invalid: Option<String>,
    pub sample: Vec<Vec<String>>,
}

impl CountrySets {
    #[must_use]
    pub fn summary(&self) -> DatabaseSummary {
        DatabaseSummary {
            rows: self.rows,
            unknown_country: self.unknown_country,
            not_wanted: self.not_wanted,
            invalid_rows: self.invalid_rows,
            first_invalid: self.first_invalid.clone(),
            sample: self.sample.clone(),
        }
    }

    fn parser(&mut self, iso: &str, floors: (u8, u8)) -> &mut ListParser {
        self.sets
            .entry(iso.to_owned())
            .or_insert_with(|| ListParser::with_format(FeedFormat::Plain, floors.0, floors.1))
    }

    fn invalid(&mut self, text: &str) {
        self.invalid_rows += 1;
        self.first_invalid
            .get_or_insert_with(|| text.chars().take(MAX_SAMPLE_CHARS).collect());
    }

    /// `None` when the row should be skipped, counted by why.
    fn country(&mut self, raw: &str, wanted: &dyn Fn(&str) -> bool) -> Option<String> {
        let Some(iso) = country_code(raw) else {
            self.unknown_country += 1;
            return None;
        };
        if wanted(&iso) {
            Some(iso)
        } else {
            self.not_wanted += 1;
            None
        }
    }
}

/// `wanted` picks the countries kept; `floors` are the broadest IPv4 and IPv6 prefixes allowed.
pub fn parse(
    unpacked: Unpacked,
    format: FeedFormat,
    csv: &CsvOptions,
    wanted: &dyn Fn(&str) -> bool,
    floors: (u8, u8),
) -> Result<CountrySets, String> {
    let mut out = CountrySets::default();
    match (format, unpacked) {
        (FeedFormat::Archive, Unpacked::Files(files)) => {
            for (name, bytes) in files {
                let base = name.rsplit('/').next().unwrap_or_default();
                let Some((stem, extension)) = base.rsplit_once('.') else {
                    continue;
                };
                if !["cidr", "txt"]
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
                {
                    continue;
                }
                out.rows += 1;
                let Some(iso) = out.country(stem, wanted) else {
                    continue;
                };
                let parser = out.parser(&iso, floors);
                for line in String::from_utf8_lossy(&bytes).lines() {
                    parser.entry(line);
                }
            }
        }
        (FeedFormat::Archive, Unpacked::Single(_)) => {
            return Err("an archive is a .tar.gz or .zip of <ISO>.cidr files".to_string());
        }
        (FeedFormat::Csv, unpacked) if csv.layout == CsvLayout::MaxmindGeolite2 => {
            let Unpacked::Files(files) = unpacked else {
                return Err(
                    "the maxmind_geolite2 layout reads the vendor's zip with its Blocks and Locations files"
                        .to_string(),
                );
            };
            maxmind(&files, wanted, floors, &mut out)?;
        }
        (FeedFormat::Csv, unpacked) => {
            let files = match unpacked {
                Unpacked::Single(bytes) => vec![bytes],
                Unpacked::Files(files) => files
                    .into_iter()
                    .filter(|(name, _)| has_extension(name, "csv"))
                    .map(|(_, bytes)| bytes)
                    .collect(),
            };
            if files.is_empty() {
                return Err("the archive holds no .csv file".to_string());
            }
            let columns = Columns::of(csv);
            for bytes in files {
                ranges(&bytes, csv.header, &columns, wanted, floors, &mut out);
            }
        }
        (FeedFormat::Plain | FeedFormat::Columns | FeedFormat::Json, _) => {
            return Err("not a country database format".to_string());
        }
    }
    Ok(out)
}

fn has_extension(name: &str, extension: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, found)| found.eq_ignore_ascii_case(extension))
}

/// 0-based.
struct Columns {
    network: Option<usize>,
    start: Option<usize>,
    end: Option<usize>,
    country: usize,
}

impl Columns {
    fn of(csv: &CsvOptions) -> Self {
        let index = |column: Option<u8>| column.map(|column| usize::from(column.max(1)) - 1);
        match csv.layout {
            CsvLayout::DbipCountryLite | CsvLayout::MaxmindGeolite2 => Self {
                network: None,
                start: Some(0),
                end: Some(1),
                country: 2,
            },
            CsvLayout::Custom => Self {
                network: index(csv.network),
                start: index(csv.start),
                end: index(csv.end),
                country: index(csv.country).unwrap_or(0),
            },
        }
    }
}

fn lines(bytes: &[u8]) -> impl Iterator<Item = Cow<'_, str>> {
    bytes.split(|byte| *byte == b'\n').map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let text = String::from_utf8_lossy(line);
        match text {
            Cow::Borrowed(text) => Cow::Borrowed(text.strip_prefix('\u{feff}').unwrap_or(text)),
            Cow::Owned(text) => Cow::Owned(text.trim_start_matches('\u{feff}').to_owned()),
        }
    })
}

fn ranges(
    bytes: &[u8],
    header: bool,
    columns: &Columns,
    wanted: &dyn Fn(&str) -> bool,
    floors: (u8, u8),
    out: &mut CountrySets,
) {
    for (index, line) in lines(bytes).enumerate() {
        if line.trim().is_empty() || (header && index == 0) {
            continue;
        }
        let fields = split_csv(&line);
        out.rows += 1;
        if out.sample.len() < SAMPLE_ROWS {
            out.sample.push(fields.clone());
        }
        let field = |at: Option<usize>| at.and_then(|at| fields.get(at)).map(|f| f.trim());
        let Some(country) = field(Some(columns.country)) else {
            out.invalid(&line);
            continue;
        };
        let Some(iso) = out.country(country, wanted) else {
            continue;
        };
        if let Some(network) = field(columns.network) {
            match parse_cidr_entry(network) {
                Some(network) => out.parser(&iso, floors).add(network),
                None => out.invalid(&line),
            }
            continue;
        }
        let bounds = field(columns.start)
            .zip(field(columns.end))
            .and_then(|(start, end)| crate::ipset::parse_range_entry(&format!("{start}-{end}")));
        match bounds {
            Some((start, end)) => out.parser(&iso, floors).add_range(start, end),
            None => out.invalid(&line),
        }
    }
}

/// The Blocks files name a location, and the Locations file names its country. A block without a
/// location falls back to the country it is registered in.
fn maxmind(
    files: &[(String, Vec<u8>)],
    wanted: &dyn Fn(&str) -> bool,
    floors: (u8, u8),
    out: &mut CountrySets,
) -> Result<(), String> {
    let base = |name: &str| name.rsplit('/').next().unwrap_or_default().to_owned();
    let locations = files
        .iter()
        .filter(|(name, _)| base(name).contains("Locations-") && has_extension(name, "csv"))
        .min_by_key(|(name, _)| !base(name).contains("Locations-en"))
        .ok_or("the zip holds no GeoLite2 Locations file")?;
    let mut countries: HashMap<u64, Box<str>> = HashMap::new();
    let mut rows = lines(&locations.1);
    let header = split_csv(&rows.next().unwrap_or_default());
    let (Some(id), Some(code)) = (
        position(&header, "geoname_id"),
        position(&header, "country_iso_code"),
    ) else {
        return Err("the Locations file has no geoname_id and country_iso_code columns".into());
    };
    for row in rows {
        let fields = split_csv(&row);
        if let (Some(id), Some(code)) = (
            fields.get(id).and_then(|id| id.trim().parse::<u64>().ok()),
            fields.get(code),
        ) && !code.is_empty()
        {
            countries.insert(id, code.as_str().into());
        }
    }

    let blocks: Vec<&(String, Vec<u8>)> = files
        .iter()
        .filter(|(name, _)| base(name).contains("Blocks-IPv") && has_extension(name, "csv"))
        .collect();
    if blocks.is_empty() {
        return Err("the zip holds no GeoLite2 Blocks file".to_string());
    }
    for (name, bytes) in blocks {
        let mut rows = lines(bytes);
        let header = split_csv(&rows.next().unwrap_or_default());
        let (Some(network), Some(located), registered) = (
            position(&header, "network"),
            position(&header, "geoname_id"),
            position(&header, "registered_country_geoname_id"),
        ) else {
            return Err(format!(
                "{} has no network and geoname_id columns",
                base(name)
            ));
        };
        for row in rows {
            if row.trim().is_empty() {
                continue;
            }
            let fields = split_csv(&row);
            out.rows += 1;
            if out.sample.len() < SAMPLE_ROWS {
                out.sample.push(fields.clone());
            }
            let id = [Some(located), registered]
                .into_iter()
                .flatten()
                .filter_map(|at| fields.get(at))
                .find(|id| !id.is_empty());
            let Some(code) = id
                .and_then(|id| id.trim().parse::<u64>().ok())
                .and_then(|id| countries.get(&id))
            else {
                out.unknown_country += 1;
                continue;
            };
            let Some(iso) = out.country(code, wanted) else {
                continue;
            };
            match fields.get(network).and_then(|raw| parse_cidr_entry(raw)) {
                Some(network) => out.parser(&iso, floors).add(network),
                None => out.invalid(&row),
            }
        }
    }
    Ok(())
}

fn position(header: &[String], name: &str) -> Option<usize> {
    header.iter().position(|column| column.trim() == name)
}

/// RFC 4180 fields: commas split, double quotes enclose, and `""` inside quotes is one quote.
#[must_use]
pub fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) if field.is_empty() => quoted = true,
            (',', false) => fields.push(std::mem::take(&mut field)),
            (c, _) => field.push(c),
        }
    }
    fields.push(field);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feeds::archive::tests::zip;

    fn all(_: &str) -> bool {
        true
    }

    fn networks(sets: &mut CountrySets, iso: &str) -> Vec<String> {
        sets.sets
            .get_mut(iso)
            .expect("country")
            .set
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn csv_fields_follow_rfc_4180_quoting() {
        assert_eq!(split_csv("a,b,,c"), ["a", "b", "", "c"]);
        assert_eq!(
            split_csv(r#"1,"Korea, Republic of","say ""hi""",x"#),
            ["1", "Korea, Republic of", r#"say "hi""#, "x"]
        );
    }

    #[test]
    fn the_dbip_layout_reads_ranges_of_both_families() {
        let csv = "0.0.0.0,0.255.255.255,ZZ\n\
                   1.0.0.0,1.0.0.255,AU\r\n\
                   1.0.1.0,1.0.3.255,CN\n\
                   46.174.211.0,46.174.215.255,PL\n\
                   2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n\
                   bogus,line\n";
        let wanted = |iso: &str| iso != "AU";
        let mut sets = parse(
            Unpacked::Single(csv.as_bytes().to_vec()),
            FeedFormat::Csv,
            &CsvOptions::default(),
            &wanted,
            (8, 16),
        )
        .expect("parse");
        assert_eq!(networks(&mut sets, "CN"), ["1.0.1.0/24", "1.0.2.0/23"]);
        assert_eq!(
            networks(&mut sets, "PL"),
            ["46.174.211.0/24", "46.174.212.0/22"]
        );
        assert_eq!(networks(&mut sets, "US"), ["2001:4860::/32"]);
        assert_eq!((sets.unknown_country, sets.not_wanted), (1, 1));
        assert_eq!((sets.rows, sets.invalid_rows), (6, 1));
        assert_eq!(sets.sample.len(), 5);
    }

    #[test]
    fn a_custom_layout_reads_networks_after_a_header() {
        let csv = "cidr;ignored,cc,net\nx,de,45.1.0.0/16\ny,DE,45.2.0.0/16\nz,FR,nope\n";
        let options = CsvOptions {
            layout: CsvLayout::Custom,
            network: Some(3),
            country: Some(2),
            header: true,
            ..CsvOptions::default()
        };
        let mut sets = parse(
            Unpacked::Single(csv.as_bytes().to_vec()),
            FeedFormat::Csv,
            &options,
            &all,
            (8, 16),
        )
        .expect("parse");
        assert_eq!(networks(&mut sets, "DE"), ["45.1.0.0/16", "45.2.0.0/16"]);
        assert_eq!(sets.invalid_rows, 1);
        assert_eq!(sets.first_invalid.as_deref(), Some("z,FR,nope"));
    }

    #[test]
    fn the_maxmind_layout_joins_blocks_with_locations() {
        let locations = "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n\
                         798544,en,EU,Europe,PL,Poland,1\n\
                         1835841,en,AS,Asia,KR,\"Korea, Republic of\",0\n\
                         6255148,en,EU,Europe,,,0\n";
        let v4 = "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,is_anycast\n\
                  45.10.0.0/16,798544,798544,,0,0,\n\
                  45.11.0.0/16,,1835841,,0,0,\n\
                  45.12.0.0/16,6255148,6255148,,0,0,\n\
                  45.13.0.0/16,,,,1,0,\n";
        let v6 = "network,geoname_id,registered_country_geoname_id\n2a01:110::/32,798544,798544\n";
        let archive = zip(&[
            (
                "GeoLite2-Country-CSV_20261103/GeoLite2-Country-Locations-de.csv",
                b"geoname_id,country_iso_code\n798544,DE\n".as_slice(),
            ),
            (
                "GeoLite2-Country-CSV_20261103/GeoLite2-Country-Locations-en.csv",
                locations.as_bytes(),
            ),
            (
                "GeoLite2-Country-CSV_20261103/GeoLite2-Country-Blocks-IPv4.csv",
                v4.as_bytes(),
            ),
            (
                "GeoLite2-Country-CSV_20261103/GeoLite2-Country-Blocks-IPv6.csv",
                v6.as_bytes(),
            ),
        ]);
        let unpacked = super::super::archive::unpack(archive, 1 << 20).expect("zip");
        let options = CsvOptions {
            layout: CsvLayout::MaxmindGeolite2,
            ..CsvOptions::default()
        };
        let mut sets = parse(unpacked, FeedFormat::Csv, &options, &all, (8, 16)).expect("parse");
        assert_eq!(networks(&mut sets, "PL"), ["45.10.0.0/16", "2a01:110::/32"]);
        assert_eq!(networks(&mut sets, "KR"), ["45.11.0.0/16"]);
        assert_eq!(
            sets.unknown_country, 2,
            "a continent and a block with no location"
        );
        assert_eq!(sets.rows, 5);

        let single = parse(
            Unpacked::Single(v4.as_bytes().to_vec()),
            FeedFormat::Csv,
            &options,
            &all,
            (8, 16),
        );
        assert!(single.expect_err("needs the zip").contains("zip"));
    }

    #[test]
    fn archives_hold_one_file_per_country() {
        let files = vec![
            (
                "db/pl.cidr".to_string(),
                b"45.1.0.0/16\n46.1.1.1-46.1.1.2\n".to_vec(),
            ),
            ("DE.txt".to_string(), b"# comment\n45.3.0.0/16\n".to_vec()),
            ("README".to_string(), b"hello".to_vec()),
            ("EU.cidr".to_string(), b"45.4.0.0/16\n".to_vec()),
        ];
        let mut sets = parse(
            Unpacked::Files(files),
            FeedFormat::Archive,
            &CsvOptions::default(),
            &all,
            (8, 16),
        )
        .expect("parse");
        assert_eq!(
            networks(&mut sets, "PL"),
            ["45.1.0.0/16", "46.1.1.1/32", "46.1.1.2/32"]
        );
        assert_eq!(networks(&mut sets, "DE"), ["45.3.0.0/16"]);
        assert_eq!(sets.unknown_country, 1);
        assert!(
            parse(
                Unpacked::Single(Vec::new()),
                FeedFormat::Archive,
                &CsvOptions::default(),
                &all,
                (8, 16)
            )
            .is_err()
        );
    }
}
