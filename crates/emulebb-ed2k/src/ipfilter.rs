//! IPv4 range filter (`ipfilter.dat`) mirroring the eMuleBB master `CIPFilter`.
//!
//! Lines use the classic eMule format `start - end [, level [, description]]`
//! with host-order dotted IPv4 addresses, plus the PeerGuardian
//! `description:start-end` format. An address is filtered when it falls inside a
//! range whose `level` is **below** the configured filter level (default 127),
//! matching `CIPFilter::IsFiltered` (`range.level < level`). Ranges parsed
//! without an explicit level default to 100, so they are filtered by default.

use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    net::Ipv4Addr,
    path::Path,
    sync::Arc,
};

use parking_lot::RwLock;
use sha2::{Digest, Sha256};

/// eMule default level for ranges parsed without an explicit level token.
pub const DEFAULT_RANGE_LEVEL: u32 = 100;
/// eMule default filter level threshold (`Preferences` `FilterLevel`).
pub const DEFAULT_FILTER_LEVEL: u32 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IpRange {
    start: u32,
    end: u32,
    level: u32,
}

/// Held behind a shared `RwLock` so a reload swaps the index in place for
/// every clone (mirroring `CIPFilter::Reload` re-reading `ipfilter.dat` on
/// demand: the live filter changes without re-plumbing every consumer).
#[derive(Debug, Default)]
struct IpFilterInner {
    // Active range starts paired with the furthest end at or before that start.
    blocked_ranges: Vec<(u32, u32)>,
    loaded_range_count: usize,
    source_sha256: Option<String>,
}

/// A loaded, sorted set of filtered IPv4 ranges.
///
/// `Clone` shares the same backing store (`Arc`), so reloading one handle via
/// [`IpFilter::reload_from`] is observed by every clone -- including the ones
/// captured at startup into the listener, the Kad traversal IP-filter closure,
/// and the UDP reask loop. `CIPFilter::Reload` parity.
#[derive(Debug, Clone, Default)]
pub struct IpFilter {
    inner: Arc<RwLock<IpFilterInner>>,
}

impl IpFilter {
    /// Parse an `ipfilter.dat` body. Unparseable lines are skipped (matching the
    /// master's lenient line-by-line load). `filter_level` is the threshold an
    /// address's matched range must be below to be filtered.
    #[must_use]
    pub fn parse(body: &str, filter_level: u32) -> Self {
        Self {
            inner: Arc::new(RwLock::new(parse_inner(body, filter_level))),
        }
    }

    /// Re-parse `body` at `filter_level` and swap it into this filter's shared
    /// backing, so every clone observes the new ranges (`CIPFilter::Reload`).
    pub fn reload_from(&self, body: &str, filter_level: u32) {
        self.replace(parse_inner(body, filter_level));
    }

    /// Load a local UTF-8 list without retaining the full text alongside the
    /// old and new indexes. Any read or decoding error leaves all clones intact.
    pub fn reload_file(&self, path: &Path, filter_level: u32) -> io::Result<()> {
        let mut reader = BufReader::new(File::open(path)?);
        let mut inner = IpFilterInner::default();
        let mut digest = Sha256::new();
        let mut line = String::new();
        while reader.read_line(&mut line)? != 0 {
            // Hash before trimming. Comments, invalid entries and exact line
            // endings are part of the operator's file fingerprint.
            digest.update(line.as_bytes());
            inner.add_line(&line, filter_level);
            line.clear();
        }
        self.replace(inner.finish(hex::encode(digest.finalize())));
        Ok(())
    }

    fn replace(&self, inner: IpFilterInner) {
        // WHY: packet admission shares this lock. Retire the old index only
        // after releasing the writer so readers never wait for deallocation.
        let previous = std::mem::replace(&mut *self.inner.write(), inner);
        drop(previous);
    }

    /// Number of loaded ranges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().loaded_range_count
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// SHA-256 of the exact UTF-8 bytes used for the currently loaded filter.
    #[must_use]
    pub fn source_sha256(&self) -> Option<String> {
        self.inner.read().source_sha256.clone()
    }

    /// Range count and source digest from the same generation, even during reload.
    #[must_use]
    pub fn loaded_snapshot(&self) -> (usize, Option<String>) {
        let inner = self.inner.read();
        (inner.loaded_range_count, inner.source_sha256.clone())
    }

    /// Whether `ip` is filtered: it is contained in a range whose level is below
    /// the configured filter level. An empty filter never filters.
    #[must_use]
    pub fn is_filtered(&self, ip: Ipv4Addr) -> bool {
        let inner = self.inner.read();
        let value = u32::from(ip);
        let end = inner
            .blocked_ranges
            .partition_point(|&(start, _)| start <= value);
        end != 0 && value <= inner.blocked_ranges[end - 1].1
    }
}

fn parse_inner(body: &str, filter_level: u32) -> IpFilterInner {
    let mut inner = IpFilterInner::default();
    for line in body.lines() {
        inner.add_line(line, filter_level);
    }
    inner.finish(hex::encode(Sha256::digest(body.as_bytes())))
}

impl IpFilterInner {
    fn add_line(&mut self, line: &str, filter_level: u32) {
        let Some(range) = parse_filter_line(line).filter(|r| r.start <= r.end) else {
            return;
        };
        self.loaded_range_count += 1;
        if range.level < filter_level {
            self.blocked_ranges.push((range.start, range.end));
        }
    }

    fn finish(mut self, source_sha256: String) -> Self {
        self.blocked_ranges.sort_unstable();
        // WHY: Live UDP admission performs a lookup for each datagram. The
        // cumulative endpoint lets binary search correctly handle overlapping
        // ranges, including a shorter range nested inside an earlier one.
        let mut furthest_end = 0;
        for (_, end) in &mut self.blocked_ranges {
            furthest_end = furthest_end.max(*end);
            *end = furthest_end;
        }
        self.source_sha256 = Some(source_sha256);
        self
    }
}

fn parse_filter_line(line: &str) -> Option<IpRange> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }
    parse_emule_line(trimmed).or_else(|| parse_peerguardian_line(trimmed))
}

/// `start - end [, level [, description]]`
fn parse_emule_line(line: &str) -> Option<IpRange> {
    let (range_part, rest) = match line.split_once(',') {
        Some((range_part, rest)) => (range_part, Some(rest)),
        None => (line, None),
    };
    let (start_text, end_text) = range_part.split_once('-')?;
    let start = parse_ipv4(start_text.trim())?;
    let end = parse_ipv4(end_text.trim())?;
    let level = match rest {
        None => DEFAULT_RANGE_LEVEL,
        Some(rest) => {
            let level_text = rest.split(',').next().unwrap_or("").trim();
            level_text.parse::<u32>().ok()?
        }
    };
    Some(IpRange { start, end, level })
}

/// PeerGuardian: `description:start-end`
fn parse_peerguardian_line(line: &str) -> Option<IpRange> {
    let (_, range_part) = line.rsplit_once(':')?;
    let (start_text, end_text) = range_part.split_once('-')?;
    let start = parse_ipv4(start_text.trim())?;
    let end = parse_ipv4(end_text.trim())?;
    Some(IpRange {
        start,
        end,
        level: DEFAULT_RANGE_LEVEL,
    })
}

fn parse_ipv4(text: &str) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut count = 0;
    for part in text.split('.') {
        if count == 4 {
            return None;
        }
        octets[count] = part.trim().parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(u32::from(Ipv4Addr::new(
        octets[0], octets[1], octets[2], octets[3],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_emule_format_and_filters_default_level() {
        let filter = IpFilter::parse(
            "001.002.003.000 - 001.002.003.255 , 100 , Blocked range\n# comment\n",
            DEFAULT_FILTER_LEVEL,
        );
        assert_eq!(filter.len(), 1);
        assert!(filter.is_filtered(Ipv4Addr::new(1, 2, 3, 50)));
        assert!(!filter.is_filtered(Ipv4Addr::new(1, 2, 4, 0)));
    }

    #[test]
    fn high_level_ranges_are_allow_listed() {
        // A range with level >= the filter level is not filtered (allow entry).
        let filter = IpFilter::parse(
            "10.0.0.0 - 10.0.0.255 , 200 , Allowed",
            DEFAULT_FILTER_LEVEL,
        );
        assert!(!filter.is_filtered(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn indexed_ranges_preserve_overlap_threshold_and_closed_bounds() {
        let filter = IpFilter::parse(
            "0.0.0.0 - 0.0.0.0 , 0\n\
             192.0.2.1 - 192.0.2.10 , 0\n\
             192.0.2.3 - 192.0.2.4 , 0\n\
             192.0.2.5 - 192.0.2.20 , 127\n\
             255.255.255.255 - 255.255.255.255 , 0",
            DEFAULT_FILTER_LEVEL,
        );
        assert_eq!(filter.len(), 5);
        assert!(filter.is_filtered(Ipv4Addr::UNSPECIFIED));
        assert!(filter.is_filtered(Ipv4Addr::new(192, 0, 2, 10)));
        assert!(!filter.is_filtered(Ipv4Addr::new(192, 0, 2, 11)));
        assert!(filter.is_filtered(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn line_without_level_defaults_to_filtered() {
        let filter = IpFilter::parse("5.6.7.0 - 5.6.7.255", DEFAULT_FILTER_LEVEL);
        assert!(filter.is_filtered(Ipv4Addr::new(5, 6, 7, 8)));
    }

    #[test]
    fn parses_peerguardian_format() {
        let filter = IpFilter::parse("Some Org:9.9.9.0-9.9.9.255", DEFAULT_FILTER_LEVEL);
        assert!(filter.is_filtered(Ipv4Addr::new(9, 9, 9, 9)));
    }

    #[test]
    fn reload_swaps_ranges_for_every_clone() {
        // CIPFilter::Reload parity: re-parsing the file swaps the live ranges,
        // and a clone captured before the reload observes the new content
        // (shared Arc backing).
        let filter = IpFilter::parse("1.2.3.0 - 1.2.3.255 , 100 , old", DEFAULT_FILTER_LEVEL);
        let captured = filter.clone();
        assert!(captured.is_filtered(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!captured.is_filtered(Ipv4Addr::new(9, 9, 9, 9)));

        filter.reload_from("9.9.9.0 - 9.9.9.255 , 100 , new", DEFAULT_FILTER_LEVEL);
        // The clone now sees the reloaded set: old range gone, new range active.
        assert!(!captured.is_filtered(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(captured.is_filtered(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured.source_sha256().as_deref(),
            Some("902eaff0cf61fee392a3ebf7edf3cfff4597a3fad3aedd2c1f4f856ad89f255d")
        );
    }

    #[test]
    fn file_reload_hashes_original_bytes_and_preserves_filter_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipfilter.dat");
        let body = format!(
            "# {}\r\n9.0.0.0 - 9.0.0.255 , 126 , wide\r\n\
             malformed\n9.0.0.1 - 9.0.0.3, 99\r\n\
             8.0.0.2 - 8.0.0.1\n10.0.0.0 - 10.0.0.2 , 127\n\
             Montréal:8.0.0.1-8.0.0.2",
            "x".repeat(96 * 1024)
        );
        let filter = IpFilter::default();
        let captured = filter.clone();
        std::fs::write(&path, &body).unwrap();
        filter.reload_file(&path, DEFAULT_FILTER_LEVEL).unwrap();
        assert_eq!(
            captured.loaded_snapshot(),
            (4, Some(hex::encode(Sha256::digest(body.as_bytes()))))
        );
        assert!(captured.is_filtered(Ipv4Addr::new(9, 0, 0, 255)));
        assert!(captured.is_filtered(Ipv4Addr::new(8, 0, 0, 1)));
        assert!(!captured.is_filtered(Ipv4Addr::new(10, 0, 0, 1)));
        std::fs::write(&path, []).unwrap();
        filter.reload_file(&path, DEFAULT_FILTER_LEVEL).unwrap();
        assert_eq!(
            captured.loaded_snapshot(),
            IpFilter::parse("", DEFAULT_FILTER_LEVEL).loaded_snapshot()
        );
    }

    #[test]
    fn file_reload_rejects_a_late_decode_error_without_installing_the_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipfilter.dat");
        let filter = IpFilter::parse("9.0.0.0 - 9.0.0.255", DEFAULT_FILTER_LEVEL);
        let captured = filter.clone();
        let before = captured.loaded_snapshot();
        let mut input = b"8.0.0.1 - 8.0.0.2\n".repeat(4096);
        input.push(0xff);
        std::fs::write(&path, input).unwrap();
        let error = filter.reload_file(&path, DEFAULT_FILTER_LEVEL).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(captured.loaded_snapshot(), before);
        assert!(captured.is_filtered(Ipv4Addr::new(9, 0, 0, 1)));
        assert!(!captured.is_filtered(Ipv4Addr::new(8, 0, 0, 1)));
    }

    // Run each reader in a separate process to compare peak resident memory.
    fn measure_file_load(load: impl Fn(&IpFilter, &std::path::Path)) {
        use std::io::{BufWriter, Write};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipfilter.dat");
        {
            let mut file = BufWriter::new(std::fs::File::create(&path).unwrap());
            for a in 0..16 {
                for b in 0..256 {
                    for c in 0..256 {
                        writeln!(
                            file,
                            "10.{a:03}.{b:03}.{c:03} - 10.{a:03}.{b:03}.{c:03} , 100 , local IP filter fixture"
                        )
                        .unwrap();
                    }
                }
            }
            file.flush().unwrap();
        }
        let bytes = std::fs::metadata(&path).unwrap().len();
        assert_eq!(bytes, 64 * 1024 * 1024);
        let filter = IpFilter::default();
        for phase in ["initial", "replace"] {
            let start = std::time::Instant::now();
            load(&filter, &path);
            let elapsed = start.elapsed();
            assert_eq!(filter.len(), 1_048_576);
            assert_eq!(
                filter.source_sha256().as_deref(),
                Some("4d1dc685cabc67a41ae59a1730edb862c87ced260dbc098bf42792bd06d09e82")
            );
            assert!(filter.is_filtered(Ipv4Addr::new(10, 15, 255, 255)));
            assert!(!filter.is_filtered(Ipv4Addr::new(10, 16, 0, 0)));
            println!(
                "ipfilter phase={phase} bytes={bytes} ranges={} elapsed_us={}",
                filter.len(),
                elapsed.as_micros()
            );
        }
    }

    #[test]
    #[ignore = "controlled 64 MiB IP filter comparison, run alone"]
    fn measure_whole_file_filter() {
        measure_file_load(|filter, path| {
            let body = std::fs::read_to_string(path).unwrap();
            filter.reload_from(&body, DEFAULT_FILTER_LEVEL);
        });
    }

    #[test]
    #[ignore = "controlled 64 MiB IP filter comparison, run alone"]
    fn measure_streamed_filter() {
        measure_file_load(|filter, path| {
            filter.reload_file(path, DEFAULT_FILTER_LEVEL).unwrap();
        });
    }

    #[test]
    fn empty_filter_never_filters() {
        let filter = IpFilter::parse("", DEFAULT_FILTER_LEVEL);
        assert!(filter.is_empty());
        assert!(!filter.is_filtered(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            filter.source_sha256().as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }
}
