//! Keep the original scan, two single-builder experiments and production on identical data.
use super::*;
use emulebb_metadata::normalize_search_text;

const PAGE: usize = 100;
const LABEL: &str = "Album 03";
const WORD: &str = "Re\u{301}sume\u{301} file";

#[derive(Debug, Clone, Copy)]
enum Method {
    Current,
    Text,
    Ordinals,
    Live,
}

#[derive(Default)]
struct Scratch {
    version: Option<(u64, u64)>,
    key: Option<(String, Option<String>)>,
    positions: Vec<u32>,
    text: Vec<Box<str>>,
    rows: usize,
    normalized: usize,
    peak: usize,
}

fn searchable(row: &PeerBrowseResult) -> String {
    normalize_search_text(&format!(
        "{} {}",
        row.file.display_name,
        row.directory.as_deref().unwrap_or_default(),
    ))
}

// Frozen unindexed control from 931a3b70. Keep it independent of production filtering.
fn control_page(
    reg: &PeerBrowseRegistry,
    hash: Option<[u8; 16]>,
    endpoint: SocketAddr,
    search_id: u64,
    query: &PeerBrowseQuery,
) -> Option<PeerBrowsePage> {
    let PeerBrowseQuery {
        offset,
        limit,
        filter,
        directory,
    } = query;
    let (offset, limit, directory) = (*offset, *limit, directory.as_deref());
    if filter.is_empty() && directory.is_none() {
        return reg.page_for_peer(hash, endpoint, search_id, offset, limit);
    }
    let (status, chunks) = {
        let mut state = reg.state.lock().ok()?;
        state.expire(Instant::now());
        let record = state.searches.get(&search_id)?;
        if !record.matches_peer(hash, endpoint) {
            return None;
        }
        (record.status, record.chunks.clone())
    };
    let filter = emulebb_metadata::normalize_search_text(filter);
    let mut files = Vec::new();
    let mut total = 0;
    for file in chunks.iter().flat_map(|chunk| chunk.iter()) {
        let label = file.directory.as_deref();
        if directory.is_some_and(|directory| Some(directory) != label) {
            continue;
        }
        if !filter.is_empty()
            && !emulebb_metadata::normalize_search_text(&format!(
                "{} {}",
                file.file.display_name,
                label.unwrap_or("")
            ))
            .contains(&filter)
        {
            continue;
        }
        if total >= offset && files.len() < limit.min(MAX_PAGE) {
            files.push(file.clone());
        }
        total += 1;
    }
    Some(PeerBrowsePage {
        search_id,
        status,
        offset: offset.min(total),
        total,
        files,
    })
}

impl Scratch {
    fn page(
        &mut self,
        reg: &PeerBrowseRegistry,
        id: u64,
        hash: [u8; 16],
        query: &PeerBrowseQuery,
        method: Method,
    ) -> Option<PeerBrowsePage> {
        if matches!(method, Method::Current) {
            return control_page(reg, Some(hash), endpoint(), id, query);
        }
        if matches!(method, Method::Live) || query.filter.is_empty() && query.directory.is_none() {
            return reg.filtered_page_for_peer(Some(hash), endpoint(), id, query);
        }
        let (revision, status, total, chunks) = {
            let mut state = reg.state.lock().unwrap();
            state.expire(Instant::now());
            let record = state.searches.get(&id)?;
            if !record.matches_peer(Some(hash), endpoint()) {
                return None;
            }
            (
                record.revision,
                record.status,
                record.total,
                record.chunks.clone(),
            )
        };
        if self.version != Some((id, revision)) {
            self.version = Some((id, revision));
            self.key = None;
            self.text = Vec::new();
            self.positions = Vec::new();
        }
        let filter = normalize_search_text(&query.filter);
        let directory = query.directory.as_deref();
        let limit = query.limit.min(MAX_PAGE);
        let mut files = Vec::new();
        let mut hits = 0;
        if matches!(method, Method::Text) && !filter.is_empty() && self.text.is_empty() {
            self.text = Vec::with_capacity(total);
            let mut bytes = self.text.capacity() * size_of::<Box<str>>();
            for row in chunks.iter().flat_map(|chunk| chunk.iter()) {
                let text = searchable(row).into_boxed_str();
                bytes += text.len();
                assert!(bytes <= 8 * 1024 * 1024, "normalization experiment budget");
                self.text.push(text);
            }
            self.peak = self.peak.max(bytes);
            self.normalized += total;
            self.rows += total;
        }
        if self
            .key
            .as_ref()
            .is_none_or(|(text, dir)| *text != filter || dir.as_deref() != directory)
        {
            self.positions.clear();
            for (index, row) in chunks.iter().flat_map(|chunk| chunk.iter()).enumerate() {
                self.rows += 1;
                if directory.is_some() && directory != row.directory.as_deref() {
                    continue;
                }
                if !filter.is_empty() {
                    if let Some(text) = self.text.get(index) {
                        if !text.contains(&filter) {
                            continue;
                        }
                    } else {
                        self.normalized += 1;
                        if !searchable(row).contains(&filter) {
                            continue;
                        }
                    }
                }
                if matches!(method, Method::Ordinals) {
                    self.positions.push(u32::try_from(index).unwrap());
                } else {
                    if hits >= query.offset && files.len() < limit {
                        files.push(row.clone());
                    }
                    hits += 1;
                }
            }
            if matches!(method, Method::Ordinals) {
                let bytes = self.positions.capacity() * size_of::<u32>()
                    + filter.capacity()
                    + directory.map_or(0, str::len);
                assert!(bytes <= MAX_FILES.next_power_of_two() * 4 + 8192);
                self.peak = self.peak.max(bytes);
                self.key = Some((filter, query.directory.clone()));
            }
        }
        if matches!(method, Method::Ordinals) {
            hits = self.positions.len();
            let mut iter = chunks.iter();
            let mut chunk = iter.next();
            let mut base = 0;
            for &index in self.positions.iter().skip(query.offset).take(limit) {
                let index = index as usize;
                while let Some(rows) = chunk {
                    if index < base + rows.len() {
                        break;
                    }
                    base += rows.len();
                    chunk = iter.next();
                }
                files.push(chunk.unwrap()[index - base].clone());
                self.rows += 1;
            }
        }
        Some(PeerBrowsePage {
            search_id: id,
            status,
            total: hits,
            offset: query.offset.min(hits),
            files,
        })
    }
}

fn query(filter: &str, directory: Option<&str>, offset: usize) -> PeerBrowseQuery {
    PeerBrowseQuery {
        offset,
        limit: PAGE,
        filter: filter.to_owned(),
        directory: directory.map(str::to_owned),
    }
}

fn begin(reg: &PeerBrowseRegistry) -> (PeerBrowseSession, u64, Vec<Vec<u8>>) {
    let mut peer = session(reg, true);
    let id = reg.start(Some(HASH), endpoint()).unwrap().search_id;
    assert!(peer.try_recv().is_some());
    let labels: Vec<_> = (0..10)
        .map(|i| format!("Album {i:02}").into_bytes())
        .collect();
    let packet = encode_browse_dirs(&labels).unwrap();
    assert!(peer.handle_reply(packet[5], &packet[6..]).is_some());
    (peer, id, labels)
}

fn append(peer: &PeerBrowseSession, label: &[u8], len: usize) {
    let rows: Vec<_> = (0..len)
        .map(|ordinal| {
            let mut row = file((ordinal % 997 + 1) as u64);
            row.display_name = if ordinal % 20 == 0 {
                "Résumé Ｆile.PDF"
            } else {
                "Twin Library.pdf"
            }
            .into();
            if ordinal == 0 {
                row.metadata = Some(Box::new(emulebb_metadata::PeerBrowseMetadata {
                    rating: 3,
                    ..Default::default()
                }));
            }
            row
        })
        .collect();
    let packet = response(Some(label), &rows);
    let _ = peer.handle_reply(packet[5], &packet[6..]);
}

#[test]
fn peer_page_reuse_checks_incoming_chunks_identity_status_and_expiry() {
    for method in [Method::Text, Method::Ordinals, Method::Live] {
        let reg = PeerBrowseRegistry::default();
        let (mut peer, id, labels) = begin(&reg);
        let mut scratch = Scratch::default();
        let q = query(WORD, None, 0);
        append(&peer, &labels[0], 20);
        let first = scratch.page(&reg, id, HASH, &q, method).unwrap();
        assert_eq!(first.total, 1);
        assert_eq!(first.status, PeerBrowseStatus::Pending);
        append(&peer, &labels[1], 20);
        let second = scratch.page(&reg, id, HASH, &q, method).unwrap();
        assert_eq!(second.total, 2);
        assert_eq!(second.files[1].directory.as_deref(), Some("Album 01"));
        assert!(scratch.page(&reg, id, [9; 16], &q, method).is_none());
        let past = scratch
            .page(&reg, id, HASH, &query(WORD, None, 100), method)
            .unwrap();
        assert_eq!(past.offset, 2);
        assert!(past.files.is_empty());
        assert!(peer.handle_reply(OP_ASKSHAREDDENIEDANS, &[]).is_none());
        assert_eq!(
            scratch.page(&reg, id, HASH, &q, method).unwrap().status,
            PeerBrowseStatus::Denied
        );
        let next = reg.start(Some(HASH), endpoint()).unwrap().search_id;
        assert!(peer.try_recv().is_some());
        assert!(peer.handle_reply(OP_ASKSHAREDDENIEDANS, &[]).is_none());
        assert_eq!(scratch.page(&reg, next, HASH, &q, method).unwrap().total, 0);
        reg.state.lock().unwrap().expire(Instant::now() + RETENTION);
        assert!(scratch.page(&reg, next, HASH, &q, method).is_none());
    }
}

#[test]
fn peer_page_live_index_has_one_owner_and_matches_the_scan_across_boundaries() {
    let reg = PeerBrowseRegistry::default();
    let (peer, id, labels) = begin(&reg);
    for label in &labels {
        append(&peer, label, 60);
    }
    let compare = |q: PeerBrowseQuery| {
        let expected = control_page(&reg, Some(HASH), endpoint(), id, &q).unwrap();
        let actual = reg
            .filtered_page_for_peer(Some(HASH), endpoint(), id, &q)
            .unwrap();
        assert_eq!(actual.status, expected.status);
        assert_eq!(
            (actual.total, actual.offset),
            (expected.total, expected.offset)
        );
        assert_eq!(actual.files, expected.files);
    };
    compare(query("pdf", None, 58));
    compare(PeerBrowseQuery {
        limit: usize::MAX,
        ..query("ＰＤＦ", None, 0)
    });
    compare(query("pdf", None, usize::MAX));
    let usage = || {
        let state = reg.state.lock().unwrap();
        let index = state.matches.as_ref().unwrap();
        (index.hits, index.retained_bytes())
    };
    assert_eq!(usage(), (2, 600 * size_of::<u32>() + 3));
    // Simulate a concurrent reader without permitting a second builder.
    let slot = reg.filter_slot.try_lock().unwrap();
    compare(query(WORD, Some(LABEL), 0));
    drop(slot);
    compare(query(&"x".repeat(8193), None, 0));
    compare(query("", Some(LABEL), 4));
    compare(query("!", Some("album 03"), 0));
    compare(query("", None, 59));
    assert_eq!(usage(), (2, 600 * size_of::<u32>() + 3));
    for q in [
        query(WORD, Some(LABEL), 0),
        query("Résumé file", Some(LABEL), 1),
        query(WORD, Some("Album 02"), 0),
        query(WORD, None, 2),
        query("no match", None, 0),
        query("no match", None, 1),
    ] {
        compare(q);
    }
    assert_eq!(usage(), (1, "no match".len()));
    drop(peer);
    compare(query("no match", None, 0));
    assert_eq!(usage(), (0, "no match".len()), "session retired");
    reg.state.lock().unwrap().expire(Instant::now() + RETENTION);
    assert!(reg.state.lock().unwrap().matches.is_none());
}

#[test]
fn peer_page_live_builder_rejects_new_replies_status_and_replaced_sessions() {
    let reg = PeerBrowseRegistry::default();
    let (mut peer, id, labels) = begin(&reg);
    let q = query(WORD, None, 0);
    let read = |id, hash| reg.filtered_page_for_peer(Some(hash), endpoint(), id, &q);
    let take = || reg.state.lock().unwrap().matches.take().unwrap();
    append(&peer, &labels[0], 20);
    assert_eq!(read(id, HASH).unwrap().total, 1);
    let old = take();
    append(&peer, &labels[1], 20);
    assert!(!old.current(&reg.state.lock().unwrap()));
    assert_eq!(read(id, HASH).unwrap().total, 2);
    let partial = take();
    assert!(peer.handle_reply(OP_ASKSHAREDDENIEDANS, &[]).is_none());
    assert!(!partial.current(&reg.state.lock().unwrap()));
    let denied = read(id, HASH).unwrap();
    assert_eq!((denied.status, denied.total), (PeerBrowseStatus::Denied, 2));
    let next = reg.start(Some(HASH), endpoint()).unwrap().search_id;
    assert!(peer.try_recv().is_some());
    assert_eq!(read(next, HASH).unwrap().total, 0);
    drop(peer);
    let other = [7; 16];
    let mut replacement = reg
        .register(other, endpoint(), true, false, Ed2kStringEncoding::Utf8)
        .unwrap();
    let latest = reg.start(Some(other), endpoint()).unwrap().search_id;
    assert!(replacement.try_recv().is_some());
    let packet = response(None, &[file(1)]);
    assert!(replacement.handle_reply(packet[5], &packet[6..]).is_none());
    assert!(read(id, other).is_none());
    assert!(read(latest, HASH).is_none());
    let new_page = read(latest, other).unwrap();
    assert_eq!(
        (new_page.status, new_page.total),
        (PeerBrowseStatus::Complete, 0)
    );
}

fn replay(
    reg: &PeerBrowseRegistry,
    id: u64,
    method: Method,
    case: &str,
    filters: &[(&str, Option<&str>)],
) {
    if matches!(method, Method::Live) {
        // Keep first-page costs independent of the preceding replay.
        reg.state.lock().unwrap().matches = None;
    }
    let chunks = reg.state.lock().unwrap().searches[&id].chunks.clone();
    let all: Vec<_> = chunks.iter().flat_map(|chunk| chunk.iter()).collect();
    let mut scratch = Scratch::default();
    let mut times = Vec::new();
    for &(filter, directory) in filters {
        let needle = normalize_search_text(filter);
        let mut candidates = 0;
        let expected: Vec<_> = all
            .iter()
            .copied()
            .filter(|row| {
                if directory.is_some() && directory != row.directory.as_deref() {
                    return false;
                }
                candidates += 1;
                needle.is_empty() || searchable(row).contains(&needle)
            })
            .collect();
        let pages = if filters.len() > 1 {
            1
        } else {
            expected.len().div_ceil(PAGE).max(1)
        };
        for page in 0..pages {
            let offset = page * PAGE;
            let q = query(filter, directory, offset);
            let started = Instant::now();
            let actual = scratch.page(reg, id, HASH, &q, method).unwrap();
            times.push(started.elapsed().as_nanos());
            assert_eq!(actual.status, PeerBrowseStatus::Complete);
            assert_eq!(actual.total, expected.len());
            assert_eq!(actual.offset, offset);
            assert!(
                actual
                    .files
                    .iter()
                    .eq(expected.iter().copied().skip(offset).take(PAGE))
            );
            // Current examines every row and only normalizes directory
            // survivors. The no-filter path skips whole chunks for all arms.
            if filter.is_empty() && directory.is_none() {
                scratch.rows += actual.files.len();
            } else if matches!(method, Method::Current) {
                scratch.rows += all.len();
                if !needle.is_empty() {
                    scratch.normalized += candidates;
                }
            } else if matches!(method, Method::Live) {
                // Every first page in this fixture has a distinct normalized
                // key. Count one label probe per chunk for exact directories.
                if needle.is_empty() || page == 0 {
                    scratch.rows += usize::from(directory.is_some()) * chunks.len();
                }
                if !needle.is_empty() && page == 0 {
                    scratch.rows += candidates;
                    scratch.normalized += candidates;
                } else {
                    scratch.rows += actual.files.len();
                }
                let state = reg.state.lock().unwrap();
                if !needle.is_empty() {
                    let index = state.matches.as_ref().expect("live match list");
                    assert_eq!(index.hits, page, "one indexed scan per filter");
                    scratch.peak = scratch.peak.max(index.retained_bytes());
                }
            }
        }
    }
    let pages = times.len();
    let (first, middle, last) = (times[0], times[pages / 2], times[pages - 1]);
    times.sort_unstable();
    eprintln!(
        "live-page files={} case={case} method={method:?} pages={pages} rows={} normalized={} \
         peak_retained_bytes={} first_ns={first} middle_ns={middle} last_ns={last} p95_ns={} total_ns={}",
        all.len(),
        scratch.rows,
        scratch.normalized,
        scratch.peak,
        times[(pages * 95).div_ceil(100) - 1],
        times.iter().sum::<u128>(),
    );
}

#[test]
#[ignore = "controlled full peer browse traversal, run alone in release mode with --nocapture"]
fn peer_page_live_full_traversal() {
    for size in [1000, MAX_FILES] {
        let reg = PeerBrowseRegistry::default();
        let (peer, id, labels) = begin(&reg);
        for label in &labels {
            append(&peer, label, size / labels.len());
        }
        assert_eq!(reg.page(id, 0, 1).unwrap().total, size);
        for method in [
            Method::Current,
            Method::Text,
            Method::Ordinals,
            Method::Live,
        ] {
            for (case, filter, directory) in [
                ("empty", "", None),
                ("directory", "", Some(LABEL)),
                ("substring", WORD, None),
                ("both", WORD, Some(LABEL)),
                ("none", "never-present", None),
            ] {
                replay(&reg, id, method, case, &[(filter, directory)]);
            }
            replay(
                &reg,
                id,
                method,
                "changing",
                &[
                    ("t", None),
                    ("twi", None),
                    ("twin", None),
                    ("twin", Some(LABEL)),
                    (WORD, Some(LABEL)),
                    (WORD, None),
                    ("never-present", None),
                    ("PDF", None),
                ],
            );
        }
    }
}
