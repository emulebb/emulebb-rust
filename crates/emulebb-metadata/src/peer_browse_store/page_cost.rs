//! Controlled saved-page alternatives on the real schema, without new indexes.
//! One mutable builder per run holds at most one generation's matching ordinals.

use super::*;
use rusqlite::ToSql;
use std::time::Instant;

const PAGE: usize = 100;
const LABEL: &str = "Album 03";
const WORD: &str = "Re\u{301}sume\u{301} file";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Current,
    Specialized,
    Ordinals,
    Production,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    Current,
    Offset,
    Seek,
    Cached,
}

fn plan(method: Method, text: &str, directory: Option<&str>) -> Plan {
    if method == Method::Current {
        Plan::Current
    } else if text.is_empty() && directory.is_none() {
        Plan::Seek
    } else if matches!(method, Method::Ordinals | Method::Production) {
        Plan::Cached
    } else {
        Plan::Offset
    }
}

fn statements(plan: Plan, text: &str, directory: Option<&str>) -> (String, String) {
    let mut predicate = "peer_id=?1".to_owned();
    if plan == Plan::Current {
        predicate.push_str(" AND instr(search_text, ?2)>0 AND (?3 IS NULL OR directory=?3)");
    } else {
        if directory.is_some() {
            predicate.push_str(" AND directory=?3");
        }
        if !text.is_empty() {
            predicate.push_str(" AND instr(search_text,?2)>0");
        }
    }
    let source = format!("FROM peer_browse_snapshot_files WHERE {predicate}");
    let (prepare, window) = match plan {
        // finish_peer_browse writes dense zero-based ordinals atomically.
        Plan::Seek => (
            format!("SELECT coalesce(max(ordinal)+1,0) {source}"),
            " AND ordinal>=?5 ORDER BY ordinal LIMIT ?4",
        ),
        Plan::Cached => (
            format!("SELECT ordinal {source} ORDER BY ordinal"),
            " AND ordinal BETWEEN ?5 AND ?6 ORDER BY ordinal LIMIT ?4",
        ),
        Plan::Offset | Plan::Current => (
            format!("SELECT count(*) {source}"),
            " ORDER BY ordinal LIMIT ?4 OFFSET ?5",
        ),
    };
    let page = format!(
        "SELECT f.directory, f.file_hash, f.display_name, f.size_bytes,
                m.rating, m.artist, m.album, m.title, m.codec, m.length_seconds, m.bitrate_kbps
         FROM (SELECT peer_id, ordinal, directory, file_hash, display_name, size_bytes
               {source}{window}) AS f
         LEFT JOIN peer_browse_snapshot_metadata m ON m.peer_id=f.peer_id AND m.ordinal=f.ordinal
         ORDER BY f.ordinal"
    );
    (prepare, page)
}

// Keep the original two-query implementation as an independent control.
pub(super) fn control(
    store: &MetadataStore,
    id: i64,
    filter: &str,
    directory: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Option<SavedPeerBrowse>> {
    let mut connection = store.connection()?;
    let tx = connection.transaction()?;
    let Some(saved_at_s) = tx
        .query_row(
            "SELECT saved_at_s FROM peer_browse_snapshots WHERE peer_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let filter = normalize_search_text(filter);
    let predicate = "peer_id=?1 AND instr(search_text, ?2)>0 AND (?3 IS NULL OR directory=?3)";
    let total: i64 = tx.query_row(
        &format!("SELECT count(*) FROM peer_browse_snapshot_files WHERE {predicate}"),
        params![id, filter, directory],
        |row| row.get(0),
    )?;
    // WHY: page the original name/directory filter first so skipped files
    // never require a metadata lookup or influence the number of results.
    let mut query = tx.prepare(&format!(
        "SELECT f.directory, f.file_hash, f.display_name, f.size_bytes,
                    m.rating, m.artist, m.album, m.title, m.codec, m.length_seconds, m.bitrate_kbps
             FROM (
                 SELECT peer_id, ordinal, directory, file_hash, display_name, size_bytes
                 FROM peer_browse_snapshot_files
                 WHERE {predicate} ORDER BY ordinal LIMIT ?4 OFFSET ?5
             ) AS f
             LEFT JOIN peer_browse_snapshot_metadata m
               ON m.peer_id=f.peer_id AND m.ordinal=f.ordinal
             ORDER BY f.ordinal",
    ))?;
    let files = query
        .query_map(
            params![
                id,
                filter,
                directory,
                i64::try_from(limit)?,
                i64::try_from(offset)?
            ],
            |row| {
                Ok(SavedPeerFile {
                    directory: row.get(0)?,
                    file_hash: row.get(1)?,
                    display_name: row.get(2)?,
                    size_bytes: crate::sql_value::unsigned(row, 3)?,
                    metadata: PeerBrowseMetadata::from_row(row, 4)?,
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(SavedPeerBrowse {
        saved_at_s,
        total: usize::try_from(total)?,
        files,
    }))
}

#[derive(Default)]
struct Scratch {
    key: Option<(i64, i64, String, Option<String>)>,
    positions: Vec<u32>,
    builds: usize,
    peak: usize,
}

impl Scratch {
    fn page(
        &mut self,
        store: &MetadataStore,
        peer: i64,
        method: Method,
        filter: &str,
        directory: Option<&str>,
        offset: usize,
    ) -> Result<Option<SavedPeerBrowse>> {
        if method == Method::Current {
            return control(store, peer, filter, directory, offset, PAGE);
        }
        if method == Method::Production {
            let result = store.saved_peer_browse(peer, filter, directory, offset, PAGE)?;
            self.peak = self.peak.max(store.saved_page_cache.retained_bytes());
            assert!(self.peak <= SNAPSHOT_MAX_FILES * size_of::<u32>() + 8192);
            return Ok(result);
        }
        let mut conn = store.connection()?;
        let tx = conn.transaction()?;
        let Some((generation, saved_at_s)) = tx
            .query_row(
                "SELECT attempt_generation,saved_at_s FROM peer_browse_snapshots WHERE peer_id=?1",
                [peer],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
        else {
            self.key = None;
            self.positions.clear();
            return Ok(None);
        };
        let text = normalize_search_text(filter);
        let plan = plan(method, &text, directory);
        let (prepare, page) = statements(plan, &text, directory);
        let inputs: [&dyn ToSql; 3] = [&peer, &text, &directory];
        let (total, start, end) = if plan == Plan::Cached {
            let key = (peer, generation, text.clone(), directory.map(str::to_owned));
            if self.key.as_ref() != Some(&key) {
                self.key = None;
                self.positions.clear();
                let mut statement = tx.prepare(&prepare)?;
                let count = statement.parameter_count();
                for row in statement.query_map(&inputs[..count], |row| row.get::<_, u32>(0))? {
                    ensure!(self.positions.len() < SNAPSHOT_MAX_FILES);
                    self.positions.push(row?);
                }
                let bytes = self.positions.capacity() * size_of::<u32>()
                    + key.2.capacity()
                    + key.3.as_ref().map_or(0, String::capacity);
                assert!(bytes <= SNAPSHOT_MAX_FILES.next_power_of_two() * 4 + 8192);
                self.peak = self.peak.max(bytes);
                self.builds += 1;
                self.key = Some(key);
            }
            let rows = &self.positions[offset.min(self.positions.len())..];
            let start = rows.first().copied().unwrap_or_default();
            let end = rows
                .iter()
                .take(PAGE)
                .next_back()
                .copied()
                .unwrap_or_default();
            (self.positions.len(), i64::from(start), i64::from(end))
        } else {
            let mut statement = tx.prepare(&prepare)?;
            let count = statement.parameter_count();
            let total: i64 = statement.query_row(&inputs[..count], |row| row.get(0))?;
            (usize::try_from(total)?, i64::try_from(offset)?, 0)
        };
        let mut files = Vec::new();
        if offset < total {
            let limit = PAGE as i64;
            let args: [&dyn ToSql; 6] = [&peer, &text, &directory, &limit, &start, &end];
            let mut statement = tx.prepare(&page)?;
            let count = statement.parameter_count();
            files = statement
                .query_map(&args[..count], |row| {
                    Ok(SavedPeerFile {
                        directory: row.get(0)?,
                        file_hash: row.get(1)?,
                        display_name: row.get(2)?,
                        size_bytes: crate::sql_value::unsigned(row, 3)?,
                        metadata: PeerBrowseMetadata::from_row(row, 4)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        Ok(Some(SavedPeerBrowse {
            saved_at_s,
            total,
            files,
        }))
    }
}

fn plans(store: &MetadataStore) {
    let conn = store.connection().unwrap();
    for (case, filter, directory) in [
        ("empty", "", None),
        ("directory", "", Some(LABEL)),
        ("substring", WORD, None),
        ("both", WORD, Some(LABEL)),
    ] {
        for method in [
            Method::Current,
            Method::Specialized,
            Method::Ordinals,
            Method::Production,
        ] {
            let selected = plan(method, filter, directory);
            // Filtered production uses Specialized on a miss, then the
            // Ordinals range query on repeated pages of the same snapshot.
            let (count, page) = if method == Method::Production && selected == Plan::Seek {
                (
                    saved_page::DENSITY.to_owned(),
                    statements(Plan::Cached, filter, directory).1,
                )
            } else {
                statements(selected, filter, directory)
            };
            for (kind, sql) in [("count", count), ("page", page)] {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let args: [&dyn ToSql; 6] = [&1i64, &filter, &directory, &100, &0, &100];
                let n = stmt.parameter_count();
                let paths = stmt
                    .query_map(&args[..n], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("saved-plan case={case} method={method:?} kind={kind} {paths:?}");
            }
        }
    }
}

pub(super) fn fixture(size: usize) -> Vec<SavedPeerFile> {
    let width = size / 10;
    (0..size)
        .map(|ordinal| {
            let index = ordinal % width;
            let mut file_hash = [0u8; 16];
            file_hash[..8].copy_from_slice(&((index % 997 + 1) as u64).to_le_bytes());
            SavedPeerFile {
                directory: Some(format!("Album {:02}", ordinal / width)),
                file_hash,
                display_name: String::from(if index % 20 == 0 {
                    "Résumé Ｆile.PDF"
                } else {
                    "Twin Library.pdf"
                }),
                size_bytes: (index % 997 + 2) as u64,
                metadata: (index == 0).then(|| {
                    Box::new(PeerBrowseMetadata {
                        rating: 3,
                        ..Default::default()
                    })
                }),
            }
        })
        .collect()
}

pub(super) fn save(store: &MetadataStore, hash: [u8; 16], rows: &[SavedPeerFile]) -> i64 {
    let endpoint = "192.0.2.1:4662".parse().unwrap();
    let id = store
        .observe_browse_peer(hash, endpoint, true, 100)
        .unwrap();
    let attempt = store
        .begin_peer_browse(hash, endpoint, 100, None)
        .unwrap()
        .unwrap();
    let snapshot = PeerBrowseSnapshot::prepare(rows.iter().map(|row| PeerBrowseSnapshotRow {
        directory: row.directory.as_deref(),
        file_hash: row.file_hash,
        display_name: &row.display_name,
        size_bytes: row.size_bytes,
        metadata: row.metadata.as_deref(),
    }))
    .unwrap();
    store
        .finish_peer_browse(attempt, PeerBrowseStatus::Complete, 100, Some(snapshot))
        .unwrap();
    id
}

#[test]
fn peer_page_saved_same_second_replacement_failure_and_cascade() {
    let store = MetadataStore::in_memory().unwrap();
    let rows = fixture(100);
    let id = save(&store, [1; 16], &rows);
    let mut scratch = Scratch::default();
    let page = |cache: &mut Scratch, id, offset| {
        cache
            .page(&store, id, Method::Ordinals, WORD, None, offset)
            .unwrap()
    };
    assert_eq!(page(&mut scratch, id, 0).unwrap().total, 10);
    let endpoint = "192.0.2.1:4662".parse().unwrap();
    let attempt = store
        .begin_peer_browse([1; 16], endpoint, 100, None)
        .unwrap()
        .unwrap();
    store
        .finish_peer_browse(attempt, PeerBrowseStatus::Timeout, 100, None)
        .unwrap();
    assert_eq!(page(&mut scratch, id, 9).unwrap().files.len(), 1);
    assert_eq!(scratch.builds, 1);
    assert_eq!(save(&store, [1; 16], &rows[..10]), id);
    assert_eq!(page(&mut scratch, id, 0).unwrap().total, 1);
    assert!(page(&mut scratch, id, 17).unwrap().files.is_empty());
    assert_eq!(scratch.builds, 2);
    let replacement = save(&store, [2; 16], &rows[1..]);
    assert_ne!(replacement, id);
    assert_eq!(page(&mut scratch, replacement, 0).unwrap().total, 9);
    store
        .observe_browse_peer([3; 16], endpoint, false, 100 + KNOWN_PEER_AGE_S + 1)
        .unwrap();
    assert!(page(&mut scratch, replacement, 0).is_none());
}

fn replay(
    store: &MetadataStore,
    id: i64,
    all: &[SavedPeerFile],
    method: Method,
    case: &str,
    filters: &[(&str, Option<&str>)],
) {
    let mut scratch = Scratch::default();
    let mut times = Vec::new();
    let mut examined = 0usize;
    for &(filter, directory) in filters {
        let needle = normalize_search_text(filter);
        let selected = plan(method, &needle, directory);
        let expected: Vec<_> = all
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                if directory.is_some() && directory != row.directory.as_deref() {
                    return None;
                }
                let name = format!(
                    "{} {}",
                    row.display_name,
                    row.directory.as_deref().unwrap_or_default()
                );
                (needle.is_empty() || normalize_search_text(&name).contains(&needle))
                    .then_some(index)
            })
            .collect();
        let pages = if filters.len() > 1 {
            1
        } else {
            expected.len().div_ceil(PAGE).max(1)
        };
        for page in 0..pages {
            let offset = page * PAGE;
            let before = scratch.builds;
            let start = Instant::now();
            let actual = scratch
                .page(store, id, method, filter, directory, offset)
                .unwrap()
                .unwrap();
            times.push(start.elapsed().as_nanos());
            assert_eq!(actual.saved_at_s, 100);
            assert_eq!(actual.total, expected.len());
            let window = &expected[offset..expected.len().min(offset + PAGE)];
            assert_eq!(actual.files.len(), window.len());
            for (actual, &index) in actual.files.iter().zip(window) {
                let row = &all[index];
                assert_eq!(actual.file_hash, row.file_hash);
                assert_eq!(actual.display_name, row.display_name);
                assert_eq!(actual.size_bytes, row.size_bytes);
                assert_eq!(actual.directory, row.directory);
                assert_eq!(actual.metadata, row.metadata);
            }
            // Model file-row visits from the displayed query plans and the
            // exact ordinal of each limit boundary. Exclude metadata probes,
            // B-tree descent and planner work. All directories are contiguous.
            let range = if selected != Plan::Current && directory.is_some() {
                all.len() / 10
            } else {
                all.len()
            };
            if method == Method::Production {
                // Page zero verifies density or counts the filtered subset.
                // A second filtered page builds ordinals once, then the range
                // remains bounded by that page's actual first/last matches.
                if page == 0 || (selected == Plan::Cached && page == 1) {
                    examined += range;
                }
                examined += if selected == Plan::Seek {
                    window.len()
                } else if page == 0 {
                    window.last().map_or(0, |last| last % range + 1)
                } else {
                    window
                        .first()
                        .zip(window.last())
                        .map_or(0, |(first, last)| last - first + 1)
                };
                continue;
            }
            examined += match selected {
                Plan::Seek => 1 + window.len(),
                Plan::Cached => {
                    let scan = if scratch.builds != before { range } else { 0 };
                    scan + window
                        .first()
                        .zip(window.last())
                        .map_or(0, |(first, last)| last - first + 1)
                }
                Plan::Current | Plan::Offset => {
                    let read = if window.is_empty() && selected == Plan::Offset {
                        0
                    } else if window.len() < PAGE {
                        range
                    } else {
                        window[PAGE - 1] % range + 1
                    };
                    range + read
                }
            };
        }
    }
    let pages = times.len();
    let (first, middle, last) = (times[0], times[pages / 2], times[pages - 1]);
    times.sort_unstable();
    eprintln!(
        "saved-page files={} case={case} method={method:?} pages={pages} modeled_file_rows={examined} \
         file_normalizations=0 peak_retained_bytes={} first_ns={first} middle_ns={middle} last_ns={last} \
         p95_ns={} total_ns={}",
        all.len(),
        scratch.peak,
        times[(pages * 95).div_ceil(100) - 1],
        times.iter().sum::<u128>(),
    );
}

#[test]
#[ignore = "controlled saved browse traversal, run alone in release mode with --nocapture"]
fn peer_page_saved_full_traversal() {
    for size in [1000, SNAPSHOT_MAX_FILES] {
        let root = tempfile::tempdir().unwrap();
        let store = MetadataStore::open(root.path().join("catalog.db")).unwrap();
        let all = fixture(size);
        let id = save(&store, [1; 16], &all);
        if size == SNAPSHOT_MAX_FILES {
            plans(&store);
        }
        for method in [
            Method::Current,
            Method::Specialized,
            Method::Ordinals,
            Method::Production,
        ] {
            for (case, filter, directory) in [
                ("empty", "", None),
                ("directory", "", Some(LABEL)),
                ("substring", WORD, None),
                ("both", WORD, Some(LABEL)),
                ("none", "never-present", None),
            ] {
                replay(&store, id, &all, method, case, &[(filter, directory)]);
            }
            replay(
                &store,
                id,
                &all,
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
