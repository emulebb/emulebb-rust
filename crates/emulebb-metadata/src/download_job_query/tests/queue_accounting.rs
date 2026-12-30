//! Disposable, warmed metadata comparison. No REST serialization, Tokio
//! scheduling or process RSS is measured. Times include the real reader mutex,
//! WAL reads and FULL-synchronous writes. Run alone, preferably optimized.
//! A wave has exactly one generation transition. This makes the sentinel an
//! unambiguous snapshot oracle even when a writer wins the race to the WAL.

use super::*;
use rusqlite::{Connection, StatementStatus};
use serde_json::json;
use std::{
    path::PathBuf,
    sync::{Barrier, mpsc},
    time::{Duration, Instant},
};

const POOL: usize = 2048;
const SENTINEL: usize = POOL + 1;
const BINDS: usize = 32;
const CYCLES: usize = 12;

// This cache key must match exclude_selected_from_waiting exactly. Check the
// measured SQLite execution count below so drift cannot yield plausible data.
const POINT_SQL: &str = "SELECT EXISTS(SELECT 1 FROM download_jobs WHERE id=?1
             AND removed_at_s IS NULL AND finalized_at_s IS NULL
             AND delete_requested_at_s IS NULL AND intent='started'
             AND storage_failure_code IS NULL AND expected_size_bytes IS NOT NULL
             AND NOT(payload_complete AND NOT final_rehash_pending))";
const SET_SQL: &str = "SELECT count(*) FROM download_jobs WHERE id IN
             (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
             AND removed_at_s IS NULL AND finalized_at_s IS NULL
             AND delete_requested_at_s IS NULL AND intent='started'
             AND storage_failure_code IS NULL AND expected_size_bytes IS NOT NULL
             AND NOT(payload_complete AND NOT final_rehash_pending)";

fn seed(store: &MetadataStore, history: usize) {
    let db = store.connection().unwrap();
    assert_eq!(
        db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    assert_eq!(
        db.query_row("PRAGMA synchronous", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        2
    );
    db.execute_batch(&format!("BEGIN;
        INSERT INTO local_paths(id,display_path,native_path,search_key,sort_key,file_name_search_key,platform)
            VALUES(1,'/sample/output',CAST('/sample/output' AS BLOB),'/sample/output','/sample/output','output','unix');
        WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<{last})
        INSERT INTO known_files(id,ed2k_hash,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
            SELECT id,CAST(printf('%016x',id) AS BLOB),'sample',0,0,0 FROM ids;
        INSERT INTO download_jobs(id,known_file_id,display_name,expected_size_bytes,part_size_bytes,part_count,
            intent,delivery_state,delivery_ownership,delivered_path_id,payload_complete,finalized_at_s,created_at_s,updated_at_s)
            SELECT id,id,'sample',16,16,1,
                CASE WHEN id<={POOL} AND id%7<>0 THEN 'started' ELSE 'stopped' END,
                CASE WHEN id>{SENTINEL} THEN 'delivered' ELSE 'pending' END,
                CASE WHEN id>{SENTINEL} THEN 'unowned' ELSE 'none' END,
                CASE WHEN id>{SENTINEL} THEN 1 END,id>{SENTINEL},CASE WHEN id>{SENTINEL} THEN 1 END,0,0
            FROM known_files;
        COMMIT;", last = SENTINEL + history)).unwrap();
}

fn generation(store: &MetadataStore) -> usize {
    store
        .connection()
        .unwrap()
        .query_row(
            "SELECT execution_generation FROM download_jobs WHERE id=1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        .try_into()
        .unwrap()
}

fn write(store: &MetadataStore) {
    let mut db = store.connection().unwrap();
    let tx = db.transaction().unwrap();
    assert_eq!(
        tx.execute(
            "UPDATE download_jobs SET execution_generation=execution_generation+1,
        intent=CASE WHEN intent='started' THEN 'stopped' ELSE 'started' END WHERE id=1",
            []
        )
        .unwrap(),
        1
    );
    // Toggle visibility of another, stopped job to encode the snapshot in
    // total. It never participates in the selected IDs or the waiting count.
    assert_eq!(
        tx.execute(
            "UPDATE download_jobs SET removed_at_s=CASE WHEN removed_at_s IS NULL THEN 1 END
         WHERE id=?1",
            [i64::try_from(SENTINEL).unwrap()]
        )
        .unwrap(),
        1
    );
    tx.commit().unwrap();
}

fn chunked(tx: &Connection, ids: &[JobId], mut waiting: u64) -> u64 {
    assert!(ids.windows(2).all(|ids| ids[0] < ids[1]));
    let mut stmt = tx.prepare_cached(SET_SQL).unwrap();
    for chunk in ids.chunks(BINDS) {
        // JobId and download_jobs.id are strictly positive. Pad the final
        // batch with a nonmatching key to keep the cached statement bounded.
        let mut keys = [0i64; BINDS];
        for (key, id) in keys.iter_mut().zip(chunk) {
            *key = id.get();
        }
        let eligible: u64 = stmt
            .query_row(params_from_iter(keys), |r| crate::sql_value::unsigned(r, 0))
            .unwrap();
        waiting = waiting.checked_sub(eligible).unwrap();
    }
    waiting
}

#[derive(Clone, Copy)]
struct Case {
    history: usize,
    readers: usize,
    selected: usize,
    distinct: bool,
}

impl Case {
    fn ids(self, reader: usize) -> Vec<JobId> {
        if self.selected == 0 {
            return Vec::new();
        }
        let offset = if self.distinct { reader * 17 } else { 0 };
        let mut ids = Vec::with_capacity(self.selected + 1);
        for i in 0..self.selected {
            // Coprime stride makes the ordered sets unique across offsets.
            ids.push(JobId::new(((i * 73 + offset) % POOL + 1) as i64).unwrap());
        }
        ids.push(ids[0]); // One owner is also verifying.
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    fn expected(self, ids: &[JobId], running: bool) -> (u64, MetadataTransferCounts) {
        assert_eq!(ids.len(), self.selected);
        let owners = ids
            .iter()
            .filter(|id| {
                if id.get() == 1 {
                    running
                } else {
                    id.get() % 7 != 0
                }
            })
            .count();
        let waiting = POOL - POOL / 7 - usize::from(!running) - owners;
        (
            waiting as u64,
            MetadataTransferCounts {
                total: self.history + POOL + usize::from(running),
                completed: self.history,
            },
        )
    }
}

#[derive(Clone, Copy)]
enum Method {
    Point,
    Set,
}

struct Read {
    reader: usize,
    begin: Instant,
    queued: Instant,
    acquired: Instant,
    end: Instant,
    result: (u64, MetadataTransferCounts),
    scratch: usize,
}

fn read(store: &MetadataStore, case: Case, reader: usize, method: Method) -> Read {
    let begin = Instant::now();
    let ids = case.ids(reader);
    let queued = Instant::now();
    let mut db = store.download_read_connection().unwrap();
    let acquired = Instant::now();
    // Split the production transfer_status_counts path at lock acquisition.
    // Keep summary, snapshot and point lookup helpers identical.
    let result = if ids.is_empty() {
        transfer_summary(&db).unwrap()
    } else {
        let tx = db.transaction().unwrap();
        let (waiting, counts) = transfer_summary(&tx).unwrap();
        let waiting = match method {
            Method::Point => exclude_selected_from_waiting(&tx, &ids, waiting).unwrap(),
            Method::Set => chunked(&tx, &ids, waiting),
        };
        (waiting, counts)
    };
    drop(db);
    let end = Instant::now();
    Read {
        reader,
        begin,
        queued,
        acquired,
        end,
        result,
        scratch: ids.capacity() * size_of::<JobId>(),
    }
}

struct Wave {
    reads: Vec<Read>,
    write_start: Instant,
    committed: Instant,
}

// Per-response data stops at reader release. Validation and reporting are
// outside the timed path. A request assembling after the owner acquired the
// mutex does not count as a candidate, even if it sees the same snapshot.
#[derive(Default)]
struct Stats {
    assembly: Vec<Duration>,
    queue: Vec<Duration>,
    sql: Vec<Duration>,
    total: Vec<Duration>,
    writes: Vec<Duration>,
    overlap_candidates: usize,
    commits_before_last_read: usize,
    ids_bytes: usize,
}

impl Stats {
    fn record(&mut self, case: Case, mut wave: Wave, was_running: bool) {
        self.writes.push(wave.committed - wave.write_start);
        self.commits_before_last_read +=
            usize::from(wave.reads.iter().any(|r| wave.committed < r.end));
        wave.reads.sort_unstable_by_key(|r| r.acquired);
        let mut owners: [Option<Instant>; 2] = [None; 2];
        for r in wave.reads {
            let running = r.result.1.total == case.history + SENTINEL;
            assert_eq!(r.result, case.expected(&case.ids(r.reader), running));
            if r.end < wave.write_start {
                assert_eq!(running, was_running);
            } else if r.acquired > wave.committed {
                assert_ne!(running, was_running);
            }
            let owner = &mut owners[usize::from(running)];
            if !case.distinct && owner.is_some_and(|a| r.queued < a) {
                self.overlap_candidates += 1;
            } else {
                *owner = Some(r.acquired);
            }
            self.ids_bytes = self.ids_bytes.max(r.scratch);
            self.assembly.push(r.queued - r.begin);
            self.queue.push(r.acquired - r.queued);
            self.sql.push(r.end - r.acquired);
            self.total.push(r.end - r.begin);
        }
    }

    fn report(
        &mut self,
        case: Case,
        method: &str,
        lookups: usize,
        stmt_bytes: usize,
        bind_bytes: usize,
    ) {
        fn p95_ns(values: &mut [Duration]) -> u128 {
            values.sort_unstable();
            values[(values.len() * 95).div_ceil(100) - 1].as_nanos()
        }
        let reads = case.readers * 2 * CYCLES;
        assert_eq!(self.total.len(), reads);
        assert_eq!(self.writes.len(), 2 * CYCLES);
        assert!(lookups.is_multiple_of(reads));
        let p95 = json!({
            "assemble":p95_ns(&mut self.assembly),
            "reader_mutex":p95_ns(&mut self.queue),
            "sql_and_release":p95_ns(&mut self.sql),
            "read":p95_ns(&mut self.total),
            "write":p95_ns(&mut self.writes),
        });
        eprintln!(
            "queue_accounting {}",
            json!({
                "history":case.history,"owners":case.selected,"distinct":case.distinct,
                "readers":case.readers,"method":method,"responses":reads,
                "selects_per_response":1+lookups/reads,
                "p95_ns":p95,"commits":self.writes.len(),
                "commits_before_last_read":self.commits_before_last_read,
                "equivalent_before_acquire":self.overlap_candidates,
                "owner_vec_max_bytes":self.ids_bytes,
                "bind_array_bytes":bind_bytes,"statement_bytes":stmt_bytes,
            })
        );
    }
}

// reset_status returns the count before reset. Use after warmup and at
// completion, outside the timed windows. Statement memory excludes SQLite
// execution workspaces and page caches. Check that every read stays indexed.
fn statements(store: &MetadataStore) -> [(usize, usize); 3] {
    let db = store.download_read_connection().unwrap();
    [TRANSFER_COUNTS_SQL, POINT_SQL, SET_SQL].map(|sql| {
        let stmt = db.prepare_cached(sql).unwrap();
        assert_eq!(stmt.reset_status(StatementStatus::FullscanStep), 0);
        let runs = usize::try_from(stmt.reset_status(StatementStatus::Run)).unwrap();
        let bytes = usize::try_from(stmt.get_status(StatementStatus::MemUsed)).unwrap();
        assert!(bytes > 0);
        (runs, bytes)
    })
}

fn compare(store: &MetadataStore, case: Case, run: impl Fn(Method) -> Wave) {
    // Each ABBA cycle gives each strategy one stop and one restart. Exclude
    // one whole cycle per cell, including all first-use statement costs.
    let order = [Method::Point, Method::Set, Method::Set, Method::Point];
    let initial = generation(store);
    assert!(initial.is_multiple_of(2));
    let mut running = true;
    for (warmup, method) in order.into_iter().enumerate() {
        Stats::default().record(case, run(method), running);
        running = !running;
        if warmup < 2 {
            // Check the oracle against the public point path for each cohort
            // in each generation state while the writer is quiescent.
            let cohorts = if case.distinct { case.readers } else { 1 };
            for reader in 0..cohorts {
                let ids = case.ids(reader);
                assert_eq!(
                    store.transfer_status_counts(&ids).unwrap(),
                    case.expected(&ids, running)
                );
            }
        }
    }
    statements(store);
    let mut point = Stats::default();
    let mut set = Stats::default();
    for _ in 0..CYCLES {
        for method in order {
            let stats = match method {
                Method::Point => &mut point,
                Method::Set => &mut set,
            };
            stats.record(case, run(method), running);
            running = !running;
        }
    }
    assert_eq!(generation(store) - initial, order.len() * (1 + CYCLES));
    let [
        (summary_runs, summary_bytes),
        (point_runs, point_bytes),
        (set_runs, set_bytes),
    ] = statements(store);
    let reads = case.readers * 2 * CYCLES;
    assert_eq!(summary_runs, 2 * reads);
    assert_eq!(point_runs, reads * case.selected);
    assert_eq!(set_runs, reads * case.selected.div_ceil(BINDS));
    let active = usize::from(case.selected > 0);
    point.report(
        case,
        "point",
        point_runs,
        summary_bytes + active * point_bytes,
        0,
    );
    set.report(
        case,
        "set32",
        set_runs,
        summary_bytes + active * set_bytes,
        active * size_of::<[i64; BINDS]>(),
    );
}

fn exercise(store: &MetadataStore, history: usize, readers: usize, deadline: Instant) {
    // Reuse the same fixed workers. A barrier releases one bounded wave.
    // No participant waits at another barrier until all replies have arrived.
    let gate = Barrier::new(readers + 1);
    std::thread::scope(|scope| {
        let (out, replies) = mpsc::sync_channel(readers);
        let workers: Vec<_> = (0..readers)
            .map(|reader| {
                let (send, recv) = mpsc::sync_channel::<(Case, Method)>(1);
                let gate = &gate;
                let out = out.clone();
                scope.spawn(move || {
                    while let Ok((case, method)) = recv.recv() {
                        gate.wait();
                        if out.send(read(store, case, reader, method)).is_err() {
                            break;
                        }
                    }
                });
                send
            })
            .collect();
        drop(out);
        for selected in [0, 1, 8, 16, 32, 64, 256, 1024] {
            for distinct in [false, true] {
                if distinct && (readers == 1 || selected == 0) {
                    continue;
                }
                let case = Case {
                    history,
                    readers,
                    selected,
                    distinct,
                };
                compare(store, case, |method| {
                    assert!(
                        Instant::now() < deadline,
                        "queue comparison exceeded its budget"
                    );
                    for worker in &workers {
                        worker.send((case, method)).unwrap();
                    }
                    gate.wait();
                    let write_start = Instant::now();
                    write(store);
                    let committed = Instant::now();
                    let reads = (0..readers)
                        .map(|_| {
                            replies
                                .recv_timeout(Duration::from_secs(15))
                                .expect("bounded reader reply")
                        })
                        .collect();
                    Wave {
                        reads,
                        write_start,
                        committed,
                    }
                });
            }
        }
    });
}

#[test]
#[ignore = "controlled WAL queue-accounting comparison on fresh scratch databases"]
fn queue_accounting_point_vs_bounded_set_under_writes() {
    let root = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                .map(|path| PathBuf::from(path).join("tmp"))
                .unwrap_or_else(std::env::temp_dir)
                .join("emulebb-rust-tests")
        });
    assert!(root.is_absolute());
    std::fs::create_dir_all(&root).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    eprintln!(
        "queue_accounting {}",
        json!({
            "sqlite":rusqlite::version(),"debug_assertions":cfg!(debug_assertions),
            "queue_rows":POOL,"warmup_abba":1,"measured_abba":CYCLES,
            "projection":"sorted and deduplicated owners through metadata reader release",
            "memory":"owner vector, set binds and cached SELECT statements only",
            "overlap":"same owners and snapshot, queued before candidate acquired reader, no caching",
        })
    );
    for history in [0, 100_000] {
        let dir = tempfile::Builder::new()
            .prefix("queue-accounting-")
            .tempdir_in(&root)
            .unwrap();
        let store = MetadataStore::open(dir.path().join("metadata.db")).unwrap();
        seed(&store, history);
        for readers in [1, 8, 64] {
            exercise(&store, history, readers, deadline);
        }
        drop(store);
        dir.close().unwrap();
    }
}
