//! Per-observation SQLite work. Keep the pre-change statements as a stable
//! oracle; compare committed rows and retained snapshots after every mutation.

use super::*;
use rusqlite::{Connection, StatementStatus, Transaction};
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

const NOW: i64 = 1_900_000_000;
const FRIEND: [u8; 16] = [0xfa; 16];
const UPSERT: &str = "INSERT INTO known_peers(user_hash, endpoint, direct_route, last_seen_at_s)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_hash, endpoint) DO UPDATE SET
                 direct_route = CASE
                     WHEN excluded.last_seen_at_s >= known_peers.last_seen_at_s
                     THEN excluded.direct_route ELSE known_peers.direct_route END,
                 last_seen_at_s = max(known_peers.last_seen_at_s, excluded.last_seen_at_s)
             RETURNING id";
const EXPIRE: &str = "DELETE FROM known_peers WHERE id IN (
                 SELECT p.id FROM known_peers p WHERE p.last_seen_at_s < ?1
                 AND NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL))";
const OFFSET: &str = "DELETE FROM known_peers WHERE id IN (
                 SELECT p.id FROM known_peers p
                 WHERE NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL)
                 ORDER BY p.last_seen_at_s DESC, p.id DESC LIMIT -1 OFFSET ?1)";

// Physical COUNT(*) uses SQLite's Count opcode. Only an over-limit store
// needs the number of exempt endpoints, including multiple routes per friend.
// Never pass a negative LIMIT: in SQLite that would delete all eligible peers.
const EXCESS: &str = "DELETE FROM known_peers WHERE id IN (
    SELECT p.id FROM known_peers p
    WHERE NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL)
    ORDER BY p.last_seen_at_s, p.id
    LIMIT (SELECT CASE WHEN n <= ?1 THEN 0 ELSE max(0, n - ?1 - (
        SELECT count(*) FROM friends f CROSS JOIN known_peers p
        WHERE f.deleted_at_s IS NULL AND p.user_hash=f.user_hash
    )) END FROM (SELECT count(*) AS n FROM known_peers)))";

fn hash(id: i64) -> [u8; 16] {
    let mut hash = [1; 16];
    hash[8..].copy_from_slice(&id.to_be_bytes());
    hash
}

fn endpoint(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new("192.0.2.1".parse().unwrap(), port)
}

fn seed(path: &Path, population: i64) -> MetadataStore {
    let store = MetadataStore::open(path).unwrap();
    {
        let mut conn = store.connection().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES(?1,'Exempt',?2)",
            params![FRIEND, NOW],
        )
        .unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO known_peers(user_hash,endpoint,direct_route,last_seen_at_s)
                 VALUES(?1,?2,1,?3)",
                )
                .unwrap();
            for id in 1..=population {
                insert
                    .execute(params![hash(id), endpoint(4662).to_string(), NOW])
                    .unwrap();
            }
            for (port, at) in [(4662, NOW), (4663, NOW), (4664, NOW - KNOWN_PEER_AGE_S - 1)] {
                insert
                    .execute(params![FRIEND, endpoint(port).to_string(), at])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    // A subsequent failed refresh must preserve the successful snapshot.
    for (hash, port) in [(hash(1), 4662), (hash(population), 4662), (FRIEND, 4664)] {
        let begin = || {
            store
                .begin_peer_browse(hash, endpoint(port), NOW, None)
                .unwrap()
                .unwrap()
        };
        let row = PeerBrowseSnapshotRow {
            directory: Some("Shared"),
            file_hash: hash,
            display_name: "Retained.bin",
            size_bytes: 101,
            metadata: None,
        };
        store
            .finish_peer_browse(
                begin(),
                PeerBrowseStatus::Complete,
                NOW,
                PeerBrowseSnapshot::prepare([row]),
            )
            .unwrap();
        store
            .finish_peer_browse(begin(), PeerBrowseStatus::Timeout, NOW + 1, None)
            .unwrap();
    }
    store
}

fn identical(left: &MetadataStore, right: &MetadataStore) {
    let a = left.connection().unwrap();
    let b = right.connection().unwrap();
    for sql in [
        "SELECT * FROM known_peers ORDER BY id",
        "SELECT * FROM peer_browse_snapshots ORDER BY peer_id",
        "SELECT * FROM peer_browse_snapshot_files ORDER BY peer_id,ordinal",
        "SELECT * FROM peer_browse_snapshot_metadata ORDER BY peer_id,ordinal",
    ] {
        let mut left = a.prepare(sql).unwrap();
        let mut right = b.prepare(sql).unwrap();
        let columns = left.column_count();
        let mut x = left.query([]).unwrap();
        let mut y = right.query([]).unwrap();
        while let Some(row) = x.next().unwrap() {
            let other = y.next().unwrap().expect("candidate lost a row");
            for column in 0..columns {
                assert_eq!(
                    row.get_ref(column).unwrap(),
                    other.get_ref(column).unwrap(),
                    "{sql}"
                );
            }
        }
        assert!(
            y.next().unwrap().is_none(),
            "candidate retained an extra row"
        );
    }
}

fn plans(conn: &Connection) {
    for (name, sql) in [("age", EXPIRE), ("offset", OFFSET), ("excess", EXCESS)] {
        let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let rows = query
            .query_map([KNOWN_PEER_LIMIT], |row| row.get::<_, String>(3))
            .unwrap();
        let plan = rows.collect::<rusqlite::Result<Vec<_>>>().unwrap();
        eprintln!("known-peer-plan {name} {plan:?}");
    }
}

#[derive(Default)]
struct Cost {
    upsert: i32,
    age: i32,
    capacity: i32,
    hold: u128,
    unrelated: u128,
}

fn cleanup(tx: &Transaction<'_>, sql: &str, now: i64, cost: &mut Cost) {
    let mut age = tx.prepare(EXPIRE).unwrap();
    age.execute([now.saturating_sub(KNOWN_PEER_AGE_S)]).unwrap();
    cost.age = age.get_status(StatementStatus::VmStep);
    let mut capacity = tx.prepare(sql).unwrap();
    capacity.execute([KNOWN_PEER_LIMIT]).unwrap();
    cost.capacity = capacity.get_status(StatementStatus::VmStep);
}

fn observe(store: &MetadataStore, sql: &str, id: i64, now: i64, direct: bool) -> (i64, Cost) {
    let mut conn = store.connection().unwrap();
    let acquired = Instant::now();
    let tx = conn.transaction().unwrap();
    let mut cost = Cost::default();
    let mut statement = tx.prepare(UPSERT).unwrap();
    let key: i64 = statement
        .query_row(
            params![hash(id), endpoint(4662).to_string(), direct, now],
            |row| row.get(0),
        )
        .unwrap();
    cost.upsert = statement.get_status(StatementStatus::VmStep);
    drop(statement);
    cleanup(&tx, sql, now, &mut cost);
    tx.commit().unwrap();
    drop(conn);
    cost.hold = acquired.elapsed().as_nanos();
    (key, cost)
}

fn ordinary(store: &MetadataStore) -> i64 {
    store
        .connection()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM known_peers p WHERE NOT EXISTS (
            SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL
        )",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
#[ignore = "disk-backed retention at the 10,000 non-friend boundary"]
fn known_peer_retention_replays_ties_friend_removal_expiry_and_restart() {
    let root = tempfile::tempdir().unwrap();
    let a = root.path().join("original.db");
    let b = root.path().join("excess.db");
    {
        let original = seed(&a, KNOWN_PEER_LIMIT);
        let candidate = seed(&b, KNOWN_PEER_LIMIT);
        for (id, now, direct) in [
            (2, NOW + 10, false),
            (2, NOW - 1, true),
            (KNOWN_PEER_LIMIT + 1, NOW, false),
        ] {
            let actual = original
                .observe_browse_peer(hash(id), endpoint(4662), direct, now)
                .unwrap();
            let (proposed, _) = observe(&candidate, EXCESS, id, now, direct);
            assert_eq!(actual, proposed);
            identical(&original, &candidate);
        }
        assert!(!candidate.known_peer(2, NOW).unwrap().unwrap().direct_route);
        assert!(
            candidate
                .saved_peer_browse(1, "", None, 0, 1)
                .unwrap()
                .is_none()
        );
        let retained = candidate
            .known_peer(KNOWN_PEER_LIMIT, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(retained.browse_status, Some(PeerBrowseStatus::Timeout));
        assert_eq!(retained.saved_at_s, Some(NOW));
        assert_eq!(ordinary(&candidate), KNOWN_PEER_LIMIT);

        // Quantify the old gap without making that defect a contract. Apply
        // the original cleanup as the reference at the same transition.
        original.delete_friend(&hex::encode(FRIEND)).unwrap();
        eprintln!("known-peer-after-unfriend ordinary={}", ordinary(&original));
        for (store, sql) in [(&original, OFFSET), (&candidate, EXCESS)] {
            let mut conn = store.connection().unwrap();
            let tx = conn.transaction().unwrap();
            if sql == EXCESS {
                tx.execute(
                    "UPDATE friends SET deleted_at_s=?1, browse_key_sha256=NULL WHERE user_hash=?2",
                    params![NOW, FRIEND],
                )
                .unwrap();
            }
            cleanup(&tx, sql, NOW, &mut Cost::default());
            tx.commit().unwrap();
        }
        identical(&original, &candidate);
        assert_eq!(ordinary(&candidate), KNOWN_PEER_LIMIT);
        assert!(
            candidate
                .saved_peer_browse(KNOWN_PEER_LIMIT + 3, "", None, 0, 1)
                .unwrap()
                .is_none()
        );
    }
    let original = MetadataStore::open(&a).unwrap();
    let candidate = MetadataStore::open(&b).unwrap();
    for now in [NOW + KNOWN_PEER_AGE_S, NOW + KNOWN_PEER_AGE_S + 1] {
        let actual = original
            .observe_browse_peer(hash(2), endpoint(4662), true, now)
            .unwrap();
        let (proposed, _) = observe(&candidate, EXCESS, 2, now, true);
        assert_eq!(actual, proposed);
        identical(&original, &candidate);
    }
    assert_eq!(ordinary(&candidate), 1);
}

fn report(population: i64, friends: i64, op: &str, method: &str, costs: &[Cost]) {
    let p95 = |metric: fn(&Cost) -> u128| {
        let mut values: Vec<_> = costs.iter().map(metric).collect();
        values.sort_unstable();
        values[(values.len() * 95).div_ceil(100) - 1]
    };
    eprintln!(
        "known-peer population={population} extra_friends={friends} op={op} method={method} \
         calls={} upsert_vm_steps={} age_vm_steps={} capacity_vm_steps={} \
         hold_p95_ns={} unrelated_write_p95_ns={}",
        costs.len(),
        costs.iter().map(|x| x.upsert).sum::<i32>(),
        costs.iter().map(|x| x.age).sum::<i32>(),
        costs.iter().map(|x| x.capacity).sum::<i32>(),
        p95(|x| x.hold),
        p95(|x| x.unrelated),
    );
}

#[test]
#[ignore = "controlled SQLite writer comparison, run alone in release mode with --nocapture"]
fn known_peer_retention_under_connection_churn() {
    for (population, friends) in [(64, 0), (10_000, 0), (10_032, 0), (10_000, 2_000)] {
        let root = tempfile::tempdir().unwrap();
        let original = seed(&root.path().join("original.db"), population);
        let candidate = seed(&root.path().join("bounded.db"), population);
        if population == 64 {
            plans(&original.connection().unwrap());
        }
        for store in [&original, &candidate] {
            let mut conn = store.connection().unwrap();
            let tx = conn.transaction().unwrap();
            for n in 0..=friends {
                tx.execute(
                    "INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES(?1,'Other',?2)",
                    params![hash(1_000_000 + n), NOW],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        std::thread::scope(|scope| {
            let (send, start) = mpsc::sync_channel::<MetadataStore>(0);
            let (done, receive) = mpsc::sync_channel(0);
            scope.spawn(move || {
                for store in start {
                    let before = Instant::now();
                    let changed = store
                        .connection()
                        .unwrap()
                        .execute(
                            "UPDATE friends SET last_port=1-last_port WHERE user_hash=?1",
                            [hash(1_000_000)],
                        )
                        .unwrap();
                    assert_eq!(changed, 1);
                    done.send(before.elapsed().as_nanos()).unwrap();
                }
            });
            for op in ["refresh", "stale", "new"] {
                let mut results = [Vec::new(), Vec::new()];
                for n in 0..32 {
                    let id = if op == "new" {
                        population + 1 + n
                    } else {
                        population - n % 4
                    };
                    let now = if op == "stale" { NOW - 2 } else { NOW + n + 1 };
                    let mut keys = [0; 2];
                    for arm in [n as usize % 2, 1 - n as usize % 2] {
                        let (store, sql) = [(&original, OFFSET), (&candidate, EXCESS)][arm];
                        send.send(store.clone()).unwrap();
                        let (key, mut cost) = observe(store, sql, id, now, op == "stale");
                        cost.unrelated = receive.recv().unwrap();
                        keys[arm] = key;
                        results[arm].push(cost);
                    }
                    assert_eq!(keys[0], keys[1]);
                    identical(&original, &candidate);
                    assert!(ordinary(&candidate) <= KNOWN_PEER_LIMIT);
                }
                report(population, friends, op, "offset", &results[0]);
                report(population, friends, op, "excess", &results[1]);
            }
        });
    }
}
