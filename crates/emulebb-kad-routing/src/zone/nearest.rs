//! Controlled in-memory comparison of the pre-cutoff walk, bounded borrowed
//! selection and production. No DHT traffic or changes to bootstrap sampling.

use std::mem::size_of;
use std::net::Ipv4Addr;
use std::sync::{Mutex, mpsc};
use std::time::Instant;

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{Contact, K, KBASE, KK, NodeId, RoutingZone, ZoneContent};
use crate::{DEFAULT_MAX_SIZE, RoutingTable};

const SEED: u64 = 0x677;
const OWN: u128 = u128::from_be_bytes([0xa5; 16]);
// 11 unsplittable depth-4 leaves, 5 per depth 5..=124, and the
// remaining 80 suffixes (of which one is our own ID).
const FULL: usize = (11 + 5 * 120) * 10 + 79;

fn node(word: u128) -> NodeId {
    NodeId::from_be_bytes(word.to_be_bytes())
}

fn word(id: NodeId) -> u128 {
    u128::from_be_bytes(id.to_be_bytes())
}

// Enumerate real, admissible prefixes. Uniform random IDs alone would fill
// the far bins immediately and never exercise long chains near our ID.
fn fill(depth: usize, prefix: u128, ids: &mut Vec<NodeId>) {
    if depth < 127 && (depth < KBASE || prefix < KK as u128) {
        fill(depth + 1, prefix * 2, ids);
        fill(depth + 1, prefix * 2 + 1, ids);
        return;
    }
    let width = 128 - depth;
    for suffix in 0..(K as u128).min(1 << width) {
        let distance = (prefix << width) | suffix;
        if distance != 0 {
            ids.push(node(OWN ^ distance));
        }
    }
}

fn fixture(size: usize) -> RoutingTable {
    let mut table = RoutingTable::new(node(OWN));
    let mut ids = Vec::new();
    if size > 64 {
        fill(0, 0, &mut ids);
        assert_eq!(ids.len(), FULL.min(DEFAULT_MAX_SIZE));
    }
    for slot in 0..size {
        let id = if size <= 64 {
            // Same 64 synthetic identities and nonzero self as routing_model.
            node((u128::from((slot as u8).reverse_bits()) << 120) | (slot as u128 + 1))
        } else {
            ids[slot * ids.len() / size]
        };
        let ip = Ipv4Addr::from(0x0a00_0001 + slot as u32);
        let mut contact = Contact::new(id, ip, 4672, 4662, 9);
        contact.verified = !slot.is_multiple_of(5);
        contact.probe_type = if slot.is_multiple_of(503) {
            0
        } else {
            1 + (slot % 4) as u8
        };
        table.add_contact(contact).unwrap();
    }
    assert_eq!(table.len(), size);
    table
}

#[derive(Clone, Copy, Debug)]
struct Query {
    target: NodeId,
    limit: usize,
    grade: Option<u8>,
}

impl Query {
    fn eligible(self, contact: &Contact) -> bool {
        self.grade
            .is_none_or(|grade| contact.verified && contact.probe_type <= grade)
    }

    // Exhaustive and independent of both the tree order and NodeId::distance.
    fn oracle(self, table: &RoutingTable) -> Vec<NodeId> {
        let mut ids = Vec::new();
        table.visit_contacts(|contact| {
            if self.eligible(contact) {
                ids.push(contact.id);
            }
        });
        ids.sort_unstable_by_key(|&id| (word(id) ^ word(self.target), word(id)));
        ids.truncate(self.limit);
        ids
    }
}

// Walk entire leaves. Returning true from the visitor stops the walk.
// Also used without timing to count the nodes whose contents are inspected.
fn walk<'a>(
    zone: &'a RoutingZone,
    path: NodeId,
    visit: &mut impl FnMut(&'a ZoneContent) -> bool,
) -> bool {
    if visit(&zone.content) {
        return true;
    }
    let ZoneContent::Branch { left, right } = &zone.content else {
        return false;
    };
    let (first, second) = if path.bit(zone.depth) {
        (right, left)
    } else {
        (left, right)
    };
    walk(first, path, visit) || walk(second, path, visit)
}

#[derive(Clone, Copy, Debug)]
enum Method {
    Unlimited,
    Borrowed,
    BorrowedCutoff,
    Production,
}

const METHODS: [Method; 4] = [
    Method::Unlimited,
    Method::Borrowed,
    Method::BorrowedCutoff,
    Method::Production,
];

type Candidate<'a> = (NodeId, &'a Contact);

// Sorted small candidate set. Pop before inserting to avoid growing beyond
// the requested bound. Materialize owned rows before releasing the lock.
fn borrowed(table: &RoutingTable, q: Query, cutoff: bool) -> (Vec<Contact>, usize) {
    let limit = q.limit.min(table.len());
    if limit == 0 {
        return (Vec::new(), 0);
    }
    let mut best: Vec<Candidate<'_>> = Vec::with_capacity(limit);
    let path = q.target.distance(table.own_id());
    walk(table.nearest_test_root(), path, &mut |content| {
        let ZoneContent::Leaf(bin) = content else {
            return false;
        };
        for row in bin.iter().filter(|c| q.eligible(c)) {
            let key = row.id.distance(&q.target);
            if limit == table.len() {
                best.push((key, row));
                continue;
            }
            let pos = best.partition_point(|&(distance, _)| distance < key);
            if pos < limit {
                if best.len() == limit {
                    best.pop();
                }
                best.insert(pos, (key, row));
            }
        }
        cutoff && best.len() == limit
    });
    if limit == table.len() {
        best.sort_unstable_by_key(|&(key, _)| key);
    }
    let scratch = best.capacity() * size_of::<Candidate<'_>>();
    let rows = best.iter().map(|&(_, row)| row.clone()).collect();
    (rows, scratch)
}

fn select(table: &RoutingTable, q: Query, method: Method) -> (Vec<Contact>, usize) {
    match method {
        Method::Unlimited => {
            let mut rows = Vec::new();
            table.nearest_test_root().get_closest_where(
                &q.target,
                table.own_id(),
                usize::MAX,
                &mut rows,
                &|c| q.eligible(c),
            );
            rows.sort_unstable_by_key(|c| c.id.distance(&q.target));
            rows.truncate(q.limit);
            (rows, 0)
        }
        Method::Borrowed => borrowed(table, q, false),
        Method::BorrowedCutoff => borrowed(table, q, true),
        Method::Production => {
            let rows = match q.grade {
                Some(grade) => table.get_closest_max_type(&q.target, q.limit, grade),
                None => table.get_closest(&q.target, q.limit),
            };
            (rows, 0)
        }
    }
}

#[derive(Default)]
struct Work {
    nodes: usize,
    clones: usize,
    vector_bytes: usize,
}

// Account outside the timed section. Count inspected zones, excluding calls
// that immediately return at the cutoff. Cross-check the shadow traversal
// against the real pre-truncation candidate count for both owned paths.
fn inspect(table: &RoutingTable, q: Query, method: Method, expected: &[NodeId]) -> Work {
    let (rows, scratch) = select(table, q, method);
    let actual: Vec<_> = rows.iter().map(|c| c.id).collect();
    assert_eq!(actual, expected, "{method:?} {q:?}");
    let mut nodes = 0;
    let mut eligible = 0;
    let borrowed = matches!(method, Method::Borrowed | Method::BorrowedCutoff);
    let bound = match method {
        Method::Production => q.limit,
        Method::BorrowedCutoff => q.limit.min(table.len()),
        Method::Borrowed if table.is_empty() || q.limit == 0 => 0,
        Method::Unlimited | Method::Borrowed => usize::MAX,
    };
    if bound != 0 {
        let path = q.target.distance(table.own_id());
        walk(table.nearest_test_root(), path, &mut |content| {
            nodes += 1;
            if let ZoneContent::Leaf(bin) = content {
                eligible += bin.iter().filter(|c| q.eligible(c)).count();
            }
            eligible >= bound
        });
    }
    let clones = if borrowed {
        assert!(scratch <= q.limit.min(table.len()) * size_of::<Candidate<'_>>());
        rows.len()
    } else {
        let mut before_sort = Vec::new();
        table.nearest_test_root().get_closest_where(
            &q.target,
            table.own_id(),
            bound,
            &mut before_sort,
            &|c| q.eligible(c),
        );
        assert_eq!(before_sort.len(), eligible, "{method:?} {q:?}");
        let upper = bound.saturating_add(K - 1).min(table.len());
        assert!(eligible <= upper);
        assert!(rows.capacity() <= upper.max(4).next_power_of_two());
        eligible
    };
    Work {
        nodes,
        clones,
        // Simultaneous backing capacities, including the returned vector.
        // Excludes stack space, allocator overhead and transient reallocations.
        vector_bytes: scratch + rows.capacity() * size_of::<Contact>(),
    }
}

fn compare(table: &RoutingTable, q: Query) {
    let expected = q.oracle(table);
    for method in METHODS {
        inspect(table, q, method, &expected);
    }
}

fn edges(table: &RoutingTable) {
    for target in [node(OWN), node(OWN ^ 3), NodeId::ZERO] {
        for grade in [None, Some(0), Some(1), Some(2), Some(3)] {
            for limit in [0, 1, K, table.len() + 1, usize::MAX] {
                compare(
                    table,
                    Query {
                        target,
                        limit,
                        grade,
                    },
                );
            }
        }
    }
}

#[test]
fn nearest_cutoff_matches_seeded_oracle_and_rejects_wrong_branch() {
    edges(&fixture(0));
    let table = fixture(64);
    edges(&table);
    // Replay routing_model generator v1's nearest queries against this fixed
    // population. Consume the other operations' draws in the same order.
    let mut rng = StdRng::seed_from_u64(SEED);
    let mut queries = 0;
    for _ in 0..64 {
        let _slot = rng.random_range(0_u8..64);
        match rng.random_range(0_u8..5) {
            0 | 1 => {
                let _port = rng.random_range(1024_u16..=65535);
                let _verified: bool = rng.random();
                let _grade = rng.random_range(0_u8..4);
            }
            2 => {}
            _ => {
                let q = Query {
                    target: node(rng.random()),
                    limit: usize::from(rng.random_range(0_u8..=24)),
                    grade: Some(rng.random_range(0_u8..=2)),
                };
                compare(&table, q);
                compare(&table, Query { grade: None, ..q });
                queries += 1;
            }
        }
    }
    assert!(queries > 0);
    let q = Query {
        target: node(OWN),
        limit: 1,
        grade: None,
    };
    let nearest = q.oracle(&table)[0];
    let mut wrong = Vec::new();
    // Deliberately traverse by raw target bits instead of distance to self.
    table
        .nearest_test_root()
        .get_closest(&q.target, &NodeId::ZERO, 1, &mut wrong);
    assert!(!wrong.is_empty());
    assert!(wrong.iter().all(|c| c.id != nearest));
}

fn p95(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[(95 * samples.len()).div_ceil(100) - 1]
}

// One real, atomic remove/reinsert per read. A rendezvous releases both
// contenders and bounds work even when one participant is much faster.
// This measures std::sync::Mutex contention in-process, not async scheduling.
fn measure(table: &Mutex<RoutingTable>, queries: &[Query], clustered: bool, method: Method) {
    let mut work = Work::default();
    let mut answers = Vec::new();
    let (size, victim) = {
        let guard = table.lock().unwrap();
        for &q in queries {
            let answer = q.oracle(&guard);
            let report = inspect(&guard, q, method, &answer);
            work.nodes += report.nodes;
            work.clones += report.clones;
            work.vector_bytes = work.vector_bytes.max(report.vector_bytes);
            answers.push(answer);
        }
        let victim = guard.get_closest(guard.own_id(), 1).pop().unwrap();
        (guard.len(), victim)
    };

    let mut hold = Vec::with_capacity(queries.len());
    let mut latency = Vec::with_capacity(queries.len());
    let mut waits = std::thread::scope(|scope| {
        let (send, start) = mpsc::sync_channel::<()>(0);
        let writer = scope.spawn(move || {
            let mut waits = Vec::with_capacity(queries.len());
            for () in start {
                let before = Instant::now();
                let mut guard = table.lock().unwrap();
                let waited = before.elapsed();
                assert!(guard.remove(&victim.id));
                guard.add_contact(victim.clone()).unwrap();
                drop(guard);
                waits.push(waited.as_nanos());
            }
            waits
        });
        for (&q, expected) in queries.iter().zip(answers) {
            send.send(()).unwrap();
            let before = Instant::now();
            let guard = table.lock().unwrap();
            let acquired = Instant::now();
            let (rows, _) = select(&guard, q, method);
            drop(guard);
            let after = Instant::now();
            hold.push((after - acquired).as_nanos());
            latency.push((after - before).as_nanos());
            assert!(rows.iter().map(|c| c.id).eq(expected), "{method:?} {q:?}");
        }
        drop(send);
        writer.join().unwrap()
    });
    let count = queries.len();
    assert_eq!(waits.len(), count);
    let Query { limit, grade, .. } = queries[0];
    eprintln!(
        "nearest seed={SEED} size={size} n={limit} grade={grade:?} clustered={clustered} \
         method={method:?} queries={count} updates={count} nodes_total={} cloned_total={} \
         peak_vector_bytes={} hold_p95_ns={} lookup_p95_ns={} writer_wait_p95_ns={}",
        work.nodes,
        work.clones,
        work.vector_bytes,
        p95(&mut hold),
        p95(&mut latency),
        p95(&mut waits),
    );
}

#[test]
#[ignore = "controlled nearest lookup comparison, run alone in release mode with --nocapture"]
fn compare_nearest_cutoff_with_concurrent_updates() {
    for size in [64, 512, FULL] {
        let table = fixture(size);
        edges(&table);
        let table = Mutex::new(table);
        for (limit, grade, clustered) in [
            (1, None, false),
            (11, Some(2), false),
            (11, Some(2), true),
            (1, Some(0), true),
            (50, Some(0), true),
        ] {
            let mut rng = StdRng::seed_from_u64(SEED);
            let queries: Vec<_> = (0..96)
                .map(|_| {
                    let key: u128 = rng.random();
                    let target = node(if clustered { OWN ^ (key & 0xffff) } else { key });
                    Query {
                        target,
                        limit,
                        grade,
                    }
                })
                .collect();
            for method in METHODS {
                measure(&table, &queries, clustered, method);
            }
        }
    }
}
