//! Public routing-table contract checked against a flat, canonical-ID model.
//! Replay a recorded JSON line in EMULEBB_ROUTING_REPLAY with
//! cargo test --locked -p emulebb-kad-routing --test routing_model -- --nocapture.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, UNIX_EPOCH};

use emulebb_kad_proto::{K, NodeId};
use emulebb_kad_routing::{Contact, RoutingTable};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};

const SLOTS: u8 = 64;
const FIXED_SEED: u64 = 0x677;

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Operation {
    // Synthetic identity, UDP port, verification and maintained probe grade.
    Observe(u8, u16, bool, u8),
    Remove(u8),
    // Target, number requested, highest eligible probe grade.
    Nearest(u128, u8, u8),
    Consolidate,
}

use Operation::*;

#[derive(Serialize, Deserialize)]
struct Trace {
    generator: u8,
    seed: u64,
    operations: Vec<Operation>,
}

fn generate(seed: u64, steps: usize) -> Trace {
    // Keep the initial split and meaningful refresh/removal independent of luck.
    let mut operations: Vec<_> = (0..=K as u8)
        .map(|slot| Observe(slot, 4672, slot != 0, slot % 4))
        .collect();
    operations.extend([Observe(0, 4673, true, 3), Nearest(0, 3, 2), Remove(0)]);
    let mut rng = StdRng::seed_from_u64(seed);
    for _ in 0..steps {
        let slot = rng.random_range(0..SLOTS);
        operations.push(match rng.random_range(0_u8..5) {
            0 | 1 => Observe(
                slot,
                rng.random_range(1024..=65535),
                rng.random(),
                rng.random_range(0..4),
            ),
            2 => Remove(slot),
            _ => Nearest(
                rng.random(),
                rng.random_range(0..=24),
                rng.random_range(0..=2),
            ),
        });
    }
    // The tree never consolidates on ordinary remove. The final merge count
    // measures how many splits actually occurred during this sequence.
    operations.extend((0..SLOTS).map(Remove));
    operations.push(Consolidate);
    Trace {
        generator: 1,
        seed,
        operations,
    }
}

fn key(slot: u8) -> u128 {
    // Distribute 64 unique contacts across prefixes without forcing eviction.
    (u128::from(slot.reverse_bits()) << 120) | (u128::from(slot) + 1)
}

fn node(key: u128) -> NodeId {
    NodeId::from_be_bytes(key.to_be_bytes())
}

#[derive(Debug, Default)]
struct Counts {
    inserted: usize,
    refreshed: usize,
    removed: usize,
    nearest: usize,
    splits: u32,
}

fn compare<T: Eq + std::fmt::Debug>(step: usize, expected: T, actual: T) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "operation {step} expected {expected:?}, got {actual:?}"
        ));
    }
    Ok(())
}

fn exercise(operations: &[Operation], inject_wrong_nearest: bool) -> Result<Counts, String> {
    let mut table = RoutingTable::new(NodeId::from_bytes([0xa5; 16]));
    let mut model = BTreeMap::<u128, (u16, bool, u8)>::new();
    let mut counts = Counts::default();
    for (index, &operation) in operations.iter().enumerate() {
        let step = index + 1;
        match operation {
            Observe(slot, port, verified, grade) => {
                let id = key(slot);
                let mut contact =
                    Contact::new(node(id), Ipv4Addr::new(198, 18, slot, 1), port, 4662, 9);
                contact.verified = verified;
                contact.probe_type = grade;
                contact.created_at = UNIX_EPOCH;
                contact.last_seen = UNIX_EPOCH + Duration::from_secs(step as u64);
                table
                    .add_contact(contact)
                    .map_err(|e| format!("operation {step} rejected: {e}"))?;
                // A referral can update the endpoint and add verification at
                // the same IP, but cannot reset the maintained probe grade.
                if let Some(previous) = model.get_mut(&id) {
                    previous.0 = port;
                    previous.1 |= verified;
                    counts.refreshed += 1;
                } else {
                    model.insert(id, (port, verified, grade));
                    counts.inserted += 1;
                }
            }
            Remove(slot) => {
                let removed = model.remove(&key(slot)).is_some();
                compare(step, removed, table.remove(&node(key(slot))))?;
                counts.removed += usize::from(removed);
            }
            Nearest(target, limit, max_grade) => {
                let mut expected: Vec<_> = model
                    .iter()
                    .filter(|(_, (_, verified, grade))| *verified && *grade <= max_grade)
                    .map(|(&id, _)| id)
                    .collect();
                // Distinct IDs cannot tie on XOR distance. Use canonical ID
                // as a secondary key and independently check uniqueness below.
                expected.sort_unstable_by_key(|&id| (id ^ target, id));
                expected.truncate(usize::from(limit));
                if inject_wrong_nearest && let Some(first) = expected.first_mut() {
                    *first = u128::MAX;
                }
                let actual = table
                    .get_closest_max_type(&node(target), usize::from(limit), max_grade)
                    .into_iter()
                    .map(|c| u128::from_be_bytes(c.id.to_be_bytes()))
                    .collect();
                compare(step, expected, actual)?;
                counts.nearest += 1;
            }
            Consolidate => counts.splits += table.consolidate(),
        }
        compare(step, model.len(), table.len())?;
        let mut members = Vec::new();
        table.visit_contacts(|c| {
            members.push((
                u128::from_be_bytes(c.id.to_be_bytes()),
                (c.udp_port, c.verified, c.probe_type),
            ))
        });
        // A sorted vector preserves duplicate entries that a set would hide.
        members.sort_unstable();
        compare(
            step,
            model.iter().map(|(&id, &state)| (id, state)).collect(),
            members,
        )?;
    }
    Ok(counts)
}

fn check(trace: Trace) -> usize {
    let json = serde_json::to_string(&trace).unwrap();
    println!("routing-trace {json}");
    let counts = exercise(&trace.operations, false).unwrap_or_else(|error| {
        panic!("seed {} {error}. Replay the routing-trace JSON in EMULEBB_ROUTING_REPLAY with cargo test --locked -p emulebb-kad-routing --test routing_model -- --nocapture", trace.seed)
    });
    println!(
        "seed={} operations={} {counts:?}",
        trace.seed,
        trace.operations.len()
    );
    assert!(
        counts.splits > 0
            && counts.inserted > K
            && counts.removed > 0
            && counts.refreshed > 0
            && counts.nearest > 0
    );
    json.len()
}

fn budget(seed: u64, cases: u64, steps: usize) {
    let start = Instant::now();
    let bytes: usize = (0..cases)
        .map(|offset| check(generate(seed.wrapping_add(offset), steps)))
        .sum();
    println!(
        "routing-budget seed={seed} cases={cases} trace_bytes={bytes} elapsed={:?}",
        start.elapsed()
    );
}

#[test]
fn routing_model() {
    let revision = std::env::var("GITHUB_SHA").ok().or_else(|| {
        let git = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()?;
        git.status
            .success()
            .then(|| String::from_utf8_lossy(&git.stdout).trim().to_owned())
    });
    println!(
        "routing-revision {}",
        revision.as_deref().unwrap_or("unversioned")
    );
    if let Ok(json) = std::env::var("EMULEBB_ROUTING_REPLAY") {
        check(serde_json::from_str(&json).unwrap());
    }
    budget(FIXED_SEED, 1, 64);
    if let Ok(seed) = std::env::var("EMULEBB_ROUTING_SEED") {
        budget(seed.parse().unwrap(), 12, 512);
    }
}

#[test]
fn regression_and_wrong_contact_replay_without_generator() {
    let operations = [
        Observe(0, 4672, false, 1),
        Observe(1, 4672, true, 3),
        Observe(0, 4673, true, 3),
        Nearest(0, 1, 2),
        Remove(0),
        Nearest(u128::MAX, 1, 2),
    ];
    exercise(&operations, false).unwrap();
    let first = exercise(&operations, true).unwrap_err();
    let trace = Trace {
        generator: 1,
        seed: FIXED_SEED,
        operations: operations.to_vec(),
    };
    let saved = serde_json::to_string(&trace).unwrap();
    let replay: Trace = serde_json::from_str(&saved).unwrap();
    assert_eq!(exercise(&replay.operations, true).unwrap_err(), first);
    assert!(first.starts_with("operation 4 expected"));
}
