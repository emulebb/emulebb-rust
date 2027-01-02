//! Compare independent coverage reads on the real source registry. Scheduling
//! still needs distinct reporter counts and must not use an availability union.

use super::{Ed2kTransferRuntime, Instant, JobToken, is_activity_stale};
use crate::ed2k_transfer::{ED2K_PART_SIZE, test_support::admit_download_job};
use emulebb_kad_proto::Ed2kHash;
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Default)]
struct Sample {
    wait: u128,
    hold: u128,
    vec_bytes: usize,
    ref_bytes: usize,
}

thread_local! {
    static LAST: Cell<Option<Sample>> = const { Cell::new(None) };
}

// Keep the production frequency walk as the baseline. Use the same probes for
// all reads and the independent writer. No allocator hooks or global logging.
pub(super) struct Probe {
    acquired: Instant,
    sample: Sample,
}

impl Probe {
    pub(super) fn entered(waiting: Instant, vec_bytes: usize) -> Self {
        let acquired = Instant::now();
        Self {
            acquired,
            sample: Sample {
                wait: (acquired - waiting).as_nanos(),
                vec_bytes,
                ..Sample::default()
            },
        }
    }

    pub(super) fn scratch(&mut self, ref_bytes: usize, seen_bytes: usize) {
        self.sample.ref_bytes = ref_bytes;
        self.sample.vec_bytes += ref_bytes + seen_bytes;
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.sample.hold = self.acquired.elapsed().as_nanos();
        LAST.set(Some(self.sample));
    }
}

#[derive(Clone, Copy, Debug)]
enum Method {
    Frequencies,
    Union,
    Early,
    Packed,
    Snapshot,
}

const METHODS: [Method; 5] = [
    Method::Frequencies,
    Method::Union,
    Method::Early,
    Method::Packed,
    Method::Snapshot,
];

#[derive(Clone, Copy)]
struct Read {
    job: JobToken,
    parts: u32,
    now: Instant,
}

impl Read {
    fn frequencies(self, runtime: &Ed2kTransferRuntime) -> Vec<u32> {
        runtime.available_sources_per_part_at(self.job, self.parts, self.now)
    }

    fn count(self, runtime: &Ed2kTransferRuntime, method: Method) -> u32 {
        if matches!(method, Method::Snapshot) {
            return runtime.available_part_count_at(self.job, self.parts, self.now);
        }
        if matches!(method, Method::Frequencies) {
            return self
                .frequencies(runtime)
                .into_iter()
                .filter(|n| *n > 0)
                .count() as u32;
        }
        let parts = self.parts as usize;
        let packed = matches!(method, Method::Packed);
        let mut covered = vec![0u8; if packed { parts.div_ceil(8) } else { parts }];
        let mut prefix = 0;
        let mut count = 0;
        {
            let waiting = Instant::now();
            let Ok(sources) = runtime.download_sources.lock() else {
                return 0;
            };
            let _probe = Probe::entered(waiting, covered.capacity());
            let Some(peers) = sources.get(&self.job) else {
                return 0;
            };
            for peer in peers.values() {
                let (Some(received), Some(map)) = (peer.part_bitmap_at, &peer.part_bitmap) else {
                    continue;
                };
                if is_activity_stale(received, self.now) {
                    continue;
                }
                if packed {
                    for (index, &present) in map.iter().take(parts).enumerate() {
                        if present {
                            let mask = 1 << (index % 8);
                            let byte = &mut covered[index / 8];
                            count += u32::from(*byte & mask == 0);
                            *byte |= mask;
                        }
                    }
                    if count == self.parts {
                        return count;
                    }
                } else if let Some(rest) = map.get(prefix..) {
                    for (flag, &present) in covered[prefix..].iter_mut().zip(rest) {
                        *flag |= u8::from(present);
                    }
                    if matches!(method, Method::Early) {
                        // Each covered prefix byte is passed at most once, even
                        // if the only missing part is the very last one.
                        while prefix < parts && covered[prefix] != 0 {
                            prefix += 1;
                        }
                        if prefix == parts {
                            return self.parts;
                        }
                    }
                }
            }
        }
        if packed {
            count
        } else {
            covered.into_iter().map(u32::from).sum()
        }
    }

    fn check(self, runtime: &Ed2kTransferRuntime, expected: &[u32]) {
        let available = expected.iter().filter(|&&votes| votes > 0).count() as u32;
        for method in METHODS {
            assert_eq!(self.count(runtime, method), available, "{method:?}");
            assert_eq!(self.frequencies(runtime), expected, "{method:?}");
        }
    }
}

fn endpoint(index: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, index), 4662))
}

#[tokio::test]
async fn availability_summary_keeps_votes_beyond_the_snapshot_limit() {
    use crate::ed2k_transfer::test_support::admit_download_job_with_piece_size;
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let job = admit_download_job_with_piece_size(
        &runtime,
        Ed2kHash([0x6a; 16]),
        "tail.bin".into(),
        1025,
        1,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    let now = Instant::now();
    for index in 0..1025 {
        let mut bitmap = vec![false; 1025];
        bitmap[index] = true;
        assert!(runtime.note_download_source_part_bitmap_at(
            job.token,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 4662 + index as u16)),
            None,
            None,
            bitmap,
            now
        ));
    }
    assert_eq!(runtime.available_part_count_at(job.token, 1025, now), 1025);
    assert_eq!(
        runtime.available_part_count_at(job.token, u32::MAX, now),
        1025
    );
    assert_eq!(
        runtime.available_part_count_at(job.token, 1025, now + Duration::from_secs(31)),
        0
    );
}

#[test]
fn verified_direct_listener_requires_authenticated_outbound_identity() {
    use super::{DownloadActivityPeer, PeerCreditIdentity};
    let peer = endpoint(2);
    let hash = [0x52; 16];
    let outbound = DownloadActivityPeer::outbound(peer);
    let valid = PeerCreditIdentity {
        user_hash: hash,
        verified: true,
    };
    let delta = |path: DownloadActivityPeer, identity, hello| {
        path.verified_listener(identity, hello, Some(7))
    };
    assert!(matches!(delta(outbound,Some(valid),Some(hash)),
        Some(emulebb_metadata::MetadataDownloadPeerDelta::VerifiedDirect{
            endpoint,user_hash,connect_options:Some(7)
        }) if SocketAddr::V4(endpoint)==peer && user_hash==hash));
    for (identity, hello) in [
        (None, Some(hash)),
        (Some(valid), None),
        (Some(valid), Some([0x53; 16])),
        (
            Some(PeerCreditIdentity {
                verified: false,
                ..valid
            }),
            Some(hash),
        ),
        (
            Some(PeerCreditIdentity {
                user_hash: [0; 16],
                ..valid
            }),
            Some([0; 16]),
        ),
    ] {
        assert!(delta(outbound, identity, hello).is_none());
    }
    let returned = DownloadActivityPeer::new(peer.into(), peer);
    let callback =
        DownloadActivityPeer::new(emulebb_metadata::DownloadRouteSource::KadLowId(hash), peer);
    for path in [returned, callback] {
        assert!(delta(path, Some(valid), Some(hash)).is_none());
    }
}

#[tokio::test]
async fn live_source_replacement_drops_the_previous_peers_options_and_parts() {
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let job = admit_download_job(&runtime, Ed2kHash([0x67; 16]), "identity.bin".into(), 1024);
    drop(runtime.ensure_job(&job).await.unwrap());
    let now = Instant::now();
    let peer = endpoint(3);
    let status = |id, options| {
        assert!(runtime.note_download_source_part_bitmap_at(
            job.token,
            peer,
            id,
            options,
            vec![true],
            now
        ));
    };
    let check = |id, options, parts: Option<&[bool]>| {
        let mut seen = 0;
        runtime.visit_live_source_protocol(job.token, |address, actual, flags, map| {
            assert_eq!((address, actual, flags, map), (peer, id, options, parts));
            seen += 1;
            true
        });
        assert_eq!(seen, 1);
    };
    status(Some([1; 16]), Some(7));
    status(Some([1; 16]), None);
    check(Some([1; 16]), Some(7), Some(&[true]));
    status(Some([2; 16]), None);
    check(Some([2; 16]), None, Some(&[true]));
    status(Some([2; 16]), Some(3));
    runtime.note_download_source_bytes_at(job.token, peer, Some([3; 16]), None, 1, now);
    check(Some([3; 16]), None, None);
    status(Some([3; 16]), Some(1));
    status(None, None);
    check(None, None, Some(&[true]));
}

#[tokio::test]
async fn availability_summary_preserves_votes_expiry_and_generation() {
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let mut job = admit_download_job(
        &runtime,
        Ed2kHash([0x67; 16]),
        "coverage.bin".into(),
        2 * ED2K_PART_SIZE + 1,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    let mut read = Read {
        job: job.token,
        parts: 3,
        now: Instant::now(),
    };
    read.check(&runtime, &[0; 3]);
    for (peer, identity, bits, age) in [
        (1, Some([1; 16]), [true, false, true], 0),
        (2, Some([1; 16]), [false, true, false], 0),
        (3, Some([2; 16]), [true; 3], 0),
        (4, None, [true, false, false], 0),
        (5, None, [true, false, true], 0),
        (6, Some([3; 16]), [false, true, false], 31),
    ] {
        assert!(runtime.note_download_source_part_bitmap_at(
            read.job,
            endpoint(peer),
            identity,
            None,
            bits.to_vec(),
            read.now - Duration::from_secs(age),
        ));
    }
    runtime.note_download_source_bytes_at(read.job, endpoint(7), None, None, 0, read.now);
    Read { parts: 0, ..read }.check(&runtime, &[]);
    Read { parts: 2, ..read }.check(&runtime, &[4, 2]);
    Read { parts: 4, ..read }.check(&runtime, &[4, 2, 3, 0]);
    for method in METHODS {
        assert_eq!(read.count(&runtime, method), 3);
        assert_eq!(read.frequencies(&runtime), [4, 2, 3]);
        let lease = runtime
            .lease_next_download_block(
                read.job,
                endpoint(3),
                Some(&[true; 3]),
                None,
                0,
                &CancellationToken::new(),
            )
            .await
            .unwrap()
            .into_lease()
            .unwrap();
        assert_eq!(lease.piece_index(), 1, "{method:?}");
        assert_eq!(lease.start(), ED2K_PART_SIZE);
    }

    // A detached peer retains its protocol map beyond live-summary expiry.
    read.now += Duration::from_secs(30);
    read.check(&runtime, &[4, 2, 3]);
    read.now += Duration::from_nanos(1);
    read.check(&runtime, &[0; 3]);
    assert_eq!(
        runtime.known_complete_source_count_at(read.job, 3, read.now),
        1
    );
    let reconnect = |token| {
        runtime.note_download_source_part_bitmap_at(
            token,
            endpoint(2),
            Some([1; 16]),
            None,
            vec![false, true, false],
            read.now,
        )
    };
    assert!(reconnect(read.job));
    read.check(&runtime, &[0, 1, 0]);
    // A new HELLO identity on this route may not inherit the old map.
    runtime.note_download_source_bytes_at(read.job, endpoint(2), Some([4; 16]), None, 0, read.now);
    read.check(&runtime, &[0; 3]);
    assert!(reconnect(read.job));
    let next = runtime
        .release_download_job_execution(read.job)
        .await
        .unwrap()
        .unwrap();
    let selected = runtime
        .begin_download_job_execution(next, Some(root.path()))
        .await
        .unwrap();
    job.token = selected.as_ref().unwrap().token;
    drop(selected);
    assert_ne!(job.token, read.job);
    drop(runtime.ensure_job(&job).await.unwrap());
    read.check(&runtime, &[0; 3]);
    assert!(!reconnect(read.job));
    let current = Read {
        job: job.token,
        ..read
    };
    current.check(&runtime, &[0; 3]);
    assert!(reconnect(job.token));
    current.check(&runtime, &[0, 1, 0]);
    read.check(&runtime, &[0; 3]);

    assert!(
        runtime
            .remove_download_job(job.token.job_id, false, None)
            .await
            .unwrap()
    );
    let replacement = admit_download_job(
        &runtime,
        Ed2kHash([0x67; 16]),
        "replacement.bin".into(),
        job.file_size,
    );
    assert_ne!(replacement.token.job_id, job.token.job_id);
    drop(runtime.ensure_job(&replacement).await.unwrap());
    assert!(!reconnect(job.token));
    current.check(&runtime, &[0; 3]);
    let fresh = Read {
        job: replacement.token,
        ..read
    };
    fresh.check(&runtime, &[0; 3]);
    assert!(reconnect(fresh.job));
    fresh.check(&runtime, &[0, 1, 0]);
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    Sparse,
    Overlap,
    Full,
    MissingTail,
}

fn populate(runtime: &Ed2kTransferRuntime, read: Read, peers: u8, shape: Shape) {
    runtime.clear_download_sources(read.job);
    for index in 1..=peers {
        let peer = endpoint(index);
        let id = (!index.is_multiple_of(4)).then_some([index / 2 + 1; 16]);
        if index.is_multiple_of(13) {
            runtime.note_download_source_bytes_at(read.job, peer, id, None, 0, read.now);
            continue;
        }
        let bits = (0..read.parts)
            .map(|part| match shape {
                Shape::Sparse => part % 257 == u32::from(index),
                Shape::Overlap => part % 3 != u32::from(index % 3),
                Shape::Full => true,
                Shape::MissingTail => part + 1 < read.parts,
            })
            .collect();
        let age = if index.is_multiple_of(17) { 31 } else { 0 };
        assert!(runtime.note_download_source_part_bitmap_at(
            read.job,
            peer,
            id,
            None,
            bits,
            read.now - Duration::from_secs(age),
        ));
    }
}

fn p95(values: impl Iterator<Item = u128>) -> u128 {
    let mut sorted: Vec<_> = values.collect();
    sorted.sort_unstable();
    sorted[(95 * sorted.len()).div_ceil(100) - 1]
}

fn measure(
    runtime: &Ed2kTransferRuntime,
    read: Read,
    other: JobToken,
    peers: u8,
    shape: Shape,
    method: Method,
) {
    const CALLS: usize = 64;
    assert!(runtime.note_download_source_part_bitmap_at(
        other,
        endpoint(200),
        None,
        None,
        vec![true],
        read.now,
    ));
    let votes = read.frequencies(runtime);
    let expected = votes.iter().filter(|&&n| n > 0).count() as u32;
    assert_eq!(read.count(runtime, method), expected);
    let mut samples = Vec::with_capacity(CALLS);
    let mut latency = Vec::with_capacity(CALLS);
    let writes = std::thread::scope(|scope| {
        let (send, start) = mpsc::sync_channel::<bool>(0);
        let writer = scope.spawn(move || {
            let mut writes = Vec::with_capacity(CALLS);
            for value in start {
                LAST.set(None);
                assert!(runtime.note_download_source_part_bitmap_at(
                    other,
                    endpoint(200),
                    None,
                    None,
                    vec![value],
                    read.now,
                ));
                writes.push(LAST.take().unwrap());
            }
            writes
        });
        for index in 0..CALLS {
            LAST.set(None);
            send.send(index % 2 == 1).unwrap();
            let before = Instant::now();
            let actual = read.count(runtime, method);
            latency.push(before.elapsed().as_nanos());
            samples.push(LAST.take().unwrap());
            assert_eq!(actual, expected, "{method:?} {shape:?}");
        }
        drop(send);
        writer.join().unwrap()
    });
    assert_eq!(writes.len(), CALLS);
    assert_eq!(
        runtime.available_sources_per_part_at(other, 1, read.now),
        [1]
    );
    assert_eq!(read.frequencies(runtime), votes);
    let scratch = samples[0].vec_bytes;
    assert!(samples.iter().all(|sample| sample.vec_bytes == scratch));
    // Peak simultaneous Vec backing, plus an upper estimate of requests
    // including prior capacities of the geometrically growing reference Vec.
    // Excludes allocator bookkeeping and the already resident peer maps.
    let with_growth = scratch + samples[0].ref_bytes;
    eprintln!(
        "availability method={method:?} shape={shape:?} peers={peers} parts={} covered={expected} \
         calls={CALLS} unrelated_updates={CALLS} vec_bytes={scratch} alloc_upper_bytes={with_growth} \
         summary_p95_ns={} lock_wait_p95_ns={} lock_hold_p95_ns={} \
         other_wait_p95_ns={} other_hold_p95_ns={}",
        read.parts,
        p95(latency.into_iter()),
        p95(samples.iter().map(|sample| sample.wait)),
        p95(samples.iter().map(|sample| sample.hold)),
        p95(writes.iter().map(|sample| sample.wait)),
        p95(writes.iter().map(|sample| sample.hold)),
    );
}

#[tokio::test]
#[ignore = "controlled summary lock comparison, run alone in release mode with --nocapture"]
async fn availability_summary_with_unrelated_source_updates() {
    use crate::ed2k_transfer::test_support::admit_download_job_with_piece_size;
    use emulebb_metadata::ED2K_MAX_FILE_SIZE;

    let max_parts = ED2K_MAX_FILE_SIZE.div_ceil(ED2K_PART_SIZE);
    for parts in [9, max_parts] {
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        // Real admission and generation with compact one-byte test geometry.
        // Never allocate a maximum-size payload to measure its part count.
        let job = admit_download_job_with_piece_size(
            &runtime,
            Ed2kHash([0x68; 16]),
            "coverage.bin".into(),
            parts,
            1,
        );
        let other = admit_download_job(&runtime, Ed2kHash([0x69; 16]), "other.bin".into(), 1);
        assert_eq!(
            runtime.ensure_job(&job).await.unwrap().pieces.len(),
            parts as usize
        );
        drop(runtime.ensure_job(&other).await.unwrap());
        let read = Read {
            job: job.token,
            parts: u32::try_from(parts).unwrap(),
            now: Instant::now(),
        };
        for (peers, shape) in [
            (0, Shape::Sparse),
            (8, Shape::Sparse),
            (128, Shape::Sparse),
            (128, Shape::Overlap),
            (128, Shape::Full),
            (128, Shape::MissingTail),
        ] {
            populate(&runtime, read, peers, shape);
            for method in METHODS {
                measure(&runtime, read, other.token, peers, shape, method);
            }
        }
    }
}
