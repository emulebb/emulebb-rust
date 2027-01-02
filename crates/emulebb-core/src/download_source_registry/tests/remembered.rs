use super::{FILE_A, FILE_B, candidate, job, source_with_endpoint};
use crate::{
    CoreState, EmulebbCore,
    download_source_registry::{CANDIDATE_LIVENESS_TTL, DirectSourceAdmission},
    ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN as COOLDOWN,
    tests::download_preparation::local_preparation_core,
    unique_runtime_dir,
};
use emulebb_ed2k::ed2k_server::Ed2kFoundSource;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

fn token() -> JobToken {
    JobToken {
        job_id: job(FILE_A),
        generation: 1,
    }
}

fn core() -> EmulebbCore {
    local_preparation_core(&unique_runtime_dir("remembered-page"), [0x51; 16], None).0
}

fn source(file: Ed2kHash, port: u16) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash: file,
        ..source_with_endpoint(21, port)
    }
}

fn scans(state: &CoreState) -> (usize, usize, usize) {
    let counts = &state.download_source_registry.scans;
    (
        counts.file_counts.load(Ordering::Relaxed),
        counts.candidates,
        counts.attempts,
    )
}

// Keep one quarter occupied and the others cooling. No socket is opened.
async fn cooling_page(core: &EmulebbCore, unrelated: u16, files: u16) -> Vec<Ed2kFoundSource> {
    let mut state = core.state.lock().await;
    let registry = &mut state.download_source_registry;
    let page: Vec<_> = (0..256).map(|i| source(FILE_A, 8000 + i)).collect();
    let now = tokio::time::Instant::now().into_std();
    let peers = page
        .iter()
        .cloned()
        .map(|s| (s, token().job_id))
        .chain((0..unrelated).map(|n| {
            let index = n % files + 1;
            let file = Ed2kHash(u128::from(index).to_le_bytes());
            (
                source(file, 20000 + n),
                JobId::new(1000 + i64::from(index)).unwrap(),
            )
        }));
    for (i, (peer, owner)) in peers.enumerate() {
        let file = peer.file_hash;
        assert!(registry.add_candidate(now, candidate(file, peer.clone())));
        registry
            .lease_best_for_file(now, COOLDOWN, &peer, file, owner)
            .unwrap();
        if !i.is_multiple_of(4) {
            registry.release_peer(&peer);
        }
    }
    page
}

#[tokio::test]
async fn remembered_page_bounds_scans_independently_of_unrelated_files_and_peers() {
    for (unrelated, files) in [(0, 1), (10_000, 1), (10_000, 10_000)] {
        let core = core();
        let page = cooling_page(&core, unrelated, files).await;
        let live = CancellationToken::new();
        assert!(
            core.reserve_next_remembered_direct(
                token(),
                FILE_A,
                &mut page.iter().enumerate(),
                &live,
                &live
            )
            .await
            .is_none()
        );
        let state = core.state.lock().await;
        assert_eq!(scans(&state), (0, 1, 1));
        let registry = &state.download_source_registry;
        assert_eq!(registry.leased_peer_count_for_file(FILE_A), 64);
        assert_eq!(
            registry.leased_peer_count(),
            64 + usize::from(unrelated) / 4
        );
        assert_eq!(
            registry.candidate_count_for_file(Instant::now(), FILE_A),
            page.len()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn remembered_page_stops_at_the_first_grant_and_cancels_in_the_lock_queue() {
    let core = core();
    let page = [
        source(FILE_A, 8000),
        source(FILE_A, 8001),
        source(FILE_A, 8002),
    ];
    let mut pending = page.iter().enumerate();
    let live = CancellationToken::new();
    let cancel = CancellationToken::new();
    let grant = core
        .reserve_next_remembered_direct(token(), FILE_A, &mut pending, &cancel, &live)
        .await
        .unwrap();
    assert_eq!(grant.source, page[0]);
    let state = core.state.lock().await;
    let wait = core.reserve_next_remembered_direct(token(), FILE_A, &mut pending, &cancel, &live);
    tokio::pin!(wait);
    assert!(futures_util::poll!(&mut wait).is_pending());
    cancel.cancel();
    assert!(wait.await.is_none());
    assert_eq!(scans(&state), (0, 1, 1));
    let registry = &state.download_source_registry;
    assert_eq!(registry.candidate_count(), 1);
    assert_eq!(registry.last_attempted_endpoints.len(), 1);
    assert_eq!(
        registry.source_lease_id(&page[0], FILE_A),
        Some(grant.lease)
    );
    assert_eq!(registry.leased_peer_count_for_file(FILE_A), 1);
    drop(state);
    core.settle_source_reservation(&grant, true, None).await;
    let state = core.state.lock().await;
    assert_eq!(
        state
            .download_source_registry
            .leased_peer_count_for_file(FILE_A),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn remembered_page_checks_live_deadlines_and_keeps_ineligible_waiters() {
    let core = core();
    let page = [
        source(FILE_A, 8100),
        source(FILE_A, 8101),
        source(FILE_A, 8102),
        source(FILE_A, 8103),
    ];
    let mut pending = page.iter().enumerate();
    let live = CancellationToken::new();
    let now = tokio::time::Instant::now().into_std();
    {
        let mut state = core.state.lock().await;
        assert!(
            state
                .ed2k_dead_sources
                .add_dead_source(now, FILE_A, &page[0])
        );
        let registry = &mut state.download_source_registry;
        for peer in [&page[1], &page[3]] {
            registry.add_candidate(now, candidate(FILE_A, peer.clone()));
            registry
                .lease_best_for_file(now, COOLDOWN, peer, FILE_A, token().job_id)
                .unwrap();
            let id = registry.source_lease_id(peer, FILE_A).unwrap();
            assert!(registry.finish_reask(
                token(),
                (peer.ip, peer.tcp_port),
                id.0,
                Some(FILE_A),
                now
            ));
        }
        assert!(registry.mark_no_needed_parts(now, &page[1], FILE_A, token().job_id));
    }
    let first = core
        .reserve_next_remembered_direct(token(), FILE_A, &mut pending, &live, &live)
        .await
        .unwrap();
    assert_eq!(first.source, page[2]);
    core.settle_source_reservation(&first, false, None).await;
    tokio::time::advance(COOLDOWN).await;
    let second = core
        .reserve_next_remembered_direct(token(), FILE_A, &mut pending, &live, &live)
        .await
        .unwrap();
    assert_eq!(second.source, page[3]);
    {
        let state = core.state.lock().await;
        assert_eq!(scans(&state), (0, 1, 1));
        let registry = &state.download_source_registry;
        assert!(registry.reask_ready(token(), &page[1], FILE_A));
        assert!(!registry.reask_ready(token(), &page[3], FILE_A));
        assert_eq!(registry.candidate_count_for_peer(&page[0]), 0);
    }
    core.settle_source_reservation(&second, false, None).await;
    tokio::time::advance(CANDIDATE_LIVENESS_TTL + Duration::from_secs(1)).await;
    let mut state = core.state.lock().await;
    let registry = &mut state.download_source_registry;
    let now = tokio::time::Instant::now().into_std();
    assert_eq!(registry.candidate_count_for_file(now, FILE_A), 0);
    registry.begin_lease_pass(now, COOLDOWN);
    assert_eq!(registry.candidate_count(), 0);
    assert!(registry.last_attempted_endpoints.is_empty());
    assert!(!registry.reask_ready(token(), &page[1], FILE_A));
}

#[test]
fn lease_slot_counts_follow_releases_retirement_and_reset() {
    let mut registry = super::DownloadSourceRegistry::default();
    let now = Instant::now();
    for (file, port) in [(FILE_A, 8200), (FILE_A, 8201), (FILE_B, 8202)] {
        let peer = source(file, port);
        registry.add_candidate(now, candidate(file, peer.clone()));
        registry
            .lease_best_for_file(now, COOLDOWN, &peer, file, job(file))
            .unwrap();
    }
    let peer = source(FILE_A, 8200);
    for _ in 0..2 {
        registry.release_endpoint((peer.ip, peer.tcp_port));
        assert_eq!(registry.leased_peer_count_for_file(FILE_A), 1);
    }
    registry.retire_file(FILE_A);
    assert_eq!(registry.leased_peer_count_for_file(FILE_A), 0);
    assert_eq!(registry.leased_peer_count_for_file(FILE_B), 1);
    registry.reset_leases();
    assert!(registry.leased_per_file.is_empty());
}

#[derive(Default)]
struct LockTimes {
    wait: Duration,
    held: Duration,
    longest: Duration,
}

impl LockTimes {
    async fn sample(&mut self, core: &EmulebbCore, op: impl FnOnce(&mut CoreState)) {
        let start = Instant::now();
        let mut state = core.state.lock().await;
        let acquired = Instant::now();
        op(&mut state);
        drop(state);
        let elapsed = acquired.elapsed();
        self.wait += acquired - start;
        self.held += elapsed;
        self.longest = self.longest.max(elapsed);
    }
}

fn process_cpu_ms(system: &mut sysinfo::System) -> Option<u64> {
    let pid = sysinfo::get_current_pid().ok()?;
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing().with_cpu(),
    );
    Some(system.process(pid)?.accumulated_cpu_time())
}

/// Compare the previous count/prune/lease scan pattern with the current
/// per-row critical section. CPU is for the process, including control reads.
/// Timings exclude profile setup, database paging and wire probes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in registry scan and Core control contention measurement"]
async fn remembered_page_cost() {
    let mut system = sysinfo::System::new().unwrap();
    for (unrelated, files) in [(0, 1), (1_000, 10), (10_000, 10), (10_000, 10_000)] {
        for baseline in [true, false] {
            let core = core();
            let page = cooling_page(&core, unrelated, files).await;
            let stop = CancellationToken::new();
            let control = tokio::spawn({
                let core = core.clone();
                let stop = stop.clone();
                async move {
                    let mut samples = Vec::new();
                    while !stop.is_cancelled() {
                        let start = Instant::now();
                        std::hint::black_box(core.effective_settings().await.unwrap());
                        samples.push(start.elapsed());
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    samples
                }
            });
            let mut times = LockTimes::default();
            let mut passes = 0_u32;
            let cpu = process_cpu_ms(&mut system);
            let start = Instant::now();
            while passes < 2 || start.elapsed() < Duration::from_millis(250) {
                for (index, peer) in page.iter().enumerate() {
                    if baseline {
                        times
                            .sample(&core, |state| {
                                std::hint::black_box(
                                    EmulebbCore::register_source_candidates_locked(
                                        state,
                                        FILE_A,
                                        std::slice::from_ref(peer),
                                    ),
                                );
                            })
                            .await;
                        times
                            .sample(&core, |state| {
                                let now = Instant::now();
                                let registry = &mut state.download_source_registry;
                                registry.begin_lease_pass(now, COOLDOWN);
                                std::hint::black_box(
                                    registry
                                        .leased_peers
                                        .values()
                                        .filter(|lease| lease.file_hash == FILE_A)
                                        .count(),
                                );
                                assert!(matches!(
                                    core.try_direct_source_locked(
                                        state,
                                        token(),
                                        FILE_A,
                                        peer,
                                        now
                                    ),
                                    DirectSourceAdmission::Deferred(_)
                                ));
                                EmulebbCore::emit_source_count_if_due(state, now);
                            })
                            .await;
                    } else {
                        times
                            .sample(&core, |state| {
                                assert!(
                                    core.reserve_remembered_direct_locked(
                                        state,
                                        token(),
                                        FILE_A,
                                        peer,
                                        index == 0
                                    )
                                    .is_none()
                                );
                            })
                            .await;
                    }
                }
                passes += 1;
            }
            let wall = start.elapsed();
            let cpu_ms = process_cpu_ms(&mut system)
                .zip(cpu)
                .map(|(end, start)| end.saturating_sub(start));
            stop.cancel();
            let mut reads = control.await.unwrap();
            reads.sort_unstable();
            let state = core.state.lock().await;
            let counts = scans(&state);
            let expected = if baseline { (512, 256, 256) } else { (0, 1, 1) };
            let total = passes as usize;
            assert_eq!(
                counts,
                (expected.0 * total, expected.1 * total, expected.2 * total)
            );
            println!(
                "baseline={baseline} unrelated={unrelated} files={files} rows=256 pages={passes} scans_per_page={expected:?} wall_per_page={:?} process_cpu_ms_total={cpu_ms:?} wait_per_page={:?} hold_per_page={:?} max_hold={:?} reads={} read_p95={:?} read_max={:?}",
                wall / passes,
                times.wait / passes,
                times.held / passes,
                times.longest,
                reads.len(),
                reads.get(reads.len() * 95 / 100),
                reads.last()
            );
        }
    }
}
