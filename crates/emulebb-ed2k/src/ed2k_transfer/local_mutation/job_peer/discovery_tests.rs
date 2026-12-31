//! Real owner receipts and a bounded, opt-in SQLite workload.
use super::*;
use crate::ed2k_server::Ed2kFoundSource;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    DownloadDiscoverySource as Origin, MetadataDiscoveredSource, MetadataDownloadSourceRoute,
    MetadataStore, MetadataTransferSource,
};
use std::{
    cell::RefCell,
    time::{Duration, Instant},
};
use transfer::{Ed2kSourceHint, Ed2kTransferRuntime, test_support::admit_download_job};

type Stored = (
    MetadataTransferSource,
    Option<MetadataDownloadSourceRoute>,
    Option<Origin>,
);

tokio::task_local! {
    static RECEIPTS: RefCell<Vec<Duration>>;
}

pub(super) fn record_receipt(delta: &MetadataDownloadPeerDelta, changed: bool, wait: Duration) {
    if changed
        && matches!(
            delta,
            MetadataDownloadPeerDelta::DiscoveredSource { .. }
                | MetadataDownloadPeerDelta::DiscoveryBatch { .. }
        )
    {
        let _ = RECEIPTS.try_with(|times| times.borrow_mut().push(wait));
    }
}

fn direct(file_hash: Ed2kHash, last: u8) -> Ed2kFoundSource {
    let ip = Ipv4Addr::new(192, 0, 2, last);
    Ed2kFoundSource {
        file_hash,
        ip,
        tcp_port: 4662,
        client_id: u32::from_le_bytes(ip.octets()),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: Some((Ipv4Addr::new(198, 51, 100, 1 + last % 2), 4661).into()),
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

fn stored(runtime: &Ed2kTransferRuntime, token: JobToken) -> Vec<Stored> {
    let page = runtime
        .metadata
        .download_job_sources_after(token, 0, 128)
        .unwrap();
    assert!(!page.has_more);
    page.sources
        .into_iter()
        .map(|row| (row.source, row.route, row.discovery_source))
        .collect()
}

#[tokio::test]
async fn ordered_discovery_matches_individual_enrichment_and_kad_publication() {
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let mut records = Vec::new();
    for batched in [false, true] {
        let hash = Ed2kHash([if batched { 0x73 } else { 0x72 }; 16]);
        let job = admit_download_job(&runtime, hash, "mixed.bin".into(), 1024);
        let first = direct(hash, 1);
        runtime
            .remember_source_file_description(
                job.token,
                Ed2kSourceHint {
                    ip: first.ip.to_string(),
                    tcp_port: first.tcp_port,
                    user_hash: None,
                    connect_options: None,
                    file_comment: "retain".into(),
                    file_rating: 4,
                },
            )
            .await
            .unwrap();
        let mut richer = first.clone();
        richer.source_server = direct(hash, 2).source_server;
        richer.obfuscation_options = Some(1);
        richer.user_hash = Some([0x12; 16]);
        let mut low = direct(hash, 3);
        low.low_id = true;
        low.client_id = 37;
        let mut other = low.clone();
        other.source_server = richer.source_server;
        let mut callback = direct(hash, 4);
        callback.low_id = true;
        callback.source_server = None;
        callback.user_hash = Some([0x15; 16]);
        callback.source_udp_port = Some(4672);
        callback.obfuscation_options = Some(8);
        let mut unusable = direct(hash, 5);
        unusable.tcp_port = 0;
        let rows = [first, low, callback, richer, other, unusable];
        let origin = |row: &Ed2kFoundSource| {
            Some(match row.obfuscation_options {
                Some(8) => Origin::Kad,
                Some(1) => Origin::ServerTcp,
                _ => Origin::ServerUdp,
            })
        };
        if batched {
            assert!(
                runtime
                    .remember_discovered_sources(
                        job.token,
                        hash,
                        &rows,
                        origin,
                        &CancellationToken::new(),
                    )
                    .await
                    .unwrap()
            );
        } else {
            for row in &rows {
                runtime
                    .remember_discovered_source(job.token, row, origin(row))
                    .await
                    .unwrap();
            }
        }
        records.push(stored(&runtime, job.token));
    }
    assert_eq!(records[0], records[1]);
    assert_eq!(records[1].len(), 4);
    let (first, route, origin) = &records[1][0];
    assert_eq!(first.file_comment, "retain");
    assert_eq!(first.file_rating, 4);
    assert_eq!(first.connect_options, Some(1));
    assert_eq!(*origin, Some(Origin::ServerUdp));
    assert_eq!(
        *route,
        Some(MetadataDownloadSourceRoute::DirectWithServer(
            "198.51.100.1:4661".parse().unwrap()
        ))
    );
    runtime.local_mutations.seal_and_drain().await.unwrap();
}

#[tokio::test]
async fn discovery_releases_the_writer_and_stops_between_chunks() {
    for cancel_instead in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let hash = Ed2kHash([0x76; 16]);
        let job = admit_download_job(&runtime, hash, "batch.bin".into(), 1024);
        let control =
            admit_download_job(&runtime, Ed2kHash([0x77; 16]), "control.bin".into(), 1024);
        let rows: Vec<_> = (1..=65).map(|n| direct(hash, n)).collect();
        let (reached, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, gate);
        let cancel = CancellationToken::new();
        let write = runtime.remember_discovered_sources(
            job.token,
            hash,
            &rows,
            |_| Some(Origin::ServerUdp),
            &cancel,
        );
        let interrupt = async {
            ready.await.unwrap();
            assert!(
                runtime
                    .rename_download_job(control.token, "renamed.bin")
                    .await
                    .unwrap()
            );
            if cancel_instead {
                cancel.cancel();
            } else {
                // A lifecycle transaction has changed the generation before
                // the first receipt reaches the caller.
                assert!(runtime.metadata.stop_download_job(job.token).unwrap());
            }
            release.send(()).unwrap();
        };
        let (done, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(write, interrupt)
        })
        .await
        .expect("independent control writer was starved");
        assert!(!done.unwrap());
        let current = runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored(&runtime, current.token).len(),
            MetadataDiscoveredSource::MAX_ROWS
        );
        runtime.local_mutations.seal_and_drain().await.unwrap();
    }
}

#[tokio::test]
async fn cancellation_interrupts_wait_for_discovery_admission() {
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let hash = Ed2kHash([0x78; 16]);
    let job = admit_download_job(&runtime, hash, "held.bin".into(), 1024);
    let guard = runtime.lock_manifest(job.token).await;
    let cancel = CancellationToken::new();
    let rows = [direct(hash, 1)];
    let write = runtime.remember_discovered_sources(
        job.token,
        hash,
        &rows,
        |_| Some(Origin::ServerUdp),
        &cancel,
    );
    let (done, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(biased; write, async { cancel.cancel() })
    })
    .await
    .expect("cancelled discovery blocked on manifest");
    assert!(!done.unwrap());
    drop(guard);
    assert!(stored(&runtime, job.token).is_empty());
    runtime.local_mutations.seal_and_drain().await.unwrap();
}

// The fixture contains distinct direct endpoints without user hashes or
// descriptions. Each exact-sized batch owns its slots and the IP strings.
// Count from input, independently of the deltas the writer actually sent.
fn expected_batches(rows: &[Ed2kFoundSource]) -> usize {
    let header = size_of::<MetadataDownloadPeerDelta>();
    let mut bytes = header;
    let mut count = 0;
    let mut batches = 0;
    for source in rows {
        let cost = size_of::<MetadataDiscoveredSource>() + source.ip.to_string().capacity();
        assert!(header + cost <= MetadataDiscoveredSource::MAX_BYTES);
        if count == MetadataDiscoveredSource::MAX_ROWS
            || bytes + cost > MetadataDiscoveredSource::MAX_BYTES
        {
            count = 0;
            bytes = header;
        }
        if count == 0 {
            batches += 1;
        }
        count += 1;
        bytes += cost;
    }
    batches
}

async fn measure(files: u8, rows_per_file: u8, batched: bool) -> Vec<Vec<Stored>> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("metadata.sqlite");
    let conn = rusqlite::Connection::open(&path).unwrap();
    // Keep the bounded sample in one WAL so file growth is comparable.
    // WAL bytes are a storage proxy, not physical device write counts.
    conn.execute_batch("PRAGMA wal_autocheckpoint=0;").unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata(
        root.path(),
        MetadataStore::from_connection(conn).unwrap(),
    )
    .unwrap();
    let jobs: Vec<_> = (1..=files)
        .map(|n| {
            let hash = Ed2kHash([n; 16]);
            let job = admit_download_job(&runtime, hash, format!("file{n}.bin"), 1024);
            let sources: Vec<_> = (1..=rows_per_file).map(|last| direct(hash, last)).collect();
            let budget = expected_batches(&sources);
            (job.token, hash, sources, budget)
        })
        .collect();
    let control = admit_download_job(&runtime, Ed2kHash([0x7f; 16]), "control.bin".into(), 1024);
    let observer = rusqlite::Connection::open(&path).unwrap();
    let busy: i64 = observer
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0);
    let cancel = CancellationToken::new();
    let discover = RECEIPTS.scope(RefCell::default(), async {
        let start = Instant::now();
        let mut previous = 0;
        for (token, hash, rows, budget) in &jobs {
            if batched {
                assert!(
                    runtime
                        .remember_discovered_sources(
                            *token,
                            *hash,
                            rows,
                            |_| Some(Origin::ServerUdp),
                            &cancel,
                        )
                        .await
                        .unwrap()
                );
            } else {
                for source in rows {
                    runtime
                        .remember_discovered_source(*token, source, Some(Origin::ServerUdp))
                        .await
                        .unwrap();
                }
            }
            let total = RECEIPTS.with(|waits| waits.borrow().len());
            let commits = total - previous;
            if batched {
                assert_eq!(commits, *budget, "batch receipts for {token:?}");
            } else {
                assert_eq!(commits, rows.len(), "individual receipts for {token:?}");
                assert!(
                    commits > *budget,
                    "per-source writes met the batch budget for {token:?}"
                );
            }
            previous = total;
        }
        (start.elapsed(), RECEIPTS.with(RefCell::take))
    });
    let control_writes = async {
        let mut times = Vec::new();
        for index in 0..8 {
            let start = Instant::now();
            assert!(
                runtime
                    .rename_download_job(control.token, &format!("control{index}.bin"))
                    .await
                    .unwrap()
            );
            times.push(start.elapsed());
        }
        times
    };
    let ((elapsed, waits), control_times) = tokio::join!(discover, control_writes);
    let wal_bytes = std::fs::metadata(root.path().join("metadata.sqlite-wal"))
        .unwrap()
        .len();
    assert_eq!(control_times.len(), 8);
    eprintln!(
        "files={files} rows={rows_per_file} batched={batched} discovery_transactions={} discovery={elapsed:?} admission_total={:?} admission_max={:?} controls={} control_total={:?} control_max={:?} wal_bytes_including_controls={wal_bytes}",
        waits.len(),
        waits.iter().sum::<Duration>(),
        waits.iter().max().unwrap(),
        control_times.len(),
        control_times.iter().sum::<Duration>(),
        control_times.iter().max().unwrap()
    );
    let records = jobs
        .iter()
        .map(|(token, _, sources, _)| {
            let rows = stored(&runtime, *token);
            assert_eq!(rows.len(), sources.len());
            rows
        })
        .collect();
    runtime.local_mutations.seal_and_drain().await.unwrap();
    records
}

#[tokio::test]
async fn discovery_receipts_respect_job_batch_boundaries() {
    let limit = u8::try_from(MetadataDiscoveredSource::MAX_ROWS).unwrap();
    for rows in [limit - 1, limit, limit + 1] {
        let individual = measure(1, rows, false).await;
        assert_eq!(individual, measure(1, rows, true).await);
    }
}

#[tokio::test]
#[ignore = "opt-in SQLite FULL synchronous source write and control latency comparison"]
async fn measure_discovery_receipts() {
    for files in [1, 35] {
        let individual = measure(files, 30, false).await;
        assert_eq!(individual, measure(files, 30, true).await);
    }
}
