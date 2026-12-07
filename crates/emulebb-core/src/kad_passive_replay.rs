//! Bounded Kad replay drivers for remote claims and learned source hints.
//! Remote notes use the existing observation owner and never set local notes.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use emulebb_ed2k::{ed2k_server::Ed2kFoundSource, ed2k_transfer::Ed2kTransferRuntime};
use emulebb_index::{
    FileIndex, IndexedFile, ScheduledSnoopRequest, SnoopQueue, SnoopQueueFamilyCounts,
};
use emulebb_kad_dht::{
    DhtNode, NoteResult as KadNoteResult, RpcWorkClass, SearchResult as KadSearchResult,
    SourceResult,
};
use emulebb_kad_proto::{Ed2kHash, SearchKeyReq, SearchNotesReq, SearchSourceReq};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::{kad_source_result_to_ed2k_found_source, merge_download_sources};

const PASSIVE_GENERAL_CRAWL_SECS: u64 = 45;
const PASSIVE_SOURCE_CRAWL_SECS: u64 = 15;
const PASSIVE_KEYWORD_RESULT_TARGET: usize = 10;
const PASSIVE_NOTES_RESULT_TARGET: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassiveReplayWorker {
    General,
    Source,
}

#[derive(Debug)]
enum PassiveReplaySelection {
    Keyword(ScheduledSnoopRequest<SearchKeyReq>),
    Source(ScheduledSnoopRequest<SearchSourceReq>),
    Notes(ScheduledSnoopRequest<SearchNotesReq>),
}

#[derive(Clone)]
pub(crate) struct PassiveReplayRuntime {
    pub dht: DhtNode,
    pub snoop_queue: Arc<Mutex<SnoopQueue>>,
    pub index: Arc<Mutex<FileIndex>>,
    pub transfer_runtime: Arc<Ed2kTransferRuntime>,
    pub shutdown: Arc<AtomicBool>,
    pub attempts: Arc<crate::download_attempts::DownloadAttemptControl>,
    pub observations: Arc<crate::persistence_owner::PersistenceOwner>,
}

pub(crate) async fn run_kad_passive_replay_loop(
    runtime: PassiveReplayRuntime,
    worker: PassiveReplayWorker,
) {
    let interval = match worker {
        PassiveReplayWorker::General => Duration::from_secs(PASSIVE_GENERAL_CRAWL_SECS),
        PassiveReplayWorker::Source => Duration::from_secs(PASSIVE_SOURCE_CRAWL_SECS),
    };
    while !runtime.shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(interval).await;
        if runtime.shutdown.load(Ordering::SeqCst) || !runtime.dht.is_bootstrapped() {
            continue;
        }
        let selected = match worker {
            PassiveReplayWorker::General => next_passive_replay_request(&runtime.snoop_queue).await,
            PassiveReplayWorker::Source => next_passive_replay_source_request(&runtime.snoop_queue)
                .await
                .map(PassiveReplaySelection::Source),
        };
        let Some(selected) = selected else {
            continue;
        };
        run_selected_passive_replay(&runtime, selected).await;
    }
}

async fn next_passive_replay_request(
    snoop_queue: &Arc<Mutex<SnoopQueue>>,
) -> Option<PassiveReplaySelection> {
    let mut queue = snoop_queue.lock().await;
    let now = OffsetDateTime::now_utc();
    for family in preferred_passive_replay_families(queue.family_counts()) {
        let selected = match family {
            PassiveReplayFamily::Keyword => queue
                .select_next_keyword_request(now)
                .map(PassiveReplaySelection::Keyword),
            PassiveReplayFamily::Source => queue
                .select_next_source_request(now)
                .map(PassiveReplaySelection::Source),
            PassiveReplayFamily::Notes => queue
                .select_next_notes_request(now)
                .map(PassiveReplaySelection::Notes),
        };
        if selected.is_some() {
            return selected;
        }
    }
    None
}

async fn next_passive_replay_source_request(
    snoop_queue: &Arc<Mutex<SnoopQueue>>,
) -> Option<ScheduledSnoopRequest<SearchSourceReq>> {
    snoop_queue
        .lock()
        .await
        .select_next_source_request(OffsetDateTime::now_utc())
}

async fn run_selected_passive_replay(
    runtime: &PassiveReplayRuntime,
    selected: PassiveReplaySelection,
) {
    let PassiveReplayRuntime {
        dht,
        snoop_queue,
        index,
        transfer_runtime,
        attempts,
        ..
    } = runtime;
    let outcome = match selected {
        PassiveReplaySelection::Keyword(selected) => {
            let logical_key = selected.logical_key;
            let result_count = run_passive_keyword_replay(dht, index, selected.request).await;
            result_count.map(|result_count| (logical_key, result_count))
        }
        PassiveReplaySelection::Source(selected) => {
            let source_stop_after_results = {
                snoop_queue
                    .lock()
                    .await
                    .config()
                    .source_stop_after_results
                    .max(1)
            };
            let logical_key = selected.logical_key;
            let token = attempts.selected_token(selected.request.target.0);
            let source_routes =
                run_passive_source_replay(dht, selected.request, source_stop_after_results).await;
            if let Some(source_routes) = source_routes {
                if let Some(token) = token {
                    remember_passive_source_results(transfer_runtime, token, &source_routes).await;
                }
                Some((logical_key, source_routes.len()))
            } else {
                None
            }
        }
        PassiveReplaySelection::Notes(selected) => {
            let logical_key = selected.logical_key;
            let note_results = run_passive_notes_replay(dht, selected.request).await;
            if let Some(note_results) = note_results {
                if let Err(error) =
                    observe_passive_note_results(&runtime.observations, &note_results).await
                {
                    tracing::warn!(%error, "passive Kad note evidence was not retained");
                }
                Some((logical_key, note_results.len()))
            } else {
                None
            }
        }
    };
    let Some((logical_key, result_count)) = outcome else {
        return;
    };
    snoop_queue.lock().await.record_replay_outcome(
        &logical_key,
        OffsetDateTime::now_utc(),
        result_count,
    );
}

async fn run_passive_keyword_replay(
    dht: &DhtNode,
    index: &Arc<Mutex<FileIndex>>,
    request: SearchKeyReq,
) -> Option<usize> {
    let cancel = CancellationToken::new();
    let mut stream = match dht
        .search_keyword_request_with_cancel_and_class(
            request.clone(),
            cancel.clone(),
            RpcWorkClass::Harvest,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(
                target = %request.target,
                reason = error.reason(),
                "deferred Kad passive keyword replay"
            );
            return None;
        }
    };
    let mut seen_hashes = HashSet::new();
    let mut result_count = 0usize;
    while let Some(result) = stream.next().await {
        if !seen_hashes.insert(result.hash) {
            continue;
        }
        result_count += 1;
        index_passive_keyword_result(index, &result).await;
        if result_count >= PASSIVE_KEYWORD_RESULT_TARGET {
            cancel.cancel();
            break;
        }
    }
    tracing::debug!(
        target = %request.target,
        start_position = request.start_position,
        result_count,
        "completed Kad passive keyword replay"
    );
    Some(result_count)
}

async fn run_passive_source_replay(
    dht: &DhtNode,
    request: SearchSourceReq,
    source_stop_after_results: usize,
) -> Option<Vec<Ed2kFoundSource>> {
    let cancel = CancellationToken::new();
    let stream = match dht
        .search_source_request_with_cancel_and_class(
            request.clone(),
            cancel.clone(),
            RpcWorkClass::Harvest,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(
                target = %request.target,
                reason = error.reason(),
                "deferred Kad passive source replay"
            );
            return None;
        }
    };
    let (observation_count, routes) =
        collect_passive_source_routes(stream, source_stop_after_results).await;
    cancel.cancel();
    tracing::debug!(
        target = %request.target,
        start_position = request.start_position,
        size = request.size,
        observation_count,
        route_count = routes.len(),
        "completed Kad passive source replay"
    );
    Some(routes)
}

pub(crate) async fn collect_passive_source_routes(
    stream: impl Stream<Item = SourceResult> + Unpin,
    observation_cap: usize,
) -> (usize, Vec<Ed2kFoundSource>) {
    // WHY: the replay limit covers all observations, while only dialable
    // observations can reserve an endpoint in the durable source list.
    let mut stream = stream.take(observation_cap);
    let mut observation_count = 0;
    let mut routes = Vec::new();
    while let Some(result) = stream.next().await {
        observation_count += 1;
        if let Some(route) = kad_source_result_to_ed2k_found_source(result)
            .filter(|route| route.is_direct_dialable() && !route.ip.is_unspecified())
        {
            merge_download_sources(&mut routes, vec![route]);
        }
    }
    (observation_count, routes)
}

pub(crate) async fn remember_passive_source_results(
    transfer_runtime: &Arc<Ed2kTransferRuntime>,
    token: emulebb_metadata::JobToken,
    routes: &[Ed2kFoundSource],
) {
    for source in routes {
        if let Err(error) = transfer_runtime
            .remember_discovered_source(
                token,
                source,
                Some(emulebb_metadata::DownloadDiscoverySource::Kad),
            )
            .await
        {
            tracing::debug!(
                file_hash = %source.file_hash,
                source = %std::net::SocketAddrV4::new(source.ip, source.tcp_port),
                "skipping passive Kad source memory: {error:#}"
            );
        }
    }
}

async fn run_passive_notes_replay(
    dht: &DhtNode,
    request: SearchNotesReq,
) -> Option<Vec<KadNoteResult>> {
    let cancel = CancellationToken::new();
    let file_hash = Ed2kHash::from_bytes(request.target.to_be_bytes());
    let mut stream = match dht
        .search_notes_with_cancel_and_class(
            file_hash,
            request.size,
            cancel.clone(),
            RpcWorkClass::Harvest,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            tracing::debug!(
                target = %request.target,
                reason = error.reason(),
                "deferred Kad passive notes replay"
            );
            return None;
        }
    };
    let mut results = Vec::new();
    while let Some(result) = stream.next().await {
        results.push(result);
        if results.len() >= PASSIVE_NOTES_RESULT_TARGET {
            cancel.cancel();
            break;
        }
    }
    tracing::debug!(
        target = %request.target,
        size = request.size,
        result_count = results.len(),
        "completed Kad passive notes replay"
    );
    Some(results)
}

/// Retain exact remote note facts without client/session membership or local edits.
pub(crate) async fn observe_passive_note_results(
    owner: &crate::persistence_owner::PersistenceOwner,
    results: &[KadNoteResult],
) -> Result<()> {
    for result in results {
        let event = emulebb_metadata::MetadataContentObservationEvent {
            claim: emulebb_metadata::MetadataContentClaim {
                hash: result.file_hash.0,
                size_bytes: result.reported_size_bytes,
            },
            origin: emulebb_metadata::MetadataObservationOrigin::Kad,
            reporter_endpoint: Some(result.reporter_endpoint),
            observed_at_s: OffsetDateTime::now_utc().unix_timestamp(),
            metadata: emulebb_metadata::MetadataContentMetadata {
                name: result.reported_file_name.clone(),
                publisher_id: Some(result.publisher_id.0),
                comment: result.comment.clone(),
                rating: result.rating,
                ..Default::default()
            },
        };
        owner
            .observe_content(std::slice::from_ref(&event), None)
            .await?;
    }
    Ok(())
}

pub(crate) async fn index_passive_keyword_result(
    index: &Arc<Mutex<FileIndex>>,
    result: &KadSearchResult,
) {
    let Some(size_bytes) = result.size.filter(|size| *size > 0) else {
        return;
    };
    if result.names.is_empty() {
        return;
    }
    let availability_score = result.source_count.unwrap_or(1).max(1) as i64;
    let mut index = index.lock().await;
    for name in &result.names {
        if name.trim().is_empty() {
            continue;
        }
        if let Err(error) = index.upsert_file(
            &IndexedFile {
                ed2k_hash: result.hash.to_string(),
                name: name.clone(),
                size_bytes,
                content_type: "unknown".to_string(),
                availability_score,
            },
            emulebb_index::IndexedFileOrigin::PassiveCache,
        ) {
            tracing::debug!(
                file_hash = %result.hash,
                name,
                "failed to index passive Kad keyword result: {error:#}"
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassiveReplayFamily {
    Keyword,
    Source,
    Notes,
}

pub(crate) fn preferred_passive_replay_families(
    counts: SnoopQueueFamilyCounts,
) -> [PassiveReplayFamily; 3] {
    let mut families = [
        (PassiveReplayFamily::Keyword, counts.keyword, 0u8),
        (PassiveReplayFamily::Source, counts.source, 1u8),
        (PassiveReplayFamily::Notes, counts.notes, 2u8),
    ];
    families.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.2.cmp(&right.2)));
    [families[0].0, families[1].0, families[2].0]
}

#[cfg(test)]
mod tests;
