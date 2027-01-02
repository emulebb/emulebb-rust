use crate::node::concurrency::SearchPermit;
use crate::traversal::{
    KadIpFilter, KadResContactSink, MoreResultsMode, Phase2DispatchStats, SearchResultObservation,
    TraversalConfig, TraversalContact, TraversalKind, run_traversal, run_traversal_with_dispatch,
};
use crate::types::{KadSearchTerminalReason, NoteResult, SearchResult, SourceResult};
use emulebb_kad_net::{RpcManager, RpcWorkClass};
use emulebb_kad_proto::constants::SEARCH_RESULT_GRACE_SECS;
use emulebb_kad_proto::{
    Ed2kHash, NodeId, RestrictiveKeywordFilter, SearchKeyReq, SearchSourceReq, contains_kad_keyword,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tracing::debug;

const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const SEARCH_RESULT_GRACE: Duration = Duration::from_secs(SEARCH_RESULT_GRACE_SECS);
/// Buffer used between traversal SEARCH_RES ingestion and higher-level search consumers.
///
/// Large passive harvest bursts can deliver many consecutive SEARCH_RES pages
/// from one peer. Keeping this buffer comfortably above one page train avoids
/// turning inbound harvest volume into backpressure on the traversal loop.
const SEARCH_RESULT_STREAM_BUFFER: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KadSearchCompletion {
    pub terminal_reason: KadSearchTerminalReason,
    pub routing_seed_count: usize,
    pub responding_contact_count: usize,
    pub more_results_requested_count: usize,
    pub more_results_response_count: usize,
    pub more_results_yielded_contact_count: usize,
    pub phase2_attempted_count: usize,
    pub phase2_sent_count: usize,
    pub raw_result_count: usize,
    /// For source searches, the number of decoded observations forwarded to the caller.
    pub accepted_result_count: usize,
    pub elapsed: Duration,
}

impl KadSearchCompletion {
    pub const fn search_packet_dispatched(self) -> bool {
        self.phase2_sent_count != 0
    }
}

pub struct KadSearchStream<T> {
    results: ReceiverStream<T>,
    completion: oneshot::Receiver<KadSearchCompletion>,
    source_dispatch: Option<oneshot::Receiver<Phase2DispatchStats>>,
    keyword_rejections: Option<watch::Receiver<u64>>,
}

impl<T> KadSearchStream<T> {
    fn new(results: mpsc::Receiver<T>, completion: oneshot::Receiver<KadSearchCompletion>) -> Self {
        Self {
            results: ReceiverStream::new(results),
            completion,
            source_dispatch: None,
            keyword_rejections: None,
        }
    }

    pub async fn completion(self) -> Option<KadSearchCompletion> {
        self.completion.await.ok()
    }
}

impl KadSearchStream<SearchResult> {
    /// Cumulative usable entries excluded by local restrictive matching.
    /// Malformed entries, aliases and result limits are not rejections here.
    pub fn take_keyword_rejections(&mut self) -> Option<watch::Receiver<u64>> {
        self.keyword_rejections.take()
    }
}

impl KadSearchStream<SourceResult> {
    /// One-shot proof that no more source requests can be sent by this walk.
    /// A cancelled walk or early terminal path may close the channel without
    /// a value. In that case use the completion receipt for send accounting.
    pub fn take_source_dispatch(&mut self) -> Option<oneshot::Receiver<Phase2DispatchStats>> {
        self.source_dispatch.take()
    }
}

impl<T> Stream for KadSearchStream<T> {
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().results).poll_next(cx)
    }
}

fn completion_from_traversal(
    traversal: crate::traversal::TraversalResult,
    raw_result_count: usize,
    accepted_result_count: usize,
) -> KadSearchCompletion {
    KadSearchCompletion {
        terminal_reason: traversal.terminal_reason,
        routing_seed_count: traversal.routing_seed_count,
        responding_contact_count: traversal.responding_contact_count,
        more_results_requested_count: traversal.more_results.requested,
        more_results_response_count: traversal.more_results.responded,
        more_results_yielded_contact_count: traversal.more_results.yielded_contacts,
        phase2_attempted_count: traversal.phase2_dispatch.attempted,
        phase2_sent_count: traversal.phase2_dispatch.sent,
        raw_result_count,
        accepted_result_count,
        elapsed: traversal.elapsed,
    }
}

/// Full notes-search identity so the stream builder stays request-shaped while
/// the public helper surface avoids long argument lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotesSearchRequest {
    pub file_hash: Ed2kHash,
    pub file_size: u64,
    pub requester_id: NodeId,
}

fn map_source_search_result(
    requested_file_hash: Ed2kHash,
    source_id: Ed2kHash,
    tags: Vec<emulebb_kad_proto::Tag>,
) -> Option<SourceResult> {
    // Kad SEARCH_RES entries for source searches use the entry-id slot for the
    // publishing/source identity, not the requested file hash. Preserve the
    // source endpoint from the result tags, but always pin the logical file
    // hash to the original request target.
    SourceResult::from_tags(requested_file_hash, source_id, tags)
}

/// Run a keyword search using a prebuilt Kad keyword request shape.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub(crate) fn search_keywords_by_request(
    rpc: RpcManager,
    initial: Vec<TraversalContact>,
    request: SearchKeyReq,
    primary: Option<String>,
    search_timeout: Duration,
    result_cap: usize,
    phase2_fanout: usize,
    cancel: CancellationToken,
    work_class: RpcWorkClass,
    ip_filter: Option<KadIpFilter>,
    res_contact_sink: Option<KadResContactSink>,
    permit: SearchPermit,
) -> KadSearchStream<SearchResult> {
    let (tx, rx) = mpsc::channel::<SearchResult>(SEARCH_RESULT_STREAM_BUFFER);
    // A single scalar coalesces bursts without queueing rejected records
    // or blocking traversal behind a slow progress consumer.
    let (filtered_tx, filtered_rx) = watch::channel(0_u64);
    let (completion_tx, completion_rx) = oneshot::channel();
    let request_target = request.target;
    let filter = KeywordResultFilter::new(
        primary,
        (request.start_position & 0x8000 != 0).then_some(request.restrictive_payload.as_slice()),
    );
    tokio::spawn(async move {
        // The public start boundary acquired this before returning the stream.
        // Hold it for the lifetime of the traversal task.
        let _permit = permit;
        let (raw_tx, mut raw_rx) =
            mpsc::channel::<SearchResultObservation>(SEARCH_RESULT_STREAM_BUFFER);
        let config = TraversalConfig {
            target: request.target,
            search_kind: TraversalKind::Keyword { request },
            timeout: search_timeout,
            response_grace: SEARCH_RESULT_GRACE,
            query_timeout: QUERY_TIMEOUT,
            phase2_fanout,
            more_results: MoreResultsMode::Maximize,
            cancel: cancel.clone(),
            result_tx: Some(raw_tx),
            work_class,
            ip_filter,
            res_contact_sink,
        };

        let traversal = tokio::spawn(async move { run_traversal(&rpc, initial, config).await });

        let mut seen_hashes = HashSet::new();
        let mut raw_entry_count = 0usize;
        let mut accepted_count = 0usize;
        let mut duplicate_count = 0usize;
        let mut rejected = KeywordRejections {
            missing_name: 0,
            invalid_size: 0,
            filtered: filtered_tx,
        };
        let mut sample_rejection = None::<String>;
        loop {
            let next = tokio::select! {
                _ = cancel.cancelled() => break,
                next = raw_rx.recv() => next,
            };
            let Some(observation) = next else {
                break;
            };
            raw_entry_count += 1;
            let std::net::SocketAddr::V4(reporter_endpoint) = observation.responder_addr else {
                continue;
            };
            let mut result = SearchResult::from_observation(
                observation.entry_id,
                observation.tags,
                reporter_endpoint,
                observation.responder_version,
            );
            if let Err(rejection) = filter.admit(&mut result) {
                rejected.record(&rejection);
                if sample_rejection.is_none() {
                    sample_rejection = Some(format!(
                        "{rejection:?} hash={} size={:?} tag_count={}",
                        result.hash,
                        result.size,
                        result.tags.len()
                    ));
                }
                continue;
            }
            if seen_hashes.len() >= result_cap && !seen_hashes.contains(&result.hash) {
                continue;
            }
            if !seen_hashes.insert(result.hash) {
                duplicate_count += 1;
            } else {
                accepted_count += 1;
            }
            if tx.send(result).await.is_err() {
                break;
            }
        }

        drop(raw_rx);
        if let Ok(traversal) = traversal.await {
            let _ = completion_tx.send(completion_from_traversal(
                traversal,
                raw_entry_count,
                accepted_count,
            ));
        }
        debug!(
            "kad keyword search stream summary target={} raw_entries={} accepted={} duplicates={} missing_name={} invalid_size={} restrictive_mismatch={} result_cap={} sample_rejection={}",
            request_target,
            raw_entry_count,
            accepted_count,
            duplicate_count,
            rejected.missing_name,
            rejected.invalid_size,
            *rejected.filtered.borrow(),
            result_cap,
            sample_rejection.unwrap_or_else(|| "-".to_string())
        );
    });
    KadSearchStream {
        keyword_rejections: Some(filtered_rx),
        ..KadSearchStream::new(rx, completion_rx)
    }
}

/// Run a source search using a prebuilt Kad source request shape.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub(crate) fn search_sources_by_request(
    rpc: RpcManager,
    initial: Vec<TraversalContact>,
    request: SearchSourceReq,
    search_timeout: Duration,
    result_cap: usize,
    phase2_fanout: usize,
    cancel: CancellationToken,
    work_class: RpcWorkClass,
    ip_filter: Option<KadIpFilter>,
    res_contact_sink: Option<KadResContactSink>,
    permit: SearchPermit,
) -> KadSearchStream<SourceResult> {
    let (tx, rx) = mpsc::channel::<SourceResult>(SEARCH_RESULT_STREAM_BUFFER);
    let (dispatch_tx, dispatch_rx) = oneshot::channel();
    let (completion_tx, completion_rx) = oneshot::channel();
    let target = request.target;
    let requested_file_hash = Ed2kHash::from_bytes(target.to_be_bytes());

    tokio::spawn(async move {
        let _permit = permit;
        let (raw_tx, raw_rx) =
            mpsc::channel::<SearchResultObservation>(SEARCH_RESULT_STREAM_BUFFER);
        let config = TraversalConfig {
            target,
            search_kind: TraversalKind::Source { request },
            timeout: search_timeout,
            response_grace: SEARCH_RESULT_GRACE,
            query_timeout: QUERY_TIMEOUT,
            phase2_fanout,
            more_results: MoreResultsMode::Maximize,
            cancel: cancel.clone(),
            result_tx: Some(raw_tx),
            work_class,
            ip_filter,
            res_contact_sink,
        };

        let traversal = tokio::spawn(async move {
            run_traversal_with_dispatch(&rpc, initial, config, Some(dispatch_tx)).await
        });

        let (raw_result_count, accepted_result_count) =
            forward_source_observations(raw_rx, &tx, requested_file_hash, result_cap, &cancel)
                .await;
        if let Ok(traversal) = traversal.await {
            let _ = completion_tx.send(completion_from_traversal(
                traversal,
                raw_result_count,
                accepted_result_count,
            ));
        }
    });
    KadSearchStream {
        source_dispatch: Some(dispatch_rx),
        ..KadSearchStream::new(rx, completion_rx)
    }
}

async fn forward_source_observations(
    mut observations: mpsc::Receiver<SearchResultObservation>,
    results: &mpsc::Sender<SourceResult>,
    file_hash: Ed2kHash,
    observation_cap: usize,
    cancel: &CancellationToken,
) -> (usize, usize) {
    // WHY: route usability depends on the consumer. An observation for an
    // unusable route must never reserve its endpoint against a later usable
    // report. Bound all inspected entries, including duplicates and parse failures.
    let mut raw_count = 0;
    let mut forwarded_count = 0;
    while raw_count < observation_cap {
        let observation = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            observation = observations.recv() => observation,
        };
        let Some(observation) = observation else {
            break;
        };
        raw_count += 1;
        let Some(result) =
            map_source_search_result(file_hash, observation.entry_id, observation.tags)
        else {
            continue;
        };
        let sent = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            sent = results.send(result) => sent,
        };
        if sent.is_err() {
            break;
        }
        forwarded_count += 1;
    }
    (raw_count, forwarded_count)
}

/// Run a notes search.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub(crate) fn search_notes(
    rpc: RpcManager,
    initial: Vec<TraversalContact>,
    request: NotesSearchRequest,
    search_timeout: Duration,
    result_cap: usize,
    phase2_fanout: usize,
    cancel: CancellationToken,
    work_class: RpcWorkClass,
    ip_filter: Option<KadIpFilter>,
    res_contact_sink: Option<KadResContactSink>,
    permit: SearchPermit,
) -> KadSearchStream<NoteResult> {
    let (tx, rx) = mpsc::channel::<NoteResult>(SEARCH_RESULT_STREAM_BUFFER);
    let (completion_tx, completion_rx) = oneshot::channel();
    let target = NodeId::from_be_bytes(request.file_hash.0);

    tokio::spawn(async move {
        let _permit = permit;
        let (raw_tx, mut raw_rx) =
            mpsc::channel::<SearchResultObservation>(SEARCH_RESULT_STREAM_BUFFER);
        let config = TraversalConfig {
            target,
            search_kind: TraversalKind::Notes {
                size: request.file_size,
                requester_id: request.requester_id,
            },
            timeout: search_timeout,
            response_grace: SEARCH_RESULT_GRACE,
            query_timeout: QUERY_TIMEOUT,
            phase2_fanout,
            more_results: MoreResultsMode::Maximize,
            cancel: cancel.clone(),
            result_tx: Some(raw_tx),
            work_class,
            ip_filter,
            res_contact_sink,
        };

        let traversal = tokio::spawn(async move { run_traversal(&rpc, initial, config).await });

        let mut seen_notes = HashSet::new();
        let mut raw_result_count = 0usize;
        loop {
            let next = tokio::select! {
                _ = cancel.cancelled() => break,
                next = raw_rx.recv() => next,
            };
            let Some(observation) = next else {
                break;
            };
            raw_result_count += 1;
            if seen_notes.len() >= result_cap {
                break;
            }

            let Some(note) = admit_note_search_result(&request, observation, &mut seen_notes)
            else {
                continue;
            };
            if tx.send(note).await.is_err() {
                break;
            }
        }

        drop(raw_rx);
        if let Ok(traversal) = traversal.await {
            let _ = completion_tx.send(completion_from_traversal(
                traversal,
                raw_result_count,
                seen_notes.len(),
            ));
        }
    });
    KadSearchStream::new(rx, completion_rx)
}

fn admit_note_search_result(
    request: &NotesSearchRequest,
    observation: SearchResultObservation,
    seen: &mut HashSet<(Option<u64>, Ed2kHash)>,
) -> Option<NoteResult> {
    let SocketAddr::V4(reporter_endpoint) = observation.responder_addr else {
        return None;
    };
    let note = NoteResult::from_tags(
        request.file_hash,
        observation.entry_id,
        reporter_endpoint,
        &observation.tags,
    )?;
    if request.file_size != 0
        && note
            .reported_size_bytes
            .is_some_and(|size| size != request.file_size)
    {
        return None;
    }
    // WHY: a filtered or conflicting note must not consume a publisher slot.
    // The same publisher's unresolved claim must not suppress an exact claim.
    if !seen.insert((note.reported_size_bytes, note.publisher_id)) {
        return None;
    }
    Some(note)
}

#[derive(Debug, PartialEq, Eq)]
enum KeywordResultRejection {
    MissingName,
    InvalidSize,
    RestrictiveMismatch,
}

struct KeywordRejections {
    missing_name: usize,
    invalid_size: usize,
    filtered: watch::Sender<u64>,
}

impl KeywordRejections {
    fn record(&mut self, rejection: &KeywordResultRejection) {
        match rejection {
            KeywordResultRejection::MissingName => self.missing_name += 1,
            KeywordResultRejection::InvalidSize => self.invalid_size += 1,
            KeywordResultRejection::RestrictiveMismatch => {
                self.filtered.send_modify(|n| *n = n.saturating_add(1));
            }
        }
    }
}

/// Reuse a single decoded predicate for every name in a keyword stream.
pub struct KeywordResultFilter {
    primary: Option<String>,
    restrictive: Option<RestrictiveKeywordFilter>,
}

impl KeywordResultFilter {
    /// Pass no primary for a hash-only lookup. A present but malformed
    /// restrictive expression rejects every name, including an empty payload.
    pub fn new(primary: Option<String>, payload: Option<&[u8]>) -> Self {
        Self {
            primary,
            restrictive: payload.map(RestrictiveKeywordFilter::new),
        }
    }

    /// Both conditions must hold for the same filename. Retain alternate
    /// names only when they can independently satisfy the request.
    pub fn retain_matching_names(&self, result: &mut SearchResult) {
        if self.primary.is_none() && self.restrictive.is_none() {
            return;
        }
        result.names.retain(|name| {
            self.primary
                .as_ref()
                .is_none_or(|key| contains_kad_keyword(name, key))
                && self
                    .restrictive
                    .as_ref()
                    .is_none_or(|filter| filter.matches(name, &result.tags))
        });
    }

    fn admit(&self, result: &mut SearchResult) -> Result<(), KeywordResultRejection> {
        result.names.retain(|name| !name.trim().is_empty());
        if result.names.is_empty() {
            return Err(KeywordResultRejection::MissingName);
        }
        if result.size.unwrap_or_default() == 0 {
            return Err(KeywordResultRejection::InvalidSize);
        }
        // A substring like "train" can pass the restrictive expression for
        // "rain". It must not displace a later whole-word hit at the hash cap.
        self.retain_matching_names(result);
        if result.names.is_empty() {
            return Err(KeywordResultRejection::RestrictiveMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_kad_proto::{Tag, TagValue, tag_name};
    use tokio_stream::StreamExt;

    fn admit_keyword_result(
        result: &mut SearchResult,
        payload: Option<&[u8]>,
    ) -> Result<(), KeywordResultRejection> {
        KeywordResultFilter::new(None, payload).admit(result)
    }

    #[test]
    fn primary_and_restriction_must_match_the_same_alias_before_budgeting() {
        let payload = restrictive_string_payload("rain live");
        let interactive = KeywordResultFilter::new(Some("rain".into()), Some(&payload));
        let replay = KeywordResultFilter::new(None, Some(&payload));
        let mut result = SearchResult::from_tags(
            Ed2kHash::from_bytes([4; 16]),
            vec![
                Tag::filename("Rain studio.bin"),
                Tag::filename("Train Live.bin"),
                Tag::filesize(4096),
            ],
        );
        let mut replayed = result.clone();
        assert_eq!(
            interactive.admit(&mut result),
            Err(KeywordResultRejection::RestrictiveMismatch)
        );
        assert!(result.names.is_empty());
        assert_eq!(replay.admit(&mut replayed), Ok(()));
        assert_eq!(replayed.names, ["Train Live.bin"]);
        result.names = vec!["Train Live.bin".into(), "Rain-Live.bin".into()];
        assert_eq!(interactive.admit(&mut result), Ok(()));
        assert_eq!(result.names, ["Rain-Live.bin"]);
        assert_eq!(
            KeywordResultFilter::new(None, Some(&[])).admit(&mut result),
            Err(KeywordResultRejection::RestrictiveMismatch)
        );
    }

    #[tokio::test]
    async fn search_stream_preserves_completion_after_results_close() {
        let (result_tx, result_rx) = mpsc::channel::<SearchResult>(1);
        let (completion_tx, completion_rx) = oneshot::channel();
        let completion = KadSearchCompletion {
            terminal_reason: KadSearchTerminalReason::Completed,
            routing_seed_count: 4,
            responding_contact_count: 2,
            more_results_requested_count: 4,
            more_results_response_count: 3,
            more_results_yielded_contact_count: 5,
            phase2_attempted_count: 2,
            phase2_sent_count: 1,
            raw_result_count: 3,
            accepted_result_count: 1,
            elapsed: Duration::from_millis(25),
        };
        let mut stream = KadSearchStream::new(result_rx, completion_rx);

        drop(result_tx);
        completion_tx.send(completion).expect("completion receipt");

        assert!(stream.next().await.is_none());
        assert_eq!(stream.completion().await, Some(completion));
    }

    #[test]
    fn keyword_result_requires_usable_filename() {
        let hash = Ed2kHash::from_bytes([1; 16]);
        for tags in [
            vec![Tag::filesize(42)],
            vec![Tag::filename(""), Tag::filename(" \t"), Tag::filesize(42)],
        ] {
            let mut result = SearchResult::from_tags(hash, tags);
            assert_eq!(
                admit_keyword_result(&mut result, None),
                Err(KeywordResultRejection::MissingName),
            );
        }

        let mut result = SearchResult::from_tags(
            hash,
            vec![
                Tag::filename(""),
                Tag::filename("Sample.bin"),
                Tag::filesize(42),
            ],
        );
        assert_eq!(admit_keyword_result(&mut result, None), Ok(()));
        assert_eq!(result.names, ["Sample.bin"]);
    }

    #[test]
    fn keyword_result_rejects_missing_zero_and_malformed_sizes() {
        let size_tag = |value| Tag::new_short(tag_name::FILESIZE, value);
        let high_tag = |value| Tag::new_short(tag_name::FILESIZE_HI, value);
        let hash = Ed2kHash::from_bytes([2; 16]);
        for mut tags in [
            vec![],
            vec![Tag::filesize(0)],
            vec![size_tag(TagValue::SmallBlob(vec![0; 8]))],
            vec![size_tag(TagValue::SmallBlob(vec![1; 7]))],
            vec![size_tag(TagValue::SmallBlob(vec![1; 9]))],
            vec![size_tag(TagValue::String("42".into()))],
            vec![high_tag(TagValue::U32(1))],
            vec![Tag::filesize(42), high_tag(TagValue::U64(1 << 32))],
        ] {
            tags.push(Tag::filename("Sample.bin"));
            let mut result = SearchResult::from_tags(hash, tags);
            assert_eq!(
                admit_keyword_result(&mut result, None),
                Err(KeywordResultRejection::InvalidSize),
                "tags: {:?}",
                result.tags,
            );
        }
    }

    #[test]
    fn keyword_result_admits_and_filters_exact_integer_split_and_bsob_sizes() {
        let size = (2u64 << 32) | 1;
        let size_tag = |value| Tag::new_short(tag_name::FILESIZE, value);
        let hash = Ed2kHash::from_bytes([3; 16]);
        let exact_size_payload = |size: u64| {
            let mut payload = vec![0x08]; // 64-bit numeric term
            payload.extend_from_slice(&size.to_le_bytes());
            payload.extend_from_slice(&[0, 1, 0, tag_name::FILESIZE]); // equal, one-byte tag name
            payload
        };

        for (expected, mut tags) in [
            (123, vec![size_tag(TagValue::U32(123))]),
            (size, vec![size_tag(TagValue::U64(size))]),
            (
                size,
                vec![
                    size_tag(TagValue::U32(1)),
                    Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(2)),
                ],
            ),
            (
                size,
                vec![size_tag(TagValue::SmallBlob(size.to_le_bytes().into()))],
            ),
        ] {
            tags.push(Tag::filename("Sample.bin"));
            let mut result = SearchResult::from_tags(hash, tags);
            assert_eq!(admit_keyword_result(&mut result, None), Ok(()));
            assert_eq!(
                admit_keyword_result(&mut result, Some(&exact_size_payload(expected))),
                Ok(()),
            );
            assert_eq!(result.size, Some(expected));
            assert_eq!(
                admit_keyword_result(&mut result, Some(&exact_size_payload(expected + 1))),
                Err(KeywordResultRejection::RestrictiveMismatch),
            );
        }
    }

    #[test]
    fn unrestricted_keyword_result_accepts_any_filename_with_core_fields() {
        let mut result = SearchResult::from_tags(
            Ed2kHash::from_bytes([3; 16]),
            vec![Tag::filename("Torino Holiday.avi"), Tag::filesize(123)],
        );
        assert_eq!(admit_keyword_result(&mut result, None), Ok(()));
    }

    #[test]
    fn keyword_rejection_progress_excludes_malformed_entries_and_counts_aliases_once() {
        let (filtered, counts) = watch::channel(0);
        let mut rejected = KeywordRejections {
            missing_name: 0,
            invalid_size: 0,
            filtered,
        };
        let payload = restrictive_string_payload("torino train");
        for tags in [
            vec![Tag::filesize(42)],
            vec![Tag::filename("Sample.bin")],
            vec![
                Tag::filename("A.bin"),
                Tag::filename("B.bin"),
                Tag::filesize(42),
            ],
        ] {
            let mut result = SearchResult::from_tags(Ed2kHash::from_bytes([7; 16]), tags);
            let reason = admit_keyword_result(&mut result, Some(&payload)).unwrap_err();
            rejected.record(&reason);
        }
        assert_eq!((rejected.missing_name, rejected.invalid_size), (1, 1));
        assert_eq!(*counts.borrow(), 1);
    }

    #[test]
    fn restrictive_keyword_result_keeps_only_matching_names() {
        let mut result = SearchResult::from_tags(
            Ed2kHash::from_bytes([4; 16]),
            vec![
                Tag::filename("Live In Torino Train Station.mkv"),
                Tag::filename("Unrelated Alias.mkv"),
                Tag::filesize(123),
            ],
        );
        let payload = restrictive_string_payload("torino train");

        assert_eq!(admit_keyword_result(&mut result, Some(&payload)), Ok(()));
        assert_eq!(result.names, vec!["Live In Torino Train Station.mkv"]);
    }

    #[test]
    fn restrictive_keyword_result_rejects_nonmatching_hash_before_budgeting() {
        let mut result = SearchResult::from_tags(
            Ed2kHash::from_bytes([7; 16]),
            vec![Tag::filename("Unrelated Alias.mkv"), Tag::filesize(123)],
        );
        let payload = restrictive_string_payload("torino train");

        assert_eq!(
            admit_keyword_result(&mut result, Some(&payload)),
            Err(KeywordResultRejection::RestrictiveMismatch),
        );
        assert!(result.names.is_empty());
    }

    #[test]
    fn note_search_deduplicates_only_admitted_publishers_for_each_claim() {
        let request = NotesSearchRequest {
            file_hash: Ed2kHash::from_bytes([5; 16]),
            file_size: 4096,
            requester_id: NodeId::from_be_bytes([7; 16]),
        };
        let publisher = Ed2kHash::from_bytes([6; 16]);
        let responder = "192.0.2.10:4665".parse().unwrap();
        let response = |size, description: &str| {
            let mut tags = vec![
                Tag::new_short(tag_name::DESCRIPTION, TagValue::String(description.into())),
                Tag::new_short(tag_name::FILERATING, TagValue::U8(4)),
            ];
            if let Some(size) = size {
                tags.push(Tag::filesize(size));
            }
            SearchResultObservation {
                entry_id: publisher,
                tags,
                responder_addr: responder,
                responder_version: 9,
            }
        };
        let mut seen = HashSet::new();
        assert!(
            admit_note_search_result(&request, response(Some(4096), "WWW.sample"), &mut seen)
                .is_none()
        );
        assert!(
            admit_note_search_result(&request, response(Some(8192), "Wrong claim"), &mut seen)
                .is_none()
        );
        assert!(seen.is_empty());

        let unresolved =
            admit_note_search_result(&request, response(None, "No size"), &mut seen).unwrap();
        assert_eq!(unresolved.reported_size_bytes, None);
        let exact =
            admit_note_search_result(&request, response(Some(4096), "Exact claim"), &mut seen)
                .unwrap();
        assert_eq!(exact.file_hash, request.file_hash);
        assert_eq!(exact.publisher_id, publisher);
        assert_eq!(exact.reported_size_bytes, Some(4096));
        assert_eq!(SocketAddr::V4(exact.reporter_endpoint), responder);
        let mut relayed = response(Some(4096), "Changed text");
        relayed.responder_addr = "192.0.2.11:4665".parse().unwrap();
        assert!(admit_note_search_result(&request, relayed, &mut seen).is_none());
        assert_eq!(seen.len(), 2);

        let unknown_request = NotesSearchRequest {
            file_size: 0,
            ..request
        };
        let alternate = admit_note_search_result(
            &unknown_request,
            response(Some(8192), "Another claim"),
            &mut seen,
        )
        .unwrap();
        assert_eq!(alternate.reported_size_bytes, Some(8192));
    }

    #[test]
    fn source_search_results_keep_requested_file_hash_instead_of_entry_id() {
        let requested_file_hash = Ed2kHash::from_bytes([0x44; 16]);
        let source_identity = Ed2kHash::from_bytes([0x80; 16]);
        let tags = vec![
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0x7F000001)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(42062)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(42072)),
        ];

        let source = map_source_search_result(requested_file_hash, source_identity, tags)
            .expect("source search result");
        assert_eq!(source.file_hash, requested_file_hash);
        assert_eq!(source.source_id, source_identity);
        assert_ne!(source.file_hash, source_identity);
        assert_eq!(source.ip, std::net::Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(source.tcp_port, 42062);
        assert_eq!(source.udp_port, 42072);
    }

    #[tokio::test]
    async fn source_search_forwards_same_endpoint_observations_within_exact_raw_cap() {
        let file_hash = Ed2kHash::from_bytes([0x44; 16]);
        let observation = |source_type, ip, entry| SearchResultObservation {
            entry_id: Ed2kHash::from_bytes([entry; 16]),
            tags: vec![
                Tag::new_short(tag_name::SOURCEIP, TagValue::U32(ip)),
                Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
                Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(4672)),
                Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(source_type)),
            ],
            responder_addr: "192.0.2.10:4665".parse().unwrap(),
            responder_version: 9,
        };
        let unsupported = observation(2, 0xc633642c, 0x51);
        let usable = observation(1, 0xc633642c, 0x52);
        let independent = observation(1, 0xc633642d, 0x53);
        let mut malformed = independent.clone();
        malformed.tags.clear();

        for (first, second) in [(&unsupported, &usable), (&usable, &unsupported)] {
            for cap in [0, 4] {
                let (input, rx) = mpsc::channel(5);
                for observation in [&malformed, first, second, &independent, &usable] {
                    input.try_send(observation.clone()).unwrap();
                }
                drop(input);
                let (output, mut results) = mpsc::channel(5);
                let counts = forward_source_observations(
                    rx,
                    &output,
                    file_hash,
                    cap,
                    &CancellationToken::new(),
                )
                .await;
                drop(output);
                if cap == 0 {
                    assert_eq!(counts, (0, 0));
                    assert!(results.recv().await.is_none());
                    continue;
                }

                assert_eq!(counts, (4, 3));
                for expected in [first, second, &independent] {
                    let forwarded = results.recv().await.unwrap();
                    assert_eq!(forwarded.file_hash, file_hash);
                    assert_eq!(forwarded.source_id, expected.entry_id);
                }
                assert!(results.recv().await.is_none());
            }
        }
    }

    fn restrictive_string_payload(value: &str) -> Vec<u8> {
        let mut payload = vec![0x01];
        payload.extend_from_slice(&(value.len() as u16).to_le_bytes());
        payload.extend_from_slice(value.as_bytes());
        payload
    }
}
