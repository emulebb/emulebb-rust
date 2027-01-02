//! Uploads advance only at dispatch boundaries. There is one reader, one
//! encoded block and one writer, regardless of the peer's request depth.
use std::{collections::VecDeque, time::Instant};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::{
    ed2k_tcp::{Ed2kPeerDispatcher, EncodedUploadPartPacket, codec::build_upload_part_packets},
    ed2k_transfer::{
        ED2K_EMBLOCK_SIZE, Ed2kTransferRuntime, Ed2kUploadPeerIdentity, Ed2kUploadWorkGuard,
        Ed2kVerifiedRangeReader, PeerCreditIdentity,
    },
};

use super::{
    super::upload_queue::ListenerQueuePoll, ListenerQueueDecision, ListenerUploadQueue,
    MAX_UPLOAD_REQUEST_RANGE_BYTES, UploadRequestDiag, emit_upload_payload_accounting,
    emit_upload_request_outcome, wire::send_frame,
};

// Stock 0.72a CreateBlockRequests can refill nine blocks with eighteen
// still pending. aMule RequestPacing.h allows 24 and refills one at a time.
// Budget a packet per range: OP_REQUESTPARTS does not have to fill all
// three slots. Only coordinates queue behind the one active reader.
const MAX_UPLOAD_BATCHES: usize = 27;
const INPUT_BURST: u8 = 4;

pub(in crate::ed2k_tcp) enum PeerInput {
    Socket(Option<crate::ed2k_tcp::peer_dispatcher::PeerCommand>),
    Upload,
}

pub(super) struct UploadRange {
    pub start: u64,
    pub end: u64,
    pub cursor: u64,
}

pub(super) struct UploadBatch {
    pub requested: Ed2kHash,
    pub peer_upload_identity: Ed2kUploadPeerIdentity,
    pub credit_identity: Option<PeerCreditIdentity>,
    pub allow_compression: bool,
    pub ranges: VecDeque<UploadRange>,
    pub diag: UploadRequestDiag,
}

struct ActiveReader {
    work: Ed2kUploadWorkGuard,
    reader: Ed2kVerifiedRangeReader,
    display_name: String,
    complete: bool,
    hits_before: usize,
    misses_before: usize,
    disk_before: u64,
    frames: VecDeque<EncodedUploadPartPacket>,
}

#[derive(Default)]
pub(in crate::ed2k_tcp) struct UploadPayloadQueue {
    batches: VecDeque<UploadBatch>,
    active: Option<Box<ActiveReader>>,
    next_send_at: Option<Instant>,
    input_turns: u8,
}

impl UploadPayloadQueue {
    pub(super) fn full_for(&self, file: Ed2kHash) -> bool {
        self.batches.len() >= MAX_UPLOAD_BATCHES
            && self
                .batches
                .front()
                .is_some_and(|batch| batch.requested == file)
    }

    pub(super) fn contains(&self, file: Ed2kHash, start: u64, end: u64) -> bool {
        self.batches.iter().any(|batch| {
            batch.requested == file
                && batch
                    .ranges
                    .iter()
                    .any(|range| range.start == start && range.end == end)
        })
    }

    pub(super) fn enqueue(&mut self, batch: UploadBatch) {
        if batch.ranges.is_empty() {
            report_batch(&batch, false);
            return;
        }
        if self.batches.len() >= MAX_UPLOAD_BATCHES {
            // The admission path normally rejects a full queue before any
            // ledger work. Keep the bound local to the storage as well.
            report_batch(&batch, true);
            return;
        }
        self.batches.push_back(batch);
    }

    pub(in crate::ed2k_tcp) fn reconcile(&mut self, queue: &ListenerUploadQueue) {
        if self.batches.front().is_some_and(|batch| {
            !queue.has_active_grant() || queue.slot_file_hash() != Some(batch.requested)
        }) {
            self.clear();
        }
    }

    pub(in crate::ed2k_tcp) fn clear(&mut self) {
        while !self.batches.is_empty() {
            self.finish_batch(None);
        }
        self.input_turns = 0;
    }

    fn finish_batch(&mut self, queue: Option<&mut ListenerUploadQueue>) {
        let mut batch = self.batches.pop_front().expect("active upload request");
        self.next_send_at = None;
        let cancelled = queue.is_none();
        if let Some(active) = self.active.take() {
            let reader = active.reader;
            batch.diag.read_cache_hits =
                reader.cache_hit_count().saturating_sub(active.hits_before);
            batch.diag.read_cache_misses = reader
                .cache_miss_count()
                .saturating_sub(active.misses_before);
            batch.diag.read_disk_bytes =
                reader.disk_read_bytes().saturating_sub(active.disk_before);
            emit_upload_payload_accounting(
                &batch.peer_upload_identity,
                &batch.requested,
                active.complete,
                &batch.diag,
            );
            if let Some(queue) = queue {
                queue.store_verified_reader(&batch.requested, reader);
            }
        }
        report_batch(&batch, cancelled);
    }

    /// Race only the cancellation-safe socket prefetch. Once assembly or
    /// writing starts the dispatcher owns the complete frame until it
    /// finishes, or permanently closes that transport.
    pub(in crate::ed2k_tcp) async fn wait_for_input(
        &mut self,
        transport: &mut Ed2kPeerDispatcher,
    ) -> std::io::Result<PeerInput> {
        if self.batches.is_empty() {
            return transport.wait_for_input().await.map(PeerInput::Socket);
        }
        let started = Instant::now();
        let deadline = self.next_send_at.filter(|at| *at > started);
        let work = self.active.as_ref().map(|active| &active.work);
        if work.is_some_and(Ed2kUploadWorkGuard::is_cancelled)
            || (deadline.is_none() && self.input_turns >= INPUT_BURST)
        {
            return Ok(PeerInput::Upload);
        }
        let event = tokio::select! {
            biased;
            input = transport.wait_for_input() => {
                self.input_turns = self.input_turns.saturating_add(1);
                input.map(PeerInput::Socket)
            }
            () = async {
                if let (Some(deadline), Some(work)) = (deadline,work) {
                    let _ = work.while_active(tokio::time::sleep_until(deadline.into())).await;
                }
            } => Ok(PeerInput::Upload),
        };
        if let Some(deadline) = deadline
            && let Some(batch) = self.batches.front_mut()
        {
            let waiting = started
                .elapsed()
                .min(deadline.saturating_duration_since(started));
            batch.diag.throttle_delay_ms = batch
                .diag
                .throttle_delay_ms
                .saturating_add(u64::try_from(waiting.as_millis()).unwrap_or(u64::MAX));
        }
        event
    }

    /// Either prepare one verified block or commit one complete packet. The
    /// caller returns to its normal read loop between each of those actions.
    pub(in crate::ed2k_tcp) async fn advance(
        &mut self,
        runtime: &Ed2kTransferRuntime,
        queue: &mut ListenerUploadQueue,
        transport: &mut Ed2kPeerDispatcher,
    ) -> Result<bool> {
        self.input_turns = 0;
        let Some(batch) = self.batches.front_mut() else {
            return Ok(true);
        };
        if !queue.has_active_grant() || queue.slot_file_hash() != Some(batch.requested) {
            return Ok(false);
        }
        if self.active.is_none() {
            let start = Instant::now();
            // Pipelined coordinates carry no work guard. Only the active
            // batch can defer slot rotation for pending disk/network I/O.
            let Some(work) = queue.begin_work(runtime).await else {
                return Ok(false);
            };
            let Some(admission) = work
                .while_active(queue.take_verified_reader(runtime, &batch.requested))
                .await
            else {
                return Ok(false);
            };
            let Some((shared, reader)) =
                admission.context("failed to admit upload request reader")?
            else {
                batch.diag.note_skip("noVerifiedReader");
                self.finish_batch(Some(queue));
                return Ok(true);
            };
            batch.diag.verified_reader_open_ms = elapsed_ms(start);
            self.active = Some(Box::new(ActiveReader {
                work,
                hits_before: reader.cache_hit_count(),
                misses_before: reader.cache_miss_count(),
                disk_before: reader.disk_read_bytes(),
                reader,
                display_name: shared.display_name,
                complete: shared.verified_complete,
                frames: VecDeque::new(),
            }));
        }
        let active = self.active.as_mut().expect("admitted upload reader");
        if let Some(frame) = active.frames.pop_front() {
            if !send_frame(runtime, transport, batch, &active.work, &frame).await? {
                return Ok(false);
            }
            if frame.logical_bytes != 0 {
                // A standard packet delivers its range directly. A packed
                // stream delivers a whole block only on the final fragment.
                batch.diag.served_bytes =
                    batch.diag.served_bytes.saturating_add(frame.logical_bytes);
                runtime.add_file_all_time_uploaded(&batch.requested, frame.logical_bytes)?;
                if queue.note_payload_sent(runtime, frame.logical_bytes).await
                    != ListenerQueueDecision::Granted
                {
                    return Ok(false);
                }
                let range = batch.ranges.front_mut().expect("current upload range");
                range.cursor += frame.logical_bytes;
                if range.cursor == range.end {
                    let _ = queue
                        .note_range_served(runtime, range.start, range.end)
                        .await;
                    batch.diag.served_ranges += 1;
                    batch.ranges.pop_front();
                }
            }
        } else if !active.prepare_block(runtime, batch).await? {
            return Ok(false);
        }

        if batch.ranges.is_empty() {
            self.finish_batch(Some(queue));
            // Give a waiting peer its normal rotation opportunity even when
            // this peer keeps the request queue permanently nonempty.
            if !self.batches.is_empty() {
                let addr = transport.peer_addr();
                if matches!(
                    queue
                        .poll_on_timeout(runtime, transport, addr, std::time::Duration::ZERO)
                        .await?,
                    ListenerQueuePoll::Close
                ) {
                    return Ok(false);
                }
                self.reconcile(queue);
            }
        } else if !active.frames.is_empty() {
            // The snapshot is advisory. Don't reserve a byte of the next
            // packet while the peer still has an opportunity to cancel it.
            self.next_send_at = runtime.next_upload_send_at().await;
        } else {
            self.next_send_at = None;
        }
        Ok(true)
    }
}

/// Select the next fragment and the current contiguous read-ahead window.
fn next_block(ranges: &VecDeque<UploadRange>) -> (u64, u64, u64) {
    let range = ranges.front().expect("current upload range");
    let start = range.cursor;
    let end = start.saturating_add(ED2K_EMBLOCK_SIZE).min(range.end);
    let contiguous = ranges.get(1).is_some_and(|next| next.start == end);
    let ahead = if end < range.end || contiguous {
        MAX_UPLOAD_REQUEST_RANGE_BYTES
    } else {
        end - start
    };
    (start, end, ahead)
}

impl ActiveReader {
    async fn prepare_block(
        &mut self,
        runtime: &Ed2kTransferRuntime,
        batch: &mut UploadBatch,
    ) -> Result<bool> {
        let (start, end, ahead) = next_block(&batch.ranges);
        let began = Instant::now();
        let Some(read) = self
            .work
            .while_active(runtime.read_verified_range_with_reader(
                &mut self.reader,
                start,
                end,
                ahead,
            ))
            .await
        else {
            return Ok(false);
        };
        batch.diag.payload_read_ms = batch.diag.payload_read_ms.saturating_add(elapsed_ms(began));
        let Some(bytes) = read.context("failed to read verified upload fragment")? else {
            batch.diag.note_skip("unverifiedRange");
            batch.ranges.pop_front();
            return Ok(true);
        };
        if self.work.is_cancelled() {
            return Ok(false);
        }
        runtime
            .note_file_upload_accept(&batch.requested, &self.work)
            .await;
        self.frames = build_upload_part_packets(
            &batch.requested,
            &self.display_name,
            start,
            end,
            &bytes,
            batch.allow_compression,
        )?
        .into();
        Ok(true)
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn report_batch(batch: &UploadBatch, cancelled: bool) {
    let diag = &batch.diag;
    let outcome = if cancelled {
        "cancelled"
    } else if diag.served_bytes == 0 {
        match diag.first_skip_reason {
            Some("duplicateDone") => "duplicateDone",
            Some("duplicateQueued") => "duplicateQueued",
            _ => "noPayload",
        }
    } else if diag.served_bytes >= diag.requested_bytes && diag.skipped_ranges == 0 {
        "served"
    } else {
        "partial"
    };
    emit_upload_request_outcome(&batch.peer_upload_identity, &batch.requested, outcome, diag);
}

#[cfg(test)]
mod read_ahead;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_tcp::listener::session::upload_peer_identity_from_socket;

    #[test]
    fn pipelined_requests_keep_only_bounded_coordinates_and_cancel_together() {
        let mut queue = UploadPayloadQueue::default();
        let requested = Ed2kHash::from_bytes([0xF1; 16]);
        let peer = upload_peer_identity_from_socket("192.0.2.91:4662".parse().unwrap());
        for index in 0..MAX_UPLOAD_BATCHES + 2 {
            assert_eq!(queue.full_for(requested), index >= MAX_UPLOAD_BATCHES);
            let start = index as u64 * ED2K_EMBLOCK_SIZE;
            let end = start + ED2K_EMBLOCK_SIZE;
            queue.enqueue(UploadBatch {
                requested,
                peer_upload_identity: peer.clone(),
                credit_identity: None,
                allow_compression: false,
                ranges: VecDeque::from([UploadRange {
                    start,
                    end,
                    cursor: start,
                }]),
                diag: UploadRequestDiag::from_ranges(&[(start, end)]),
            });
            assert_eq!(
                queue.contains(requested, start, end),
                index < MAX_UPLOAD_BATCHES
            );
        }
        assert!(queue.contains(requested, 0, ED2K_EMBLOCK_SIZE));
        assert!(queue.active.is_none());
        assert_eq!(queue.batches.len(), MAX_UPLOAD_BATCHES);
        queue.clear();
        assert!(!queue.contains(requested, 0, ED2K_EMBLOCK_SIZE));
        assert!(queue.batches.is_empty());
    }
}
