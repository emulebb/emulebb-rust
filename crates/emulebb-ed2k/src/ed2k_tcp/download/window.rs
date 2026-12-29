use std::{net::SocketAddr, time::Duration};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_transfer::{
    DownloadBlockSelection, DownloadPiecePreference, ED2K_PART_SIZE, Ed2kDownloadBlockLease,
    Ed2kRarePartOpportunity, Ed2kResumeManifest, Ed2kTransferRuntime, expected_piece_length,
};

use super::super::{
    Ed2kTransport, OP_CANCELTRANSFER, OP_EDONKEYPROT, codec::request_parts_require_i64,
    dump_ed2k_tcp_download_meta, encode_packet, encode_request_parts_batch,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ed2k_tcp) struct ActiveDownloadPiece {
    pub(in crate::ed2k_tcp) piece_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::ed2k_tcp) struct PendingPartRequest {
    pub(in crate::ed2k_tcp) piece_index: u32,
    pub(in crate::ed2k_tcp) start: u64,
    pub(in crate::ed2k_tcp) end: u64,
    pub(in crate::ed2k_tcp) queued: bool,
    pub(in crate::ed2k_tcp) received_end: u64,
    pub(in crate::ed2k_tcp) response_bytes: Vec<u8>,
    /// Received file-data bytes, independent of the logical response range.
    pub(in crate::ed2k_tcp) buffered_credit_bytes: u64,
    pub(in crate::ed2k_tcp) awaiting_compressed_end: bool,
    pub(in crate::ed2k_tcp) lease: Option<Ed2kDownloadBlockLease>,
}

impl PendingPartRequest {
    pub(in crate::ed2k_tcp) fn new(piece_index: u32, start: u64, end: u64) -> Self {
        Self {
            piece_index,
            start,
            end,
            queued: false,
            received_end: start,
            response_bytes: Vec::new(),
            buffered_credit_bytes: 0,
            awaiting_compressed_end: false,
            lease: None,
        }
    }

    pub(in crate::ed2k_tcp) fn from_lease(lease: Ed2kDownloadBlockLease) -> Self {
        Self {
            piece_index: lease.piece_index(),
            start: lease.start(),
            end: lease.end(),
            queued: false,
            received_end: lease.start(),
            response_bytes: Vec::new(),
            buffered_credit_bytes: 0,
            awaiting_compressed_end: false,
            lease: Some(lease),
        }
    }

    pub(in crate::ed2k_tcp) fn matches_uncompressed_fragment(&self, start: u64, end: u64) -> bool {
        self.queued && self.received_end == start && end >= start && end <= self.end
    }

    pub(in crate::ed2k_tcp) fn buffer_response_bytes(
        &mut self,
        start: u64,
        end: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let data_len = u64::try_from(bytes.len()).context("response block exceeds u64 length")?;
        let expected_end = start.saturating_add(data_len);
        if start != self.received_end || end != expected_end || end > self.end {
            anyhow::bail!(
                "unexpected response range {start}..{end} for pending block {}..{} received_end={}",
                self.start,
                self.end,
                self.received_end
            );
        }
        self.response_bytes.extend_from_slice(bytes);
        self.received_end = end;
        if let Some(lease) = &self.lease {
            lease.note_payload(data_len);
        }
        Ok(())
    }

    pub(in crate::ed2k_tcp) fn is_ready(&self) -> bool {
        self.received_end == self.end && !self.awaiting_compressed_end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ed2k_tcp) struct DownloadWindowLimits {
    pub(in crate::ed2k_tcp) max_pending_blocks: usize,
    pub(in crate::ed2k_tcp) min_pending_blocks: usize,
}

pub(in crate::ed2k_tcp) struct DownloadRequestWindowState<'a> {
    pub(in crate::ed2k_tcp) transfer_runtime: &'a Ed2kTransferRuntime,
    pub(in crate::ed2k_tcp) redundant_peer: &'a tokio_util::sync::CancellationToken,
    pub(in crate::ed2k_tcp) file_hash: &'a Ed2kHash,
    pub(in crate::ed2k_tcp) file_hash_hex: &'a str,
    pub(in crate::ed2k_tcp) manifest: &'a Ed2kResumeManifest,
    pub(in crate::ed2k_tcp) active_piece_request: &'a mut Option<ActiveDownloadPiece>,
    pub(in crate::ed2k_tcp) pending_part_requests: &'a mut Vec<PendingPartRequest>,
    /// Connected peer's advertised per-part availability (OP_FILESTATUS), if
    /// learned. Gates part picking so we only claim parts the peer holds.
    pub(in crate::ed2k_tcp) peer_part_bitmap: Option<&'a [bool]>,
    pub(in crate::ed2k_tcp) peer_user_hash: Option<[u8; 16]>,
    pub(in crate::ed2k_tcp) peer_supports_large_files: bool,
    pub(in crate::ed2k_tcp) rare_opportunity: &'a mut Option<Ed2kRarePartOpportunity>,
    pub(in crate::ed2k_tcp) upload_accepted_at: tokio::time::Instant,
    pub(in crate::ed2k_tcp) completed_block_count: usize,
    pub(in crate::ed2k_tcp) session_payload_down: u64,
    pub(in crate::ed2k_tcp) part_response_grace: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ed2k_tcp) enum DownloadRequestWindowOutcome {
    Yielded,
    RequestSent(tokio::time::Instant),
    Contended,
    NoClaimablePart,
    Idle,
}

pub(in crate::ed2k_tcp) async fn pump_download_request_window(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    state: DownloadRequestWindowState<'_>,
) -> Result<DownloadRequestWindowOutcome> {
    let DownloadRequestWindowState {
        transfer_runtime,
        redundant_peer,
        file_hash,
        file_hash_hex,
        manifest,
        active_piece_request,
        pending_part_requests,
        peer_part_bitmap,
        peer_user_hash,
        peer_supports_large_files,
        rare_opportunity,
        upload_accepted_at,
        completed_block_count,
        session_payload_down,
        part_response_grace,
    } = state;
    if transfer_runtime.download_yield_requested(manifest.token) || redundant_peer.is_cancelled() {
        return Ok(DownloadRequestWindowOutcome::Yielded);
    }
    let window = select_download_window_limits(
        manifest,
        completed_block_count,
        session_payload_down,
        upload_accepted_at,
    );
    let mut empty = DownloadRequestWindowOutcome::NoClaimablePart;
    if pending_part_requests.len() < window.min_pending_blocks {
        while pending_part_requests.len() < window.max_pending_blocks {
            let elapsed = upload_accepted_at.elapsed().as_secs_f64().max(0.001);
            let peer_rate = (session_payload_down as f64 / elapsed).min(f64::from(u32::MAX)) as u32;
            let selection = transfer_runtime
                .lease_next_download_block(
                    manifest.token,
                    peer_addr,
                    peer_part_bitmap,
                    rare_opportunity
                        .take()
                        .filter(|opportunity| Some(opportunity.user_hash) == peer_user_hash)
                        .map(DownloadPiecePreference::PreparedRare)
                        .or_else(|| {
                            active_piece_request
                                .as_ref()
                                .map(|piece| DownloadPiecePreference::Active(piece.piece_index))
                        }),
                    peer_rate,
                    redundant_peer,
                )
                .await?;
            let lease = match selection {
                DownloadBlockSelection::Leased(lease) => lease,
                DownloadBlockSelection::Contended | DownloadBlockSelection::Unavailable => {
                    if matches!(selection, DownloadBlockSelection::Contended) {
                        empty = DownloadRequestWindowOutcome::Contended;
                    }
                    *active_piece_request = None;
                    break;
                }
            };
            *active_piece_request = Some(ActiveDownloadPiece {
                piece_index: lease.piece_index(),
            });
            pending_part_requests.push(PendingPartRequest::from_lease(lease));
        }
    }

    if transfer_runtime.download_yield_requested(manifest.token) || redundant_peer.is_cancelled() {
        return Ok(DownloadRequestWindowOutcome::Yielded);
    }
    let mut request_indices = Vec::with_capacity(3);
    let mut requested_ranges = Vec::with_capacity(3);
    for (index, request) in pending_part_requests.iter().enumerate() {
        if request.queued {
            continue;
        }
        request_indices.push(index);
        requested_ranges.push((request.start, request.end));
        if request_indices.len() >= 3 {
            break;
        }
    }
    if requested_ranges.is_empty() {
        if pending_part_requests.is_empty() && active_piece_request.is_none() {
            return Ok(empty);
        }
        return Ok(DownloadRequestWindowOutcome::Idle);
    }

    if !peer_supports_large_files && request_parts_require_i64(&requested_ranges) {
        // WHY: stock cancels the whole slot (DS_ERROR), even for a mixed batch.
        // Drop this session's leases before waiting on the cancel write so other
        // sources can immediately claim its gaps, including unsent reserves.
        pending_part_requests.clear();
        *active_piece_request = None;
        let cancel = encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]);
        transport
            .write_all_diagnostic(
                "native_download",
                peer_addr,
                "cancel_unsupported_large_offsets",
                &cancel,
            )
            .await
            .with_context(|| format!("failed to send OP_CANCELTRANSFER to {peer_addr}"))?;
        anyhow::bail!("peer {peer_addr} did not negotiate OP_REQUESTPARTS_I64 for {file_hash_hex}");
    }
    let request_parts = encode_request_parts_batch(file_hash, &requested_ranges)?;
    transport
        .write_all_diagnostic(
            "native_download",
            peer_addr,
            "request_parts",
            &request_parts,
        )
        .await
        .with_context(|| format!("failed to send OP_REQUESTPARTS to {peer_addr}"))?;
    for index in request_indices {
        pending_part_requests[index].queued = true;
    }
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "request_window", || {
        format!(
            "file_hash={file_hash_hex} queued={} total_pending={} max_pending={} min_pending={}",
            requested_ranges.len(),
            pending_part_requests.len(),
            window.max_pending_blocks,
            window.min_pending_blocks
        )
    });
    Ok(DownloadRequestWindowOutcome::RequestSent(
        tokio::time::Instant::now() + part_response_grace,
    ))
}

#[must_use]
pub(in crate::ed2k_tcp) fn select_download_window_limits(
    manifest: &Ed2kResumeManifest,
    completed_block_count: usize,
    session_payload_down: u64,
    upload_accepted_at: tokio::time::Instant,
) -> DownloadWindowLimits {
    if completed_block_count == 0 || session_payload_down == 0 {
        return DownloadWindowLimits {
            max_pending_blocks: 1,
            min_pending_blocks: 1,
        };
    }

    let remaining_bytes = remaining_unverified_bytes(manifest);
    let elapsed_secs = upload_accepted_at.elapsed().as_secs_f64().max(0.001);
    let download_rate = session_payload_down as f64 / elapsed_secs;

    let (max_pending_blocks, block_delta) = if remaining_bytes <= ED2K_PART_SIZE * 4 {
        if completed_block_count < 2 || download_rate < 600.0 || session_payload_down < 40 * 1024 {
            (1usize, 0usize)
        } else if download_rate < 1200.0 {
            (2usize, 0usize)
        } else {
            (3usize, 1usize)
        }
    } else if completed_block_count >= 3 && download_rate > 75.0 * 1024.0 {
        // Mirror master DownloadRequestSeams::SelectDownloadBlockRequestReserve:
        // the pending-block reserve scales with the measured download rate in
        // four tiers (6 / 9 / 12 / 18 at 75K / 150K / 512K / 1M B/s).
        if download_rate >= 1024.0 * 1024.0 {
            (18usize, 6usize)
        } else if download_rate >= 512.0 * 1024.0 {
            (12usize, 4usize)
        } else if download_rate > 150.0 * 1024.0 {
            (9usize, 3usize)
        } else {
            (6usize, 2usize)
        }
    } else {
        (3usize, 1usize)
    };

    DownloadWindowLimits {
        max_pending_blocks,
        min_pending_blocks: max_pending_blocks.saturating_sub(block_delta).max(1),
    }
}

#[must_use]
fn remaining_unverified_bytes(manifest: &Ed2kResumeManifest) -> u64 {
    manifest
        .pieces
        .iter()
        .map(|piece| {
            let piece_len = expected_piece_length(
                manifest.file_size,
                manifest.piece_size,
                u64::from(piece.piece_index),
            );
            piece_len.saturating_sub(piece.bytes_written)
        })
        .sum()
}

/// Pick the next ED2K download read wait so queue and part-response grace
/// windows are enforced even when the caller configured a much larger session
/// timeout.
#[must_use]
pub(in crate::ed2k_tcp) fn next_download_read_timeout(
    now: tokio::time::Instant,
    base_timeout: Duration,
    fallback_poll_delay: Option<Duration>,
    queued_until: Option<tokio::time::Instant>,
    part_response_deadline: Option<tokio::time::Instant>,
) -> Duration {
    let mut read_timeout =
        fallback_poll_delay.map_or(base_timeout, |delay| base_timeout.min(delay));
    if let Some(deadline) = queued_until {
        read_timeout = read_timeout.min(deadline.saturating_duration_since(now));
    }
    if let Some(deadline) = part_response_deadline {
        read_timeout = read_timeout.min(deadline.saturating_duration_since(now));
    }
    read_timeout
}
