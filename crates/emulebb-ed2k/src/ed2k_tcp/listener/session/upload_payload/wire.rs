//! One transport writer commits one complete ED2K packet per turn.
use super::pump::UploadBatch;
use crate::{
    ed2k_tcp::{
        Ed2kPeerDispatcher, EncodedUploadPartPacket, transport::Ed2kTcpDiagnosticFrameWriter,
    },
    ed2k_transfer::{Ed2kTransferRuntime, Ed2kUploadWorkGuard, PeerCreditIdentity},
};
use anyhow::{Context, Result};

/// A local ban, disconnect or shutdown can end a write between chunks.
/// Record the exact prefix accepted by TCP even when the future is dropped.
struct FrameProgress<'a, 'socket, 'frame> {
    writer: &'a mut Ed2kTcpDiagnosticFrameWriter<'socket, 'frame>,
    runtime: &'a Ed2kTransferRuntime,
    work: &'a Ed2kUploadWorkGuard,
    credit: Option<PeerCreditIdentity>,
    noted: usize,
}

impl FrameProgress<'_, '_, '_> {
    fn observe(&mut self) {
        let total = self.writer.wire_bytes_written();
        if total > self.noted {
            self.work.note_wire_progress((total - self.noted) as u64);
            self.noted = total;
        }
    }

    fn settle(&mut self) -> Result<()> {
        self.observe();
        if let Some(identity) = self.credit.take() {
            self.runtime
                .add_peer_credit_delta(identity, self.noted as u64, 0)?;
        }
        Ok(())
    }
}

impl Drop for FrameProgress<'_, '_, '_> {
    fn drop(&mut self) {
        if let Err(error) = self.settle() {
            tracing::warn!(%error, "failed to record interrupted upload credit");
        }
    }
}

pub(super) async fn send_frame(
    runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kPeerDispatcher,
    batch: &mut UploadBatch,
    work: &Ed2kUploadWorkGuard,
    frame: &EncodedUploadPartPacket,
) -> Result<bool> {
    let peer_addr = transport.peer_addr();
    let chunk_len = runtime
        .upload_payload_send_chunk_len(frame.packet.len())
        .await;
    let mut writer =
        transport.diagnostic_frame_writer("listener", peer_addr, frame.phase, &frame.packet);
    {
        let mut progress = FrameProgress {
            writer: &mut writer,
            runtime,
            work,
            credit: batch.credit_identity,
            noted: 0,
        };
        for chunk in frame.packet.chunks(chunk_len) {
            let Some(reservation) = work
                .while_active(runtime.reserve_upload_payload_budget(chunk.len() as u64))
                .await
            else {
                return Ok(false);
            };
            if !reservation.delay.is_zero() {
                if work
                    .while_active(tokio::time::sleep(reservation.delay))
                    .await
                    .is_none()
                {
                    return Ok(false);
                }
                batch.diag.throttle_delay_ms = batch.diag.throttle_delay_ms.saturating_add(
                    u64::try_from(reservation.delay.as_millis()).unwrap_or(u64::MAX),
                );
            }
            let write = work.while_active(progress.writer.write_chunk(chunk)).await;
            progress.observe();
            let Some(write) = write else { return Ok(false) };
            write.with_context(|| format!("failed to send ED2K upload payload to {peer_addr}"))?;
        }
        progress.settle()?;
    }
    writer
        .finish()
        .with_context(|| format!("failed to finish ED2K upload payload to {peer_addr}"))?;
    batch.diag.payload_packets += 1;
    batch.diag.sent_payload_bytes = batch
        .diag
        .sent_payload_bytes
        .saturating_add(frame.packet.len() as u64);
    Ok(true)
}
