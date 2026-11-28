//! Solicit AICH/ICH block recovery for parts that fail MD4 verification.
//!
//! When a downloaded part fails its MD4 re-check, eMule does not discard the
//! whole part: `CPartFile::HashSinglePart` failure drives
//! `CPartFile::RequestAICHRecovery`, which asks a source that supports AICH and
//! holds the part for the part's recovery data (`CUpDownClient::SendAICHRequest`
//! -> OP_AICHREQUEST). The inbound OP_AICHANSWER then drives block-level salvage
//! so only the corrupt 180 KB blocks are re-downloaded.
//!
//! This module emits the OP_AICHREQUEST leg from the active download session.

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_transfer::{
    AichRecoveryPermit, AichRecoverySource, AichSourceEvidence, Ed2kResumeManifest,
    Ed2kTransferRuntime, ResidentManifest,
};

use super::super::{Ed2kTransport, encode_aich_recovery_request};

/// Stock answers carry no request ID. Retain a bounded receipt history on the
/// physical stream across A4AF file switches. A fresh stream starts empty.
#[derive(Debug, Default)]
pub(in crate::ed2k_tcp) struct AichRequestHistory(Vec<RecoveryReceipt>);

#[derive(Debug)]
struct RecoveryReceipt {
    file: Ed2kHash,
    part: u16,
    received_proof: bool,
}

impl AichRequestHistory {
    #[cfg(test)]
    fn may_send(&self, file: Ed2kHash, part: u16) -> bool {
        self.0.len() < 256
            && !self
                .0
                .iter()
                .any(|receipt| (receipt.file, receipt.part) == (file, part))
    }

    pub(in crate::ed2k_tcp) fn unambiguous_failure(&self, file: Ed2kHash) -> bool {
        self.0
            .iter()
            .filter(|receipt| receipt.file == file && !receipt.received_proof)
            .count()
            == 1
    }

    fn sent(&mut self, file: Ed2kHash, part: u16) {
        self.0.push(RecoveryReceipt {
            file,
            part,
            received_proof: false,
        });
    }

    pub(in crate::ed2k_tcp) fn accepted_proof(&mut self, file: Ed2kHash, part: u16) {
        if let Some(receipt) = self
            .0
            .iter_mut()
            .find(|receipt| (receipt.file, receipt.part) == (file, part))
        {
            receipt.received_proof = true;
        }
    }
}

pub(in crate::ed2k_tcp) struct AichRecoveryRequestState<'a> {
    pub(in crate::ed2k_tcp) inflight: &'a mut Option<AichRecoveryPermit>,
    pub(in crate::ed2k_tcp) runtime: &'a Ed2kTransferRuntime,
}

pub(in crate::ed2k_tcp) async fn pump_aich_recovery_requests(
    transport: &mut Ed2kTransport,
    source: &mut AichRecoverySource,
    evidence: Option<AichSourceEvidence>,
    file_hash: &Ed2kHash,
    manifest: &Ed2kResumeManifest,
    state: AichRecoveryRequestState<'_>,
) -> Result<Option<ResidentManifest>> {
    if state
        .inflight
        .as_ref()
        .is_some_and(AichRecoveryPermit::expired)
    {
        *state.inflight = None;
    }

    let busy = state.inflight.is_some();
    let history = &transport.aich_request_history.0;
    let evidence = evidence
        .filter(|_| history.len() < 256)
        .map(|mut evidence| {
            evidence.busy = busy;
            evidence.used_parts = history
                .iter()
                .filter(|entry| entry.file == *file_hash)
                .map(|entry| entry.part)
                .collect();
            evidence
        });
    source.observe(manifest, evidence.clone());
    if state.inflight.is_some() {
        return Ok(None);
    }
    let Some(evidence) = evidence else {
        return Ok(None);
    };
    let Some(claim) = source.claim() else {
        return Ok(None);
    };
    let part = claim.part;
    let check_local = claim.check_local;
    let peer = evidence.endpoint;
    let Some(permit) = state
        .runtime
        .reserve_scheduled_aich_recovery(manifest.token, claim, peer, evidence.user_hash)
        .await?
    else {
        return Ok(None);
    };

    // Check locally verified recovery metadata before sending an external
    // request. The normal salvage path still validates the proof and snapshot.
    if check_local {
        permit.checked_local();
        match state.runtime.cached_aich_recovery_proof(&permit).await {
            Ok(Some(proof)) => {
                match state.runtime.salvage_requested_part(permit, &proof).await {
                    Ok(Some(_)) => return state.runtime.manifest(manifest.token).await.map(Some),
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "local AICH recovery proof rejected"),
                }
                return Ok(None);
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "AICH recovery cache unavailable"),
        }
    }

    permit.start_wire();
    let request = encode_aich_recovery_request(file_hash, part, permit.master());
    tokio::time::timeout_at(
        permit.deadline(),
        transport.write_all_diagnostic("native_download", peer, "aich_recovery_request", &request),
    )
    .await
    .with_context(|| format!("timed out sending OP_AICHREQUEST to {peer}"))?
    .with_context(|| format!("failed to send OP_AICHREQUEST to {peer}"))?;
    transport.aich_request_history.sent(*file_hash, part);
    *state.inflight = Some(permit);
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_history_keeps_duplicate_and_bare_answers_correlated_across_file_switches() {
        let first = Ed2kHash([1; 16]);
        let second = Ed2kHash([2; 16]);
        let mut history = AichRequestHistory::default();
        history.sent(first, 1);
        history.sent(second, 1);
        assert!(history.unambiguous_failure(first));
        assert!(!history.may_send(first, 1));
        assert!(history.may_send(first, 2));
        history.sent(first, 2);
        assert!(!history.unambiguous_failure(first));
        assert!(history.unambiguous_failure(second));
        history.accepted_proof(first, 1);
        assert!(history.unambiguous_failure(first));
    }
}
