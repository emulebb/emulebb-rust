//! Process-local ownership of outstanding stock AICH recovery requests.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::JobToken;
use parking_lot::Mutex;
use tokio::time::Instant;

use super::aich_demand::{AichRecoveryClaim, REQUEST_LIFETIME};
use super::{
    Ed2kPieceState, Ed2kResumeManifest, Ed2kTransferRuntime, Ed2kTransferState,
    decode_aich_hash_hex,
};

#[derive(Debug)]
pub(super) struct RecoveryRequest {
    pub(super) token: JobToken,
    pub(super) file: Ed2kHash,
    pub(super) size: u64,
    pub(super) master: [u8; 20],
    pub(super) generation: u64,
    pub(super) piece: Ed2kPieceState,
    peer: SocketAddr,
    peer_hash: Option<[u8; 16]>,
    pub(super) deadline: Instant,
    part_revoked: AtomicBool,
}

impl RecoveryRequest {
    pub(super) fn matches_manifest(&self, manifest: &Ed2kResumeManifest) -> bool {
        !self.part_revoked.load(Ordering::Relaxed)
            && self.token == manifest.token
            && self.size == manifest.file_size
            && self.generation == manifest.aich_trust_generation
            && manifest.pieces.get(self.piece.piece_index as usize) == Some(&self.piece)
    }
}

#[derive(Debug, Default)]
pub(super) struct AichRequestRegistry(Mutex<Vec<Weak<RecoveryRequest>>>);

/// Non-cloneable session-owned reservation. Dropping the sole strong reference
/// releases both the peer and the part, including on cancellation or failed send.
#[derive(Debug)]
pub(crate) struct AichRecoveryPermit(
    pub(super) Arc<RecoveryRequest>,
    pub(super) Option<AichRecoveryClaim>,
);

impl AichRecoveryPermit {
    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.0.deadline
    }

    pub(crate) fn master(&self) -> [u8; 20] {
        self.0.master
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.0.deadline
    }

    pub(crate) fn checked_local(&self) {
        if let Some(claim) = &self.1 {
            claim.checked_local();
        }
    }

    pub(crate) fn start_wire(&self) {
        if let Some(claim) = &self.1 {
            claim.start_wire();
        }
    }

    pub(crate) fn matches(
        &self,
        file: Ed2kHash,
        part: Option<u16>,
        master: Option<[u8; 20]>,
    ) -> bool {
        self.0.file == file
            && match (part, master) {
                (Some(part), Some(master)) => {
                    u32::from(part) == self.0.piece.piece_index && master == self.0.master
                }
                (None, None) => true,
                _ => false,
            }
    }
}

impl Ed2kTransferRuntime {
    /// Reserve recovery for the current corrupt bytes and accepted identity.
    /// Other sessions may continue normal block downloading while waiting.
    #[cfg(test)]
    pub(crate) async fn reserve_aich_recovery(
        &self,
        token: JobToken,
        part: u16,
        peer: SocketAddr,
        peer_hash: Option<[u8; 16]>,
    ) -> Result<Option<AichRecoveryPermit>> {
        self.reserve_aich_recovery_inner(token, part, peer, peer_hash, None)
            .await
    }

    pub(crate) async fn reserve_scheduled_aich_recovery(
        &self,
        token: JobToken,
        claim: AichRecoveryClaim,
        peer: SocketAddr,
        peer_hash: Option<[u8; 16]>,
    ) -> Result<Option<AichRecoveryPermit>> {
        self.reserve_aich_recovery_inner(token, claim.part, peer, peer_hash, Some(claim))
            .await
    }

    async fn reserve_aich_recovery_inner(
        &self,
        token: JobToken,
        part: u16,
        peer: SocketAddr,
        peer_hash: Option<[u8; 16]>,
        claim: Option<AichRecoveryClaim>,
    ) -> Result<Option<AichRecoveryPermit>> {
        let _guard = self.lock_manifest(token).await;
        let manifest = self.load_aich_manifest_unlocked(token).await?;
        if let Some(work) = self.aich_recovery_work(token) {
            work.observe_manifest(&manifest);
        }
        let Some(piece) = manifest.pieces.get(usize::from(part)) else {
            return Ok(None);
        };
        let Some(root) = manifest.aich_root.as_deref() else {
            return Ok(None);
        };
        if !piece.ich_corrupted
            || piece.state == Ed2kTransferState::Verified
            || manifest.aich_root_origin.is_none()
            || manifest.file_size
                <= u64::from(part) * super::ED2K_PART_SIZE + super::ED2K_EMBLOCK_SIZE
        {
            return Ok(None);
        }
        let now = Instant::now();
        let master = decode_aich_hash_hex(root)?;
        if claim.as_ref().is_some_and(|claim| {
            claim.master != master
                || claim.generation != manifest.aich_trust_generation
                || claim.deadline <= now
        }) {
            return Ok(None);
        }
        let record = Arc::new(RecoveryRequest {
            token,
            file: manifest.file_hash.parse()?,
            size: manifest.file_size,
            master,
            generation: manifest.aich_trust_generation,
            piece: piece.clone(),
            peer,
            peer_hash,
            deadline: claim
                .as_ref()
                .map_or(now + REQUEST_LIFETIME, |claim| claim.deadline),
            part_revoked: AtomicBool::new(false),
        });
        let mut active = self.aich_requests.0.lock();
        active.retain(|weak| weak.upgrade().is_some_and(|entry| entry.deadline > now));
        for entry in active.iter().filter_map(Weak::upgrade) {
            let same_job = entry.token.job_id == token.job_id;
            let current_part = same_job && entry.matches_manifest(&manifest);
            if same_job && !current_part {
                // WHY: an obsolete snapshot cannot hold the part or regain
                // authority if progress returns to the same shape. The peer
                // slot remains held until its outstanding wire reply retires.
                entry.part_revoked.store(true, Ordering::Relaxed);
            }
            if (current_part && entry.piece.piece_index == u32::from(part))
                || entry.peer == peer
                || (peer_hash.is_some() && peer_hash == entry.peer_hash)
            {
                return Ok(None);
            }
        }
        active.push(Arc::downgrade(&record));
        Ok(Some(AichRecoveryPermit(record, claim)))
    }

    pub(crate) async fn cached_aich_recovery_proof(
        &self,
        permit: &AichRecoveryPermit,
    ) -> Result<Option<Vec<u8>>> {
        let Some(worker) = super::aich_answer_cache::try_work() else {
            return Ok(None);
        };
        let metadata = self.metadata.clone();
        let master = permit.0.master;
        let size = permit.0.size;
        let part = u16::try_from(permit.0.piece.piece_index)?;
        tokio::task::spawn_blocking(move || {
            let _worker = worker;
            super::aich_answer_cache::answer(&metadata, master, size, part)
        })
        .await?
    }
}
