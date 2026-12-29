//! Process-local download block reservations.
//!
//! The resume manifest records durable bytes only. Network ownership lives in
//! this registry so a crash, cancellation, or failed teardown cannot strand a
//! durable network claim. Multiple peers may reserve distinct eMule
//! blocks from the same part.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::Result;
use emulebb_metadata::JobToken;
use tokio_util::sync::CancellationToken;

use super::{Ed2kTransferRuntime, Ed2kTransferState};

type BlockKey = (u32, u64, u64);

pub(crate) const ED2K_RARE_PART_EVIDENCE_MAX_AGE: Duration = Duration::from_secs(30);

/// Unique missing data part evidenced by a particular prepared socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kRarePartOpportunity {
    pub(super) prepared_token: JobToken,
    pub(super) peer: SocketAddr,
    pub(crate) user_hash: [u8; 16],
    pub(super) part_index: u32,
    pub(super) observed_at: Instant,
}

pub(crate) enum DownloadPiecePreference {
    Active(u32),
    PreparedRare(Ed2kRarePartOpportunity),
}

#[derive(Debug, Clone)]
struct BlockLeaseOwner {
    lease_id: u64,
    peer_addr: SocketAddr,
    leased_at: Instant,
    transferred_bytes: u64,
    peer_rate_bytes_per_sec: u32,
    completed_elsewhere: CancellationToken,
}

const LATE_FILE_PERMILLE: u64 = 900;
const ENDGAME_FILE_PERMILLE: u64 = 999;
const ENDGAME_RATE_WINDOW: Duration = Duration::from_secs(30);
const ENDGAME_STEAL_WAIT: Duration = Duration::from_secs(15);
const ENDGAME_FASTER_MULTIPLIER: u64 = 5;
const ENDGAME_STEAL_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct LeaseRegistryState {
    files: HashMap<JobToken, HashMap<BlockKey, Vec<BlockLeaseOwner>>>,
    last_steal: HashMap<JobToken, Instant>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct DownloadBlockLeaseRegistry(Arc<StdMutex<LeaseRegistryState>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EndgamePolicy {
    late: bool,
    endgame: bool,
}

#[derive(Debug, Clone, Copy)]
struct LeaseRequest<'a> {
    peer_addr: SocketAddr,
    peer_rate_bytes_per_sec: u32,
    policy: EndgamePolicy,
    allow_takeover: bool,
    completed_elsewhere: &'a CancellationToken,
}

fn endgame_policy(file_size: u64, present_bytes: u64, aggregate_rate: u64) -> EndgamePolicy {
    if file_size == 0 {
        return EndgamePolicy {
            late: true,
            endgame: true,
        };
    }
    let present = present_bytes.min(file_size);
    let remaining = file_size - present;
    let permille = u128::from(present) * 1_000 / u128::from(file_size);
    let rate_window_bytes = aggregate_rate.saturating_mul(ENDGAME_RATE_WINDOW.as_secs());
    EndgamePolicy {
        late: permille >= u128::from(LATE_FILE_PERMILLE),
        endgame: permille >= u128::from(ENDGAME_FILE_PERMILLE)
            || (aggregate_rate > 0 && remaining <= rate_window_bytes),
    }
}

pub(super) fn download_is_in_endgame(
    file_size: u64,
    present_bytes: u64,
    aggregate_rate: u64,
) -> bool {
    endgame_policy(file_size, present_bytes, aggregate_rate).endgame
}

fn may_steal_lease(
    policy: EndgamePolicy,
    owner: &BlockLeaseOwner,
    requester: SocketAddr,
    requester_rate: u32,
    now: Instant,
    last_steal: Option<Instant>,
) -> bool {
    policy.late
        && policy.endgame
        && owner.peer_addr != requester
        && owner.transferred_bytes == 0
        && now.duration_since(owner.leased_at) >= ENDGAME_STEAL_WAIT
        && owner.peer_rate_bytes_per_sec > 0
        && u64::from(requester_rate)
            >= u64::from(owner.peer_rate_bytes_per_sec).saturating_mul(ENDGAME_FASTER_MULTIPLIER)
        && last_steal.is_none_or(|last| now.duration_since(last) >= ENDGAME_STEAL_COOLDOWN)
}

#[derive(Debug)]
pub(crate) enum DownloadBlockSelection {
    Leased(Ed2kDownloadBlockLease),
    /// This peer can fill a missing range currently reserved by another request.
    Contended,
    Unavailable,
}

impl DownloadBlockSelection {
    pub(crate) fn into_lease(self) -> Option<Ed2kDownloadBlockLease> {
        match self {
            Self::Leased(lease) => Some(lease),
            Self::Contended | Self::Unavailable => None,
        }
    }
}

/// One live reservation for an absolute eMule block range.
///
/// Clones share one token. The reservation is removed when the final clone is
/// dropped, including when an async download task is cancelled.
#[derive(Debug, Clone)]
pub(crate) struct Ed2kDownloadBlockLease {
    token: Arc<BlockLeaseToken>,
}

#[derive(Debug)]
struct BlockLeaseToken {
    registry: DownloadBlockLeaseRegistry,
    job: JobToken,
    piece_index: u32,
    start: u64,
    end: u64,
    lease_id: u64,
}

impl Drop for BlockLeaseToken {
    fn drop(&mut self) {
        let mut registry = self.registry.0.lock().unwrap();
        let remove_file = if let Some(file) = registry.files.get_mut(&self.job) {
            let key = (self.piece_index, self.start, self.end);
            if let Some(owners) = file.get_mut(&key) {
                owners.retain(|owner| owner.lease_id != self.lease_id);
                if owners.is_empty() {
                    file.remove(&key);
                }
            }
            file.is_empty()
        } else {
            false
        };
        if remove_file {
            registry.files.remove(&self.job);
        }
    }
}

impl PartialEq for Ed2kDownloadBlockLease {
    fn eq(&self, other: &Self) -> bool {
        self.token.lease_id == other.token.lease_id
            && self.token.job == other.token.job
            && self.token.start == other.token.start
            && self.token.end == other.token.end
    }
}

impl Eq for Ed2kDownloadBlockLease {}

impl Ed2kDownloadBlockLease {
    /// Captured execution owner; consumers must reject a lease from another
    /// job or generation before admitting any returned payload bytes.
    pub(crate) fn job_token(&self) -> JobToken {
        self.token.job
    }

    #[must_use]
    pub(crate) fn piece_index(&self) -> u32 {
        self.token.piece_index
    }

    #[must_use]
    pub(crate) fn start(&self) -> u64 {
        self.token.start
    }

    #[must_use]
    pub(crate) fn end(&self) -> u64 {
        self.token.end
    }

    /// Mark useful payload against this lease. Endgame stealing is restricted
    /// to reservations which have not delivered a byte.
    pub(crate) fn note_payload(&self, bytes: u64) {
        let mut registry = self.token.registry.0.lock().unwrap();
        let key = (self.token.piece_index, self.token.start, self.token.end);
        let Some(owner) = registry
            .files
            .get_mut(&self.token.job)
            .and_then(|file| file.get_mut(&key))
            .and_then(|owners| {
                owners
                    .iter_mut()
                    .find(|owner| owner.lease_id == self.token.lease_id)
            })
        else {
            return;
        };
        if owner.lease_id == self.token.lease_id {
            owner.transferred_bytes = owner.transferred_bytes.saturating_add(bytes);
        }
    }
}

impl Ed2kTransferRuntime {
    /// Publish verified-part completion to other live owners of its ranges.
    /// The registry contains only live leases, including the original owner of
    /// an endgame takeover; no state is retained for download history.
    pub(crate) fn retire_redundant_piece_leases(
        &self,
        job: JobToken,
        piece_index: u32,
        winner: SocketAddr,
    ) {
        let registry = self.download_block_leases.0.lock().unwrap();
        if let Some(file) = registry.files.get(&job) {
            for ((piece, _, _), owners) in file {
                if *piece == piece_index {
                    for owner in owners {
                        if owner.peer_addr != winner {
                            owner.completed_elsewhere.cancel();
                        }
                    }
                }
            }
        }
    }

    /// Only live block ownership proves acquisition. A queued source's bitmap
    /// alone must not protect a stalled execution indefinitely.
    pub(super) fn acquiring_rare_block(&self, job: JobToken, frequencies: &[u32]) -> bool {
        self.download_block_leases
            .0
            .lock()
            .unwrap()
            .files
            .get(&job)
            .is_some_and(|leases| {
                leases
                    .keys()
                    .any(|(piece, _, _)| frequencies.get(*piece as usize) == Some(&1))
            })
    }

    /// Reserve the next missing, currently-unleased eMule block for a peer.
    /// An active piece keeps productive work together among equally scarce
    /// parts; it cannot bypass an observed rarer opportunity.
    pub(crate) async fn lease_next_download_block(
        &self,
        job: JobToken,
        peer_addr: SocketAddr,
        peer_bitmap: Option<&[bool]>,
        preference: Option<DownloadPiecePreference>,
        peer_rate_bytes_per_sec: u32,
        completed_elsewhere: &CancellationToken,
    ) -> Result<DownloadBlockSelection> {
        let _guard = self.lock_manifest(job).await;
        if self.download_yield_requested(job) || completed_elsewhere.is_cancelled() {
            return Ok(DownloadBlockSelection::Unavailable);
        }
        let manifest = self.load_manifest_unlocked(job).await?;
        let policy = endgame_policy(
            manifest.file_size,
            manifest.durable_present_bytes(),
            self.download_speed_bytes_per_sec(job),
        );
        let part_total = manifest.pieces.len();
        let frequencies =
            self.available_sources_per_part(job, u32::try_from(part_total).unwrap_or(u32::MAX));
        let preferred_piece = match preference {
            Some(DownloadPiecePreference::PreparedRare(opportunity)) => {
                // WHY: admission advances preparation by one generation. A
                // later execution cannot inherit this socket's exact proof.
                let index = opportunity.part_index as usize;
                if opportunity.prepared_token.job_id == job.job_id
                    && opportunity.prepared_token.generation.checked_add(1) == Some(job.generation)
                    && opportunity.peer == peer_addr
                    && opportunity.observed_at.elapsed() <= ED2K_RARE_PART_EVIDENCE_MAX_AGE
                    && peer_bitmap.and_then(|bits| bits.get(index)) == Some(&true)
                    && frequencies.get(index).is_some_and(|count| *count <= 1)
                    && let Some(lease) = self
                        .try_lease_block_in_piece(
                            &manifest,
                            job,
                            opportunity.part_index,
                            LeaseRequest {
                                peer_addr,
                                peer_rate_bytes_per_sec,
                                policy,
                                allow_takeover: false,
                                completed_elsewhere,
                            },
                        )
                        .into_lease()
                {
                    return Ok(DownloadBlockSelection::Leased(lease));
                }
                None
            }
            Some(DownloadPiecePreference::Active(index)) => Some(index),
            None => None,
        };
        let eligible = peer_bitmap.map_or_else(
            || vec![true; part_total],
            |bitmap| {
                (0..part_total)
                    .map(|index| bitmap.get(index).copied().unwrap_or(false))
                    .collect()
            },
        );
        // Exhaust ordinary gaps before considering a measured takeover. Only
        // the final pass decides whether a useful gap is still reserved.
        let mut empty = DownloadBlockSelection::Unavailable;
        for (allow_takeover, mut eligible) in [(false, eligible.clone()), (true, eligible)] {
            while let Some(piece_index) = super::download_pick::pick_next_missing_part(
                &manifest.pieces,
                manifest.file_size,
                manifest.piece_size,
                Some(&eligible),
                &frequencies,
                preferred_piece,
            ) {
                match self.try_lease_block_in_piece(
                    &manifest,
                    job,
                    piece_index,
                    LeaseRequest {
                        peer_addr,
                        peer_rate_bytes_per_sec,
                        policy,
                        allow_takeover,
                        completed_elsewhere,
                    },
                ) {
                    selection @ DownloadBlockSelection::Leased(_) => return Ok(selection),
                    DownloadBlockSelection::Contended if allow_takeover => {
                        empty = DownloadBlockSelection::Contended;
                    }
                    DownloadBlockSelection::Contended | DownloadBlockSelection::Unavailable => {}
                }
                let Some(slot) = eligible.get_mut(piece_index as usize) else {
                    break;
                };
                *slot = false;
            }
        }
        Ok(empty)
    }

    fn try_lease_block_in_piece(
        &self,
        manifest: &super::Ed2kResumeManifest,
        job: JobToken,
        piece_index: u32,
        request: LeaseRequest<'_>,
    ) -> DownloadBlockSelection {
        let Some(piece) = manifest
            .pieces
            .iter()
            .find(|piece| piece.piece_index == piece_index)
        else {
            return DownloadBlockSelection::Unavailable;
        };
        if piece.state == Ed2kTransferState::Verified {
            return DownloadBlockSelection::Unavailable;
        }
        let piece_start = u64::from(piece_index) * manifest.piece_size;
        let piece_end = (piece_start + manifest.piece_size).min(manifest.file_size);
        let part_len = piece_end.saturating_sub(piece_start);
        let bitmap = piece.resolve_block_bitmap(part_len);
        let mut registry = self.download_block_leases.0.lock().unwrap();
        let now = Instant::now();
        registry
            .last_steal
            .retain(|_, last| now.duration_since(*last) < ENDGAME_STEAL_COOLDOWN);
        let token = job;
        let last_steal = registry.last_steal.get(&token).copied();
        let file = registry.files.entry(token).or_default();
        let mut empty = DownloadBlockSelection::Unavailable;
        for block_index in 0..bitmap.block_count() {
            if bitmap.is_present(block_index) {
                continue;
            }
            let (relative_start, relative_end) = bitmap.block_range(block_index);
            // A checkpoint may retain a sub-block contiguous prefix even
            // though the persisted block bitmap only marks whole blocks.
            // Resume at that exact byte rather than re-requesting and
            // re-accounting the already durable prefix.
            let relative_start = relative_start.max(piece.bytes_written.min(relative_end));
            if relative_start >= relative_end {
                continue;
            }
            let start = piece_start + relative_start;
            let end = piece_start + relative_end;
            let key = (piece_index, start, end);
            if file.contains_key(&key) {
                empty = DownloadBlockSelection::Contended;
                continue;
            }
            let lease_id = self
                .next_download_block_lease_id
                .fetch_add(1, Ordering::Relaxed);
            file.insert(
                key,
                vec![BlockLeaseOwner {
                    lease_id,
                    peer_addr: request.peer_addr,
                    leased_at: now,
                    transferred_bytes: 0,
                    peer_rate_bytes_per_sec: request.peer_rate_bytes_per_sec,
                    completed_elsewhere: request.completed_elsewhere.clone(),
                }],
            );
            return DownloadBlockSelection::Leased(Ed2kDownloadBlockLease {
                token: Arc::new(BlockLeaseToken {
                    registry: self.download_block_leases.clone(),
                    job,
                    piece_index,
                    start,
                    end,
                    lease_id,
                }),
            });
        }

        // MFC-style endgame takeover: once only leased gaps remain, a measured
        // peer at least five times faster may duplicate a request that has
        // produced no payload for 15 seconds. One takeover per file per minute
        // prevents fast-peer churn; an old token cannot release the new owner.
        if !request.allow_takeover {
            return empty;
        }
        let candidate = file.iter().find_map(|(&key, owners)| {
            let owner = owners.last()?;
            (key.0 == piece_index
                && may_steal_lease(
                    request.policy,
                    owner,
                    request.peer_addr,
                    request.peer_rate_bytes_per_sec,
                    now,
                    last_steal,
                ))
            .then_some((key, owner.clone()))
        });
        if let Some((key @ (piece_index, start, end), previous)) = candidate {
            let lease_id = self
                .next_download_block_lease_id
                .fetch_add(1, Ordering::Relaxed);
            // WHY: replacing the original owner loses the only way to wake it
            // when the replacement wins. Keep every live token until its exact
            // drop; current ownership is the last surviving reservation.
            file.get_mut(&key)
                .expect("takeover candidate exists")
                .push(BlockLeaseOwner {
                    lease_id,
                    peer_addr: request.peer_addr,
                    leased_at: now,
                    transferred_bytes: 0,
                    peer_rate_bytes_per_sec: request.peer_rate_bytes_per_sec,
                    completed_elsewhere: request.completed_elsewhere.clone(),
                });
            registry.last_steal.insert(token, now);
            tracing::debug!(
                job_id = %token.job_id,
                generation = token.generation,
                piece_index,
                start,
                end,
                old_peer = %previous.peer_addr,
                new_peer = %request.peer_addr,
                old_rate = previous.peer_rate_bytes_per_sec,
                new_rate = request.peer_rate_bytes_per_sec,
                "endgame block lease taken over by faster peer"
            );
            return DownloadBlockSelection::Leased(Ed2kDownloadBlockLease {
                token: Arc::new(BlockLeaseToken {
                    registry: self.download_block_leases.clone(),
                    job: token,
                    piece_index,
                    start,
                    end,
                    lease_id,
                }),
            });
        }
        empty
    }

    /// Parts with at least one live block reservation, used by transfer details.
    #[must_use]
    pub fn requested_download_parts(&self, job: JobToken) -> HashSet<u32> {
        self.download_block_leases
            .0
            .lock()
            .unwrap()
            .files
            .get(&job)
            .map(|file| file.keys().map(|(piece, _, _)| *piece).collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn active_download_block_lease_count(&self, job: JobToken) -> usize {
        self.download_block_leases
            .0
            .lock()
            .unwrap()
            .files
            .get(&job)
            .map_or(0, HashMap::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn final_gap_distinguishes_contention_from_a_useless_bitmap_and_allows_recovery() {
        use super::super::{ED2K_PART_SIZE, test_support::admit_download_job};
        use md4::{Digest, Md4};

        let root = crate::paths::unique_test_dir("block-lease-final-gap");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let prefix = 4 * ED2K_PART_SIZE;
        let mut hashes = vec![<[u8; 16]>::from(Md4::digest(vec![0; ED2K_PART_SIZE as usize])); 4];
        hashes.push(Md4::digest([42]).into());
        let hash =
            emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(hashes.as_flattened()).into());
        let job = admit_download_job(&runtime, hash, "final.bin".into(), prefix + 1);
        runtime.ensure_job(&job).await.unwrap();
        runtime.store_md4_hashset(job.token, hashes).await.unwrap();
        runtime.seed_sparse_prefix(job.token, prefix).await;

        let owner = "192.0.2.1:4662".parse().unwrap();
        let other = "192.0.2.2:4662".parse().unwrap();
        let final_part = [false, false, false, false, true];
        let request = async |peer, bitmap: [bool; 5], rate| {
            runtime
                .lease_next_download_block(
                    job.token,
                    peer,
                    Some(&bitmap),
                    None,
                    rate,
                    &CancellationToken::new(),
                )
                .await
                .unwrap()
        };
        let first = request(owner, final_part, 1).await.into_lease().unwrap();
        assert_eq!((first.start(), first.end()), (prefix, prefix + 1));
        assert!(matches!(
            request(other, final_part, 5).await,
            DownloadBlockSelection::Contended
        ));
        assert!(matches!(
            request(other, [true, true, true, true, false], 5).await,
            DownloadBlockSelection::Unavailable
        ));
        assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
        assert_eq!(
            runtime
                .manifest(job.token)
                .await
                .unwrap()
                .durable_present_bytes(),
            prefix
        );

        drop(first);
        let next = request(other, final_part, 1).await.into_lease().unwrap();
        assert_eq!((next.start(), next.end()), (prefix, prefix + 1));
        // An eligible takeover must still win over the contention result.
        {
            let mut state = runtime.download_block_leases.0.lock().unwrap();
            let owners = state
                .files
                .get_mut(&job.token)
                .unwrap()
                .get_mut(&(4, prefix, prefix + 1))
                .unwrap();
            owners[0].leased_at = Instant::now() - ENDGAME_STEAL_WAIT;
        }
        let takeover = request(owner, final_part, 5).await.into_lease().unwrap();
        assert_eq!((takeover.start(), takeover.end()), (prefix, prefix + 1));
        assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
        drop(next);
        assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
        drop(takeover);
        assert_eq!(runtime.active_download_block_lease_count(job.token), 0);
    }

    #[tokio::test]
    async fn verified_part_notifies_both_takeover_roles_and_exact_drops_keep_survivors() {
        for replacement_wins in [false, true] {
            let root = crate::paths::unique_test_dir("block-lease-verified-retirement");
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            let job = super::super::test_support::admit_download_job(
                &runtime,
                emulebb_kad_proto::Ed2kHash::from_bytes([0x64; 16]),
                "Sample.bin".into(),
                1024,
            );
            let manifest = runtime.ensure_job(&job).await.unwrap();
            let original_peer = "127.0.0.1:4662".parse().unwrap();
            let replacement_peer = "127.0.0.2:4662".parse().unwrap();
            let original_signal = CancellationToken::new();
            let replacement_signal = CancellationToken::new();
            let original = runtime
                .lease_next_download_block(
                    job.token,
                    original_peer,
                    None,
                    None,
                    1,
                    &original_signal,
                )
                .await
                .unwrap()
                .into_lease()
                .unwrap();
            {
                let mut state = runtime.download_block_leases.0.lock().unwrap();
                let owners = state
                    .files
                    .get_mut(&job.token)
                    .unwrap()
                    .get_mut(&(0, 0, 1024))
                    .unwrap();
                owners[0].leased_at = Instant::now() - ENDGAME_STEAL_WAIT;
            }
            let replacement = runtime
                .try_lease_block_in_piece(
                    &manifest,
                    job.token,
                    0,
                    LeaseRequest {
                        peer_addr: replacement_peer,
                        peer_rate_bytes_per_sec: 5,
                        policy: EndgamePolicy {
                            late: true,
                            endgame: true,
                        },
                        allow_takeover: true,
                        completed_elsewhere: &replacement_signal,
                    },
                )
                .into_lease()
                .unwrap();
            assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
            let winner = if replacement_wins {
                replacement_peer
            } else {
                original_peer
            };
            let stale = JobToken {
                generation: job.token.generation + 1,
                ..job.token
            };
            runtime.retire_redundant_piece_leases(stale, 0, winner);
            runtime.retire_redundant_piece_leases(job.token, 1, winner);
            assert!(!original_signal.is_cancelled());
            assert!(!replacement_signal.is_cancelled());
            runtime.retire_redundant_piece_leases(job.token, 0, winner);
            assert_eq!(original_signal.is_cancelled(), replacement_wins);
            assert_eq!(replacement_signal.is_cancelled(), !replacement_wins);
            // The latest lease may disappear first; the original remains a
            // live reservation until its own final clone drops.
            drop(replacement);
            assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
            let clone = original.clone();
            drop(original);
            assert_eq!(runtime.active_download_block_lease_count(job.token), 1);
            drop(clone);
            assert_eq!(runtime.active_download_block_lease_count(job.token), 0);
        }
    }

    #[tokio::test]
    async fn anonymous_source_can_supply_a_block_without_a_rare_reporter_reservation() {
        let root = crate::paths::unique_test_dir("anonymous-source-block-lease");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let size = super::super::ED2K_PART_SIZE * 2;
        let job = super::super::test_support::admit_download_job(
            &runtime,
            emulebb_kad_proto::Ed2kHash::from_bytes([0x63; 16]),
            "Sample.bin".into(),
            size,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let peer = "192.0.2.1:4662".parse().unwrap();
        let parts = Arc::new(vec![false, true]);
        assert!(
            runtime
                .download_live_source_rare_opportunity(
                    job.token,
                    size,
                    peer,
                    [0; 16],
                    Arc::clone(&parts),
                    Instant::now(),
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(runtime.note_download_source_part_bitmap(
            job.token,
            peer,
            Some([0; 16]),
            None,
            parts.as_ref().clone(),
        ));
        let lease = runtime
            .lease_next_download_block(
                job.token,
                peer,
                Some(parts.as_ref()),
                None,
                0,
                &CancellationToken::new(),
            )
            .await
            .unwrap()
            .into_lease()
            .unwrap();
        assert_eq!(lease.piece_index(), 1);
    }

    #[tokio::test]
    async fn block_reservations_apply_scarcity_before_preferred_part_affinity() {
        let root = crate::paths::unique_test_dir("block-lease-scarcity-order");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = super::super::test_support::admit_download_job(
            &runtime,
            emulebb_kad_proto::Ed2kHash::from_bytes([0x63; 16]),
            "Sample.bin".into(),
            super::super::ED2K_PART_SIZE * 3,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let peer = "127.0.0.1:4662".parse().unwrap();
        let other = "127.0.0.2:4662".parse().unwrap();
        assert!(runtime.note_download_source_part_bitmap(
            job.token,
            peer,
            Some([1; 16]),
            None,
            vec![true; 3]
        ));
        assert!(runtime.note_download_source_part_bitmap(
            job.token,
            other,
            Some([2; 16]),
            None,
            vec![true, false, true]
        ));
        let lease = runtime
            .lease_next_download_block(
                job.token,
                peer,
                Some(&[true; 3]),
                Some(DownloadPiecePreference::Active(0)),
                0,
                &CancellationToken::new(),
            )
            .await
            .unwrap()
            .into_lease()
            .unwrap();
        assert_eq!(lease.piece_index(), 1);
        assert_eq!(lease.start(), super::super::ED2K_PART_SIZE);
        drop(lease);
        assert!(runtime.note_download_source_part_bitmap(
            job.token,
            other,
            Some([2; 16]),
            None,
            vec![false; 3]
        ));
        let lease = runtime
            .lease_next_download_block(
                job.token,
                peer,
                Some(&[true; 3]),
                Some(DownloadPiecePreference::Active(2)),
                0,
                &CancellationToken::new(),
            )
            .await
            .unwrap()
            .into_lease()
            .unwrap();
        assert_eq!(lease.piece_index(), 2);
        drop(lease);
        assert_eq!(runtime.active_download_block_lease_count(job.token), 0);
    }

    #[tokio::test]
    async fn prepared_rare_part_gets_first_lease_on_its_immediate_successor() {
        let root = crate::paths::unique_test_dir("prepared-rare-part-lease");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let size = super::super::ED2K_PART_SIZE * 3;
        let hash = emulebb_kad_proto::Ed2kHash::from_bytes([0x64; 16]);
        let preparation = super::super::test_support::admit_download_job(
            &runtime,
            hash,
            "Prepared.bin".into(),
            size,
        );
        let peer = "192.0.2.1:4662".parse().unwrap();
        let other = "192.0.2.2:4662".parse::<SocketAddr>().unwrap();
        let observed_at = Instant::now();
        runtime
            .remember_source_availability(
                preparation.token,
                super::super::Ed2kSourceHint {
                    ip: other.ip().to_string(),
                    tcp_port: other.port(),
                    user_hash: Some(hex::encode([2; 16])),
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                },
                size,
                vec![true, false, false],
                observed_at,
            )
            .await
            .unwrap();
        let bitmap = [true, true, false];
        let opportunity = runtime
            .download_live_source_rare_opportunity(
                preparation.token,
                size,
                peer,
                [1; 16],
                Arc::new(bitmap.to_vec()),
                observed_at,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(opportunity.part_index, 1);
        let selected = runtime
            .begin_download_job_execution(preparation.token, None)
            .await
            .unwrap();
        let job = selected.as_ref().unwrap().token;
        let execution = super::super::new_transfer_job(job, hash, "Prepared.bin".into(), size);
        drop(selected);
        drop(runtime.ensure_job(&execution).await.unwrap());

        let signal = CancellationToken::new();
        for (evidence, advertised, expected) in [
            (Some(opportunity), bitmap, 1),
            (None, bitmap, 0),
            (Some(opportunity), [true, false, false], 0),
            (
                Some(Ed2kRarePartOpportunity {
                    observed_at: observed_at - Duration::from_secs(31),
                    ..opportunity
                }),
                bitmap,
                0,
            ),
            (
                Some(Ed2kRarePartOpportunity {
                    prepared_token: job,
                    ..opportunity
                }),
                bitmap,
                0,
            ),
            (
                Some(Ed2kRarePartOpportunity {
                    peer: other,
                    ..opportunity
                }),
                bitmap,
                0,
            ),
        ] {
            let lease = runtime
                .lease_next_download_block(
                    job,
                    peer,
                    Some(&advertised),
                    evidence.map(DownloadPiecePreference::PreparedRare),
                    0,
                    &signal,
                )
                .await
                .unwrap()
                .into_lease()
                .unwrap();
            assert_eq!(lease.piece_index(), expected);
        }
        assert_eq!(runtime.active_download_block_lease_count(job), 0);
    }

    fn owner(now: Instant, age: Duration, rate: u32, transferred_bytes: u64) -> BlockLeaseOwner {
        BlockLeaseOwner {
            lease_id: 1,
            peer_addr: "127.0.0.1:4662".parse().unwrap(),
            leased_at: now - age,
            transferred_bytes,
            peer_rate_bytes_per_sec: rate,
            completed_elsewhere: CancellationToken::new(),
        }
    }

    #[test]
    fn stale_job_lease_drop_and_payload_do_not_touch_new_generation_or_job() {
        let registry = DownloadBlockLeaseRegistry::default();
        let tokens = [
            JobToken {
                job_id: emulebb_metadata::JobId::new(1).unwrap(),
                generation: 1,
            },
            JobToken {
                job_id: emulebb_metadata::JobId::new(1).unwrap(),
                generation: 2,
            },
            JobToken {
                job_id: emulebb_metadata::JobId::new(2).unwrap(),
                generation: 1,
            },
        ];
        let key = (0, 0, 1);
        let mut leases = Vec::new();
        for job in tokens {
            registry
                .0
                .lock()
                .unwrap()
                .files
                .entry(job)
                .or_default()
                .insert(key, vec![owner(Instant::now(), Duration::ZERO, 1, 0)]);
            leases.push(Ed2kDownloadBlockLease {
                token: Arc::new(BlockLeaseToken {
                    registry: registry.clone(),
                    job,
                    piece_index: 0,
                    start: 0,
                    end: 1,
                    lease_id: 1,
                }),
            });
        }
        // Equal range and lease sequence cannot alias a different execution.
        assert_ne!(leases[0], leases[1]);
        assert_ne!(leases[0], leases[2]);
        leases[0].note_payload(99);
        drop(leases.remove(0));
        let state = registry.0.lock().unwrap();
        assert!(!state.files.contains_key(&tokens[0]));
        for token in &tokens[1..] {
            assert_eq!(state.files[token][&key][0].transferred_bytes, 0);
        }
        drop(state);
        drop(leases);
        assert!(registry.0.lock().unwrap().files.is_empty());
    }

    #[test]
    fn endgame_uses_fixed_or_thirty_second_rate_threshold() {
        assert!(!endgame_policy(1_000_000, 899_999, 0).late);
        assert!(endgame_policy(1_000_000, 900_000, 0).late);
        assert!(!endgame_policy(1_000_000, 998_999, 0).endgame);
        assert!(endgame_policy(1_000_000, 999_000, 0).endgame);
        assert!(endgame_policy(1_000_000, 970_000, 1_000).endgame);
        assert!(!endgame_policy(1_000_000, 969_999, 1_000).endgame);
    }

    #[test]
    fn takeover_requires_endgame_wait_five_x_zero_progress_and_cooldown() {
        let now = Instant::now();
        let requester = "127.0.0.2:4662".parse().unwrap();
        let policy = EndgamePolicy {
            late: true,
            endgame: true,
        };
        let ready = owner(now, ENDGAME_STEAL_WAIT, 100, 0);
        assert!(may_steal_lease(policy, &ready, requester, 500, now, None));
        assert!(!may_steal_lease(
            policy,
            &owner(now, ENDGAME_STEAL_WAIT - Duration::from_millis(1), 100, 0),
            requester,
            500,
            now,
            None
        ));
        assert!(!may_steal_lease(
            policy,
            &owner(now, ENDGAME_STEAL_WAIT, 100, 1),
            requester,
            500,
            now,
            None
        ));
        assert!(!may_steal_lease(policy, &ready, requester, 499, now, None));
        assert!(!may_steal_lease(
            policy,
            &ready,
            requester,
            500,
            now,
            Some(now - ENDGAME_STEAL_COOLDOWN + Duration::from_millis(1))
        ));
    }
}
