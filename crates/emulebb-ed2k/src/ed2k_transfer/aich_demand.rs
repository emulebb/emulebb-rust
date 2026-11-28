//! Bounded, process-local recovery demand owned by one selected download job.

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use parking_lot::Mutex;
use tokio::{sync::watch, time::Instant};

use super::{
    ED2K_EMBLOCK_SIZE, Ed2kResumeManifest, Ed2kTransferRuntime, Ed2kTransferState,
    decode_aich_hash_hex,
};

pub(super) const REQUEST_LIFETIME: Duration = Duration::from_secs(60);
const RETRY_DELAY: Duration = Duration::from_secs(1);
const RESERVATION_RETRY_DELAY: Duration = Duration::from_secs(5);
const PEER_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_ATTEMPTS: usize = 6;
const MAX_PARTS: usize = 256;
const MAX_SOURCES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AichSourceEvidence {
    pub(crate) endpoint: SocketAddr,
    pub(crate) user_hash: Option<[u8; 16]>,
    pub(crate) high_id: bool,
    pub(crate) busy: bool,
    pub(crate) master: [u8; 20],
    pub(crate) availability: Arc<[bool]>,
    pub(crate) used_parts: Vec<u16>,
}

impl AichSourceEvidence {
    fn supplies(&self, part: u16, master: [u8; 20]) -> bool {
        !self.busy
            && self.master == master
            && self.availability.get(usize::from(part)) == Some(&true)
            && !self.used_parts.contains(&part)
    }
}

#[derive(Debug)]
struct Attempt {
    source: u64,
    endpoint: SocketAddr,
    user_hash: Option<[u8; 16]>,
    until: Instant,
    sent: bool,
}

impl Attempt {
    fn same_peer(&self, peer: &AichSourceEvidence) -> bool {
        self.endpoint == peer.endpoint
            || self
                .user_hash
                .is_some_and(|hash| peer.user_hash == Some(hash))
    }

    fn excludes(&self, source: u64, peer: &AichSourceEvidence, now: Instant) -> bool {
        self.source == source || (self.until > now && self.same_peer(peer))
    }
}

#[derive(Debug)]
struct Demand {
    part: u16,
    attempts: Vec<Attempt>,
    ready_at: Instant,
    active: Option<(u64, Instant)>,
    satisfied: bool,
    checked_local: bool,
}

#[derive(Debug, Default)]
struct WorkState {
    initialized: bool,
    generation: u64,
    published_generation: u64,
    master: Option<[u8; 20]>,
    sources: BTreeMap<u64, AichSourceEvidence>,
    deferred_sources: BTreeMap<u64, Instant>,
    demands: VecDeque<Demand>,
    next_id: u64,
}

#[derive(Debug, Default)]
pub(crate) struct AichRecoveryWork {
    state: Mutex<WorkState>,
    changed: watch::Sender<()>,
}

impl AichRecoveryWork {
    fn wake(&self) {
        self.changed.send_replace(());
    }

    pub(super) fn authority_published(&self, generation: u64) {
        let mut state = self.state.lock();
        if generation > state.published_generation.max(state.generation) {
            state.published_generation = generation;
            drop(state);
            self.wake();
        }
    }

    fn push_part(state: &mut WorkState, part: u16, now: Instant) {
        if state.demands.len() == MAX_PARTS
            && let Some(settled) = state.demands.iter().position(|entry| {
                entry.active.is_none() && (entry.satisfied || entry.attempts.len() == MAX_ATTEMPTS)
            })
        {
            state.demands.remove(settled);
        }
        if state.demands.len() < MAX_PARTS {
            state.demands.push_back(Demand {
                part,
                attempts: Vec::new(),
                ready_at: now,
                active: None,
                satisfied: false,
                checked_local: false,
            });
        } else {
            tracing::debug!(
                part,
                event = "aich_recovery_demand_full",
                "continuing ordinary part download"
            );
        }
    }

    /// Reconstruct unresolved work from durable ICH corruption at admission.
    /// Live requests and cooldowns are deliberately process-local. A persisted
    /// sparse bitmap already describes useful salvage. A proof that recovered
    /// no blocks is indistinguishable from an ordinary missing part on restart.
    pub(crate) fn observe_manifest(&self, manifest: &Ed2kResumeManifest) {
        let mut state = self.state.lock();
        if (state.initialized && manifest.aich_trust_generation <= state.generation)
            || manifest.aich_trust_generation < state.published_generation
        {
            return;
        }
        state.initialized = true;
        state.generation = manifest.aich_trust_generation;
        state.master = manifest
            .aich_root
            .as_deref()
            .filter(|_| manifest.aich_root_origin.is_some())
            .and_then(|root| decode_aich_hash_hex(root).ok());
        state.demands.clear();
        state.deferred_sources.clear();
        let now = Instant::now();
        for piece in &manifest.pieces {
            if piece.ich_corrupted
                && piece.block_bitmap.is_none()
                && piece.state != Ed2kTransferState::Verified
                && manifest
                    .file_size
                    .saturating_sub(u64::from(piece.piece_index) * manifest.piece_size)
                    > ED2K_EMBLOCK_SIZE
                && let Ok(part) = u16::try_from(piece.piece_index)
            {
                Self::push_part(&mut state, part, now);
                if state.demands.len() == MAX_PARTS {
                    break;
                }
            }
        }
        drop(state);
        self.wake();
    }

    pub(super) fn record_failure(&self, manifest: &Ed2kResumeManifest, part: u16) {
        self.observe_manifest(manifest);
        let mut state = self.state.lock();
        if state.generation != manifest.aich_trust_generation
            || manifest
                .file_size
                .saturating_sub(u64::from(part) * manifest.piece_size)
                <= ED2K_EMBLOCK_SIZE
        {
            return;
        }
        let now = Instant::now();
        if let Some(entry) = state.demands.iter_mut().find(|entry| entry.part == part) {
            // A newly failed full-part verification authorizes fresh recovery.
            // Retain peer attempts across failures until the part is verified.
            entry.satisfied = false;
        } else {
            Self::push_part(&mut state, part, now);
        }
        drop(state);
        self.wake();
    }

    pub(super) fn finish_part(&self, part: u16) {
        let mut state = self.state.lock();
        let previous_len = state.demands.len();
        state.demands.retain(|entry| entry.part != part);
        if state.demands.len() != previous_len {
            drop(state);
            self.wake();
        }
    }

    pub(crate) fn open_source(self: &Arc<Self>) -> Option<AichRecoverySource> {
        let mut state = self.state.lock();
        if state.sources.len() >= MAX_SOURCES {
            return None;
        }
        state.next_id = state.next_id.checked_add(1)?;
        Some(AichRecoverySource {
            id: state.next_id,
            work: Arc::clone(self),
            changed: self.changed.subscribe(),
            last_poll: Instant::now(),
        })
    }
}

pub(crate) struct AichRecoverySource {
    id: u64,
    work: Arc<AichRecoveryWork>,
    changed: watch::Receiver<()>,
    last_poll: Instant,
}

impl AichRecoverySource {
    pub(crate) fn observe(
        &mut self,
        manifest: &Ed2kResumeManifest,
        evidence: Option<AichSourceEvidence>,
    ) {
        self.work.observe_manifest(manifest);
        self.last_poll = Instant::now();
        let mut state = self.work.state.lock();
        let changed = if let Some(evidence) = evidence {
            if state.sources.get(&self.id) == Some(&evidence)
                || (!state.sources.contains_key(&self.id) && state.sources.len() >= MAX_SOURCES)
            {
                false
            } else {
                state.sources.insert(self.id, evidence);
                true
            }
        } else {
            state.sources.remove(&self.id).is_some()
        };
        drop(state);
        if changed {
            self.work.wake();
        }
        self.changed.borrow_and_update();
    }

    pub(crate) fn needs_manifest_refresh(&self, generation: u64) -> bool {
        let state = self.work.state.lock();
        generation < state.published_generation.max(state.generation)
    }

    /// A peer whose ordinary blocks are temporarily leased elsewhere can
    /// still answer a recovery request or take over when the lease is released.
    pub(crate) fn has_pending(&self) -> bool {
        let state = self.work.state.lock();
        let (Some(master), Some(own)) = (state.master, state.sources.get(&self.id)) else {
            return false;
        };
        if state.generation < state.published_generation {
            return false;
        }
        state.demands.iter().any(|entry| {
            !entry.satisfied
                && entry.attempts.len() < MAX_ATTEMPTS
                && own.supplies(entry.part, master)
                && !entry
                    .attempts
                    .iter()
                    .any(|attempt| attempt.source == self.id)
        })
    }

    pub(crate) fn claim(&self) -> Option<AichRecoveryClaim> {
        let mut state = self.work.state.lock();
        if state.generation < state.published_generation {
            return None;
        }
        let master = state.master?;
        let now = Instant::now();
        let own = state.sources.get(&self.id)?;
        let active = state.demands.iter().filter_map(|entry| {
            let (_, deadline) = entry.active?;
            if deadline <= now {
                return None;
            }
            entry.attempts.last()
        });
        let mut busy_endpoints = HashSet::new();
        let mut busy_hashes = HashSet::new();
        for attempt in active {
            busy_endpoints.insert(attempt.endpoint);
            busy_hashes.extend(attempt.user_hash);
        }
        let available = |id, peer: &AichSourceEvidence| {
            state
                .deferred_sources
                .get(&id)
                .is_none_or(|until| *until <= now)
                && !busy_endpoints.contains(&peer.endpoint)
                && peer
                    .user_hash
                    .is_none_or(|hash| !busy_hashes.contains(&hash))
        };
        if !available(self.id, own) {
            return None;
        }
        let position = state.demands.iter().position(|entry| {
            !entry.satisfied
                && entry.attempts.len() < MAX_ATTEMPTS
                && entry.active.is_none_or(|(_, deadline)| deadline <= now)
                && entry.ready_at <= now
                && own.supplies(entry.part, master)
                && !entry
                    .attempts
                    .iter()
                    .any(|attempt| attempt.excludes(self.id, own, now))
                && !state.sources.iter().any(|(&id, peer)| {
                    let preferable = (peer.high_id, std::cmp::Reverse(id))
                        > (own.high_id, std::cmp::Reverse(self.id));
                    preferable
                        && peer.supplies(entry.part, master)
                        && available(id, peer)
                        && !entry
                            .attempts
                            .iter()
                            .any(|attempt| attempt.excludes(id, peer, now))
                })
        })?;
        let (endpoint, user_hash) = (own.endpoint, own.user_hash);
        let id = state.next_id.checked_add(1)?;
        state.next_id = id;
        let generation = state.generation;
        let mut entry = state.demands.remove(position)?;
        let part = entry.part;
        let check_local = !entry.checked_local;
        let deadline = now + REQUEST_LIFETIME;
        entry.attempts.push(Attempt {
            source: self.id,
            endpoint,
            user_hash,
            until: deadline + PEER_COOLDOWN,
            sent: false,
        });
        entry.active = Some((id, deadline));
        tracing::debug!(
            part,
            ?endpoint,
            attempt = entry.attempts.len(),
            pending_parts = state.demands.len() + 1,
            event = "aich_recovery_attempt"
        );
        state.demands.push_back(entry);
        drop(state);
        self.work.wake();
        Some(AichRecoveryClaim {
            part,
            generation,
            master,
            deadline,
            id,
            check_local,
            work: Arc::clone(&self.work),
        })
    }

    pub(crate) async fn wait(&mut self, own_deadline: Option<Instant>) {
        let next = {
            let state = self.work.state.lock();
            state
                .demands
                .iter()
                .filter(|entry| !entry.satisfied && entry.attempts.len() < MAX_ATTEMPTS)
                .flat_map(|entry| {
                    entry
                        .attempts
                        .iter()
                        .map(|attempt| attempt.until)
                        .chain([entry.ready_at])
                        .chain(entry.active.map(|(_, deadline)| deadline))
                })
                .chain(state.deferred_sources.values().copied())
                .filter(|deadline| *deadline > self.last_poll)
                .chain(own_deadline)
                .min()
        };
        if let Some(deadline) = next {
            tokio::select! {
                _ = self.changed.changed() => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        } else {
            let _ = self.changed.changed().await;
        }
    }
}

impl Ed2kTransferRuntime {
    pub(super) fn aich_recovery_work(
        &self,
        token: emulebb_metadata::JobToken,
    ) -> Option<Arc<AichRecoveryWork>> {
        let sessions = self.active_job_session(token)?;
        sessions
            .get(&token.job_id)
            .map(|session| Arc::clone(&session.aich_recovery))
    }

    pub(crate) fn open_aich_recovery_source(
        &self,
        manifest: &Ed2kResumeManifest,
    ) -> Option<AichRecoverySource> {
        let work = self.aich_recovery_work(manifest.token)?;
        work.observe_manifest(manifest);
        work.open_source()
    }
}

impl Drop for AichRecoverySource {
    fn drop(&mut self) {
        let mut state = self.work.state.lock();
        state.deferred_sources.remove(&self.id);
        if state.sources.remove(&self.id).is_some() {
            drop(state);
            self.work.wake();
        }
    }
}

#[derive(Debug)]
pub(crate) struct AichRecoveryClaim {
    pub(crate) part: u16,
    pub(crate) generation: u64,
    pub(crate) master: [u8; 20],
    pub(super) deadline: Instant,
    pub(crate) check_local: bool,
    id: u64,
    work: Arc<AichRecoveryWork>,
}

impl AichRecoveryClaim {
    fn update(&self, update: impl FnOnce(&mut Demand)) {
        let mut state = self.work.state.lock();
        if state.generation == self.generation
            && let Some(entry) = state
                .demands
                .iter_mut()
                .find(|entry| entry.part == self.part)
            && entry.active.is_some_and(|(id, _)| id == self.id)
        {
            update(entry);
        }
    }

    pub(super) fn checked_local(&self) {
        self.update(|entry| entry.checked_local = true);
    }

    pub(super) fn start_wire(&self) {
        self.update(|entry| entry.attempts.last_mut().expect("active attempt").sent = true);
    }

    pub(super) fn satisfied(&self) {
        self.update(|entry| entry.satisfied = true);
    }
}

impl Drop for AichRecoveryClaim {
    fn drop(&mut self) {
        let mut state = self.work.state.lock();
        if state.generation == self.generation
            && let Some(entry) = state
                .demands
                .iter_mut()
                .find(|entry| entry.part == self.part)
            && entry.active.is_some_and(|(id, _)| id == self.id)
        {
            entry.active = None;
            let now = Instant::now();
            entry.ready_at = now + RETRY_DELAY;
            let attempt = entry.attempts.last_mut().expect("active attempt");
            if attempt.sent {
                attempt.until = now + PEER_COOLDOWN;
                if !entry.satisfied && entry.attempts.len() == MAX_ATTEMPTS {
                    tracing::debug!(
                        part = self.part,
                        event = "aich_recovery_attempts_exhausted",
                        "continuing ordinary part download"
                    );
                }
            } else {
                let source = attempt.source;
                entry.attempts.pop();
                if !entry.satisfied && state.sources.contains_key(&source) {
                    state
                        .deferred_sources
                        .insert(source, now + RESERVATION_RETRY_DELAY);
                }
            }
            drop(state);
            self.work.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_transfer::{ED2K_PART_SIZE, Ed2kAichRootOrigin, test_support};

    fn corrupt_manifest() -> Ed2kResumeManifest {
        let (_profile, job) = test_support::admit_unallocated_job(
            emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
            "recovery.bin".into(),
            2 * ED2K_PART_SIZE,
        );
        let mut manifest = Ed2kResumeManifest::new(&job);
        manifest.aich_root = Some(hex::encode([2; 20]));
        manifest.aich_root_origin = Some(Ed2kAichRootOrigin::OperatorLink);
        manifest.aich_trust_generation = 1;
        for part in &mut manifest.pieces {
            part.ich_corrupted = true;
        }
        manifest
    }

    fn source(
        port: u16,
        user_hash: [u8; 16],
        high_id: bool,
        parts: [bool; 2],
    ) -> AichSourceEvidence {
        AichSourceEvidence {
            endpoint: ([127, 0, 0, 1], port).into(),
            user_hash: Some(user_hash),
            high_id,
            busy: false,
            master: [2; 20],
            availability: parts.into(),
            used_parts: vec![],
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_waits_then_wakes_the_second_source_and_respects_peer_cooldown() {
        let work = Arc::new(AichRecoveryWork::default());
        let mut manifest = corrupt_manifest();
        manifest.pieces[1].ich_corrupted = false;
        let mut low = work.open_source().unwrap();
        let mut high = work.open_source().unwrap();
        let mut duplicate = work.open_source().unwrap();
        let duplicate_evidence = source(3, [1; 16], true, [true, false]);
        high.observe(&manifest, Some(source(1, [1; 16], true, [true, false])));
        duplicate.observe(&manifest, Some(duplicate_evidence.clone()));
        low.observe(&manifest, Some(source(2, [2; 16], false, [true, false])));
        assert!(low.claim().is_none());
        let first = high.claim().unwrap();
        assert_eq!(first.part, 0);
        assert!(first.check_local);
        assert!(duplicate.claim().is_none());
        first.start_wire();
        first.checked_local();
        drop(first);
        duplicate.observe(&manifest, Some(duplicate_evidence));
        assert!(duplicate.claim().is_none());
        assert!(low.claim().is_none());

        tokio::time::advance(RETRY_DELAY).await;
        assert!(duplicate.claim().is_none());
        let alternate = low.claim().unwrap();
        assert_eq!(alternate.part, 0);
        assert!(!alternate.check_local);
        alternate.satisfied();
        drop(alternate);
        tokio::time::advance(PEER_COOLDOWN).await;
        assert!(duplicate.claim().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn separate_parts_can_be_claimed_and_a_late_claim_cannot_clear_the_retry() {
        let work = Arc::new(AichRecoveryWork::default());
        let manifest = corrupt_manifest();
        let mut first = work.open_source().unwrap();
        let mut second = work.open_source().unwrap();
        let mut alternate = work.open_source().unwrap();
        first.observe(&manifest, Some(source(1, [1; 16], true, [true, true])));
        second.observe(&manifest, Some(source(2, [2; 16], true, [true, true])));
        alternate.observe(&manifest, Some(source(3, [3; 16], false, [true, false])));
        let part_zero = first.claim().unwrap();
        let part_one = second.claim().unwrap();
        assert_eq!((part_zero.part, part_one.part), (0, 1));
        assert!(alternate.claim().is_none());
        part_zero.start_wire();
        part_one.start_wire();
        tokio::time::advance(REQUEST_LIFETIME).await;
        // Source one may still hold the old request locally. Source two
        // has no copy of part zero available on this stream for this test.
        second.observe(&manifest, Some(source(2, [2; 16], true, [false, true])));
        let retry = alternate.claim().unwrap();
        part_zero.satisfied();
        drop(part_zero);
        assert_eq!(retry.part, 0);
        assert!(
            !work
                .state
                .lock()
                .demands
                .iter()
                .find(|entry| entry.part == 0)
                .unwrap()
                .satisfied
        );
        retry.satisfied();
        drop(retry);
        drop(part_one);
    }

    #[tokio::test(start_paused = true)]
    async fn an_elapsed_retry_deadline_still_wakes_an_idle_actor() {
        let work = Arc::new(AichRecoveryWork::default());
        let manifest = corrupt_manifest();
        let mut first = work.open_source().unwrap();
        let mut alternate = work.open_source().unwrap();
        first.observe(&manifest, Some(source(1, [1; 16], true, [true, false])));
        let claim = first.claim().unwrap();
        claim.start_wire();
        drop(claim);
        let evidence = source(2, [2; 16], true, [true, false]);
        alternate.observe(&manifest, Some(evidence));
        assert!(alternate.claim().is_none());
        tokio::time::advance(RETRY_DELAY).await;
        let wake_deadline = Instant::now() + Duration::from_millis(10);
        tokio::time::timeout_at(wake_deadline, alternate.wait(None))
            .await
            .unwrap();
        assert_eq!(alternate.claim().unwrap().part, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unsent_reservation_does_not_exhaust_the_only_source() {
        let work = Arc::new(AichRecoveryWork::default());
        let manifest = corrupt_manifest();
        let mut first = work.open_source().unwrap();
        first.observe(&manifest, Some(source(1, [1; 16], true, [true, false])));
        let provisional = first.claim().unwrap();
        provisional.checked_local();
        drop(provisional);
        assert!(first.claim().is_none());
        tokio::time::advance(RESERVATION_RETRY_DELAY).await;
        let claim = first.claim().unwrap();
        assert!(!claim.check_local);
        assert_eq!(claim.part, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_authority_change_wakes_an_alternate_while_the_prior_peer_waits() {
        let work = Arc::new(AichRecoveryWork::default());
        let mut manifest = corrupt_manifest();
        let mut first = work.open_source().unwrap();
        let mut alternate = work.open_source().unwrap();
        let mut evidence = source(1, [1; 16], true, [true, false]);
        first.observe(&manifest, Some(evidence.clone()));
        let stale = first.claim().unwrap();
        stale.start_wire();
        evidence.busy = true;
        first.observe(&manifest, Some(evidence));
        let alternate_evidence = source(2, [2; 16], false, [true, false]);
        alternate.observe(&manifest, Some(alternate_evidence.clone()));
        work.authority_published(2);
        alternate.wait(None).await;
        assert!(alternate.needs_manifest_refresh(manifest.aich_trust_generation));
        assert!(alternate.claim().is_none());
        manifest.aich_trust_generation = 2;
        alternate.observe(&manifest, Some(alternate_evidence));
        let current = alternate.claim().unwrap();
        assert_eq!((current.part, current.generation), (0, 2));
        stale.satisfied();
        drop(stale);
        assert!(
            work.state
                .lock()
                .demands
                .iter()
                .any(|entry| entry.part == 0 && !entry.satisfied)
        );
    }
}
