//! Synchronous ownership of selected job attempts, independent of task handles.
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const MAX_VERIFICATIONS: usize = 2;
const MAX_STORAGE_WAITS: usize = 256;
const STORAGE_RETRY_DELAY: Duration = Duration::from_secs(5);
const STORAGE_OBSERVATION_LIFETIME: Duration = Duration::from_secs(30);
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Active,
    Preparation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionDenied {
    Duplicate,
    Busy,
    Exhausted,
}
#[derive(Default)]
pub(crate) struct DownloadAttemptControl {
    state: Mutex<State>,
    pub(crate) changed: tokio::sync::Notify,
    pub(super) handoff_requested: tokio::sync::Notify,
    pub(crate) deliveries: crate::disk_guard::DeliveryReservations,
    pub(crate) search_callbacks: crate::transfer_create_api::SearchCallbacks,
    pub(crate) storage_admission: crate::disk_guard::StorageAdmission,
}
#[derive(Default)]
struct State {
    ordinary_limit: Option<u32>,
    window: crate::download_admission::AdmissionWindow,
    nonce: u64,
    entries: HashMap<JobId, Entry>,
    verifications: HashMap<JobId, VerificationEntry>,
    storage_waits: HashMap<JobToken, tokio::time::Instant>,
}
struct VerificationEntry {
    token: JobToken,
    hash: Ed2kHash,
    nonce: u64,
}

impl State {
    fn remember_storage_wait(&mut self, token: JobToken) -> bool {
        let now = tokio::time::Instant::now();
        self.storage_waits
            .retain(|_, observed| now.duration_since(*observed) < STORAGE_OBSERVATION_LIFETIME);
        if let Some(observed) = self.storage_waits.get_mut(&token) {
            *observed = now;
            return false;
        }
        if self.storage_waits.len() == MAX_STORAGE_WAITS
            && let Some(oldest) = self
                .storage_waits
                .iter()
                .min_by_key(|(token, observed)| (**observed, **token))
                .map(|(token, _)| *token)
        {
            self.storage_waits.remove(&oldest);
        }
        self.storage_waits.insert(token, now);
        true
    }

    fn active_limit(&self) -> usize {
        self.ordinary_limit.map_or(self.window.active, |limit| {
            (limit as usize).min(self.window.active)
        })
    }

    fn rare_active_limit(&self) -> usize {
        let extra = self
            .ordinary_limit
            .map_or(self.window.burst, |limit| (limit as usize).div_ceil(4))
            .min(self.window.burst);
        self.active_limit()
            .saturating_add(extra)
            .min(self.window.total)
    }
}

/// At most two operator rechecks exclude scheduler selection, including while
/// an older network execution drains. No queued job owns a waiter or task.
pub(crate) struct DownloadVerificationGuard {
    control: Arc<DownloadAttemptControl>,
    id: JobId,
    hash: Ed2kHash,
    nonce: u64,
}
struct Entry {
    kind: Kind,
    token: JobToken,
    hash: Ed2kHash,
    nonce: u64,
    cancel: CancellationToken,
    wake: Arc<tokio::sync::Notify>,
    selected_at: Instant,
    rare_until: Option<Instant>,
    ready: Option<ReadyObservation>,
    storage_reserved: bool,
    yielding: bool,
    // Keep at most one negotiated switch per selection in either direction.
    // If the dispatcher exits before switching, a later peer can try again.
    handoff: Option<PeerHandoff>,
    request: Option<Box<HandoffRequest>>,
}

/// One short admission opportunity at a clean boundary. The scheduler
/// rebinds the borrower to its new execution before the socket owner may
/// claim it. Dropping either side abandons the offer without a reask.
pub(crate) struct HandoffRequest {
    pub(super) token: JobToken,
    pub(super) hash: Ed2kHash,
    pub(super) remaining: u64,
    pub(super) deadline: tokio::time::Instant,
    pub(super) admitted: tokio::sync::oneshot::Sender<JobToken>,
    pub(super) claimed: tokio::sync::oneshot::Receiver<()>,
}

#[derive(Clone)]
pub(crate) struct PeerHandoff {
    cancel: CancellationToken,
    switched: tokio::sync::watch::Receiver<bool>,
}

impl PeerHandoff {
    fn live(&self) -> bool {
        // The original socket dispatcher is the only sender.
        self.switched.has_changed().is_ok()
    }

    fn blocks_switch(&self) -> bool {
        self.live() || *self.switched.borrow()
    }

    pub(crate) async fn released(mut self) {
        // A committed switch wakes this receiver once. The dispatcher must
        // also drop its loan before either job can close its storage.
        while self.switched.changed().await.is_ok() {}
    }
}

struct ReadyObservation {
    deadline: Option<tokio::time::Instant>,
}

/// Resource pressure evidenced by the scheduler for one exact job generation.
#[derive(Clone, Copy)]
pub(crate) enum ResourceWait {
    Capacity,
    Storage { eligible_at: tokio::time::Instant },
}

pub(crate) struct DisplacementOwner {
    pub token: JobToken,
    pub selected_at: Instant,
    pub protected_readiness: bool,
    pub draining: bool,
}

pub(crate) struct AttemptStats {
    pub active: usize,
    pub preparing: usize,
    pub configured_limit: Option<u32>,
    pub target: usize,
    pub selected: Vec<JobId>,
}

/// Selection also retains its own network sender through execution retirement.
/// Drop needs neither an async runtime, Core state nor the running task set.
pub(crate) struct DownloadAttemptGuard {
    control: Arc<DownloadAttemptControl>,
    token: JobToken,
    nonce: u64,
    cancel: CancellationToken,
    wake: Arc<tokio::sync::Notify>,
    pub(crate) reask: Option<crate::ReaskSourceHandle>,
}
impl DownloadAttemptControl {
    #[cfg(test)]
    pub(crate) fn resource_waiting_jobs(&self) -> Vec<JobToken> {
        self.resource_waits().into_keys().collect()
    }

    /// Only useful preparations and fresh storage observations explain a resource wait.
    pub(crate) fn storage_wait_count(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = tokio::time::Instant::now();
        state
            .storage_waits
            .values()
            .filter(|observed| now.duration_since(**observed) < STORAGE_OBSERVATION_LIFETIME)
            .count()
    }

    pub(crate) fn resource_waits(&self) -> HashMap<JobToken, ResourceWait> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = tokio::time::Instant::now();
        state
            .entries
            .values()
            .filter(|entry| {
                entry.kind == Kind::Preparation
                    && !entry.cancel.is_cancelled()
                    && entry
                        .ready
                        .as_ref()
                        .is_some_and(|ready| ready.deadline.is_none_or(|deadline| deadline > now))
            })
            .map(|entry| (entry.token, ResourceWait::Capacity))
            .chain(state.storage_waits.iter().filter_map(|(token, observed)| {
                (now.duration_since(*observed) < STORAGE_OBSERVATION_LIFETIME).then_some((
                    *token,
                    ResourceWait::Storage {
                        eligible_at: *observed + STORAGE_RETRY_DELAY,
                    },
                ))
            }))
            .collect()
    }

    /// Count only candidates that passed the serialized storage admission.
    pub(crate) fn storage_reservations(&self) -> Vec<JobToken> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .values()
            .filter(|entry| entry.storage_reserved)
            .map(|entry| entry.token)
            .collect()
    }
    /// Coarse observation only; draining owners continue to consume capacity.
    pub(crate) fn resource_stats(&self) -> AttemptStats {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let active = state
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .count();
        let mut selected: Vec<_> = state.entries.keys().copied().collect();
        selected.extend(state.verifications.keys().copied());
        AttemptStats {
            active,
            preparing: state.entries.len() - active,
            configured_limit: state.ordinary_limit,
            target: state.active_limit(),
            selected,
        }
    }
    /// A detached queue position is worth keeping while the scheduler has
    /// spare capacity. Never pin the last preparation slot, displace ready
    /// work, or resist a reduced memory or concurrency budget.
    pub(crate) fn can_keep_idle_waiter(&self, token: JobToken) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = tokio::time::Instant::now();
        if !state.entries.get(&token.job_id).is_some_and(|entry| {
            entry.token == token
                && entry.kind == Kind::Active
                && !entry.cancel.is_cancelled()
                && !entry.yielding
        }) || state.entries.len() >= state.window.total
            || state.window.preparing == 0
        {
            return false;
        }
        let mut active = 0;
        for entry in state.entries.values() {
            if entry.kind == Kind::Active {
                active += 1;
            } else if !entry.cancel.is_cancelled()
                && entry
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.deadline.is_none_or(|deadline| deadline > now))
            {
                return false;
            }
        }
        active <= state.active_limit()
    }

    /// The selected owner can be in a per-source cooldown when its queued
    /// peer becomes ready. Use that owner's existing, latched notification.
    pub(crate) async fn retry_notified(&self, token: JobToken) {
        let wake = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(&token.job_id)
            .filter(|entry| entry.token == token)
            .map(|entry| Arc::clone(&entry.wake));
        match wake {
            Some(wake) => wake.notified().await,
            None => std::future::pending::<()>().await,
        }
    }

    pub(crate) fn apply_admission_window(
        &self,
        window: crate::download_admission::AdmissionWindow,
    ) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).window = window;
    }

    pub(crate) fn admission_counts(&self) -> (crate::download_admission::AdmissionWindow, usize) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (
            state.window,
            state
                .entries
                .values()
                .filter(|entry| entry.kind == Kind::Active)
                .count(),
        )
    }
    pub(crate) fn with_limit(limit: Option<u32>) -> Self {
        let control = Self::default();
        control.apply_concurrency_limit(limit);
        control
    }
    /// A lower ceiling drains admissions; existing attempt guards stay owned.
    pub(crate) fn apply_concurrency_limit(&self, limit: Option<u32>) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ordinary_limit = limit;
        self.changed.notify_waiters();
    }

    #[cfg(test)]
    pub(crate) fn try_enter(
        self: &Arc<Self>,
        token: JobToken,
        hash: Ed2kHash,
    ) -> Result<DownloadAttemptGuard, AdmissionDenied> {
        self.enter(token, hash, Kind::Active)
    }
    pub(crate) fn try_prepare(
        self: &Arc<Self>,
        token: JobToken,
        hash: Ed2kHash,
    ) -> Result<DownloadAttemptGuard, AdmissionDenied> {
        self.enter(token, hash, Kind::Preparation)
    }
    pub(crate) fn available(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let active = state
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .count();
        let total_free = state.window.total.saturating_sub(state.entries.len());
        (
            state.active_limit().saturating_sub(active).min(total_free),
            state
                .window
                .preparing
                .saturating_sub(state.entries.len() - active)
                .min(total_free),
        )
    }
    fn enter(
        self: &Arc<Self>,
        token: JobToken,
        hash: Ed2kHash,
        kind: Kind,
    ) -> Result<DownloadAttemptGuard, AdmissionDenied> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .verifications
            .values()
            .any(|entry| entry.token.job_id == token.job_id || entry.hash == hash)
        {
            return Err(AdmissionDenied::Busy);
        }
        if state.entries.contains_key(&token.job_id) {
            return Err(AdmissionDenied::Duplicate);
        }
        if kind == Kind::Preparation
            && state
                .storage_waits
                .get(&token)
                .is_some_and(|observed| observed.elapsed() < STORAGE_RETRY_DELAY)
        {
            return Err(AdmissionDenied::Busy);
        }
        // WHY: a removed job may still own protocol source leases for this
        // content. Its actual task must retire before a new job reuses them.
        let limit = if kind == Kind::Active {
            state.active_limit()
        } else {
            state.window.preparing
        };
        if state
            .entries
            .values()
            .filter(|entry| entry.kind == kind)
            .count()
            >= limit
            || state.entries.len() >= state.window.total
            || state.entries.values().any(|entry| entry.hash == hash)
        {
            return Err(AdmissionDenied::Busy);
        }
        let nonce = state
            .nonce
            .checked_add(1)
            .ok_or(AdmissionDenied::Exhausted)?;
        state.nonce = nonce;
        let cancel = CancellationToken::new();
        let wake = Arc::new(tokio::sync::Notify::new());
        state.entries.insert(
            token.job_id,
            Entry {
                kind,
                token,
                hash,
                nonce,
                cancel: cancel.clone(),
                wake: Arc::clone(&wake),
                selected_at: Instant::now(),
                rare_until: None,
                ready: None,
                storage_reserved: false,
                yielding: false,
                handoff: None,
                request: None,
            },
        );
        Ok(DownloadAttemptGuard {
            control: Arc::clone(self),
            token,
            nonce,
            cancel,
            wake,
            reask: None,
        })
    }
    /// The number of pending requests cannot exceed the active cohort.
    /// Only one of a job's concurrent direct peers may request a borrower.
    pub(super) fn request_handoff(&self, from: JobToken, request: HandoffRequest) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.entries.contains_key(&request.token.job_id)
            || state
                .entries
                .values()
                .filter(|entry| entry.kind == Kind::Active)
                .count()
                >= state.active_limit()
        {
            return false;
        }
        let Some(owner) = state.entries.get_mut(&from.job_id) else {
            return false;
        };
        if owner.token != from
            || owner.kind != Kind::Active
            || !owner.storage_reserved
            || owner.yielding
            || owner.cancel.is_cancelled()
            || owner
                .handoff
                .as_ref()
                .is_some_and(PeerHandoff::blocks_switch)
            || owner.request.is_some()
        {
            return false;
        }
        owner.request = Some(Box::new(request));
        self.handoff_requested.notify_one();
        true
    }

    pub(super) fn take_handoff_requests(&self) -> Vec<HandoffRequest> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .entries
            .values_mut()
            .filter_map(|entry| {
                let request = entry.request.take()?;
                (!entry.cancel.is_cancelled() && !entry.yielding && !request.admitted.is_closed())
                    .then_some(*request)
            })
            .collect()
    }

    pub(crate) fn begin_peer_handoff(
        &self,
        from: JobToken,
        to: JobToken,
    ) -> Option<([CancellationToken; 2], tokio::sync::watch::Sender<bool>)> {
        if from.job_id == to.job_id {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let [Some(primary), Some(target)] =
            state.entries.get_disjoint_mut([&from.job_id, &to.job_id])
        else {
            return None;
        };
        let available = |entry: &Entry, token| {
            entry.token == token
                && entry.kind == Kind::Active
                && entry.storage_reserved
                && !entry.cancel.is_cancelled()
                && !entry.yielding
                && !entry
                    .handoff
                    .as_ref()
                    .is_some_and(PeerHandoff::blocks_switch)
        };
        if !available(primary, from) || !available(target, to) {
            return None;
        }
        let cancel = target.cancel.child_token();
        let (loan, switched) = tokio::sync::watch::channel(false);
        let handoff = PeerHandoff {
            cancel: cancel.clone(),
            switched,
        };
        primary.handoff = Some(handoff.clone());
        target.handoff = Some(handoff);
        Some(([primary.cancel.clone(), cancel], loan))
    }

    pub(crate) fn owns(&self, token: JobToken) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(&token.job_id)
            .is_some_and(|entry| {
                entry.kind == Kind::Active && entry.token == token && !entry.cancel.is_cancelled()
            })
    }

    /// A queued job can be discovered before it has an attempt. An old
    /// execution for the same content must still drain before reuse.
    pub(crate) fn may_discover(&self, token: JobToken, hash: Ed2kHash) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        !state
            .verifications
            .values()
            .any(|entry| entry.token.job_id == token.job_id || entry.hash == hash)
            && state
                .storage_waits
                .get(&token)
                .is_none_or(|at| at.elapsed() >= STORAGE_RETRY_DELAY)
            && state
                .entries
                .values()
                .filter(|entry| entry.token.job_id == token.job_id || entry.hash == hash)
                .all(|entry| {
                    entry.token == token && entry.hash == hash && !entry.cancel.is_cancelled()
                })
    }

    /// Preparation may record peer observations, but never grants payload or
    /// passive-request authority (which continues to require `owns`).
    pub(crate) fn owns_observation(&self, token: JobToken) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(&token.job_id)
            .is_some_and(|entry| entry.token == token && !entry.cancel.is_cancelled())
    }
    /// Capture authority before a passive request starts network work.
    pub(crate) fn selected_token(&self, hash: [u8; 16]) -> Option<JobToken> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .values()
            .find(|entry| {
                entry.kind == Kind::Active && entry.hash.0 == hash && !entry.cancel.is_cancelled()
            })
            .map(|entry| entry.token)
    }
    pub(crate) fn snapshot(&self) -> Vec<(JobToken, bool)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .map(|entry| (entry.token, entry.cancel.is_cancelled()))
            .collect()
    }

    pub(crate) fn displacement_owners(&self) -> Vec<DisplacementOwner> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        state
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .map(|entry| DisplacementOwner {
                token: entry.token,
                selected_at: entry.selected_at,
                protected_readiness: entry.rare_until.is_some_and(|until| now < until),
                draining: entry.yielding || entry.cancel.is_cancelled(),
            })
            .collect()
    }

    pub(crate) fn mark_yielding(&self, token: JobToken) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state.entries.get_mut(&token.job_id).filter(|entry| {
            entry.token == token && entry.kind == Kind::Active && !entry.cancel.is_cancelled()
        }) else {
            return false;
        };
        entry.yielding = true;
        entry.wake.notify_one();
        true
    }
    /// Wake only a currently selected execution. Queued rows own no notifier.
    pub(crate) fn wake(&self, token: JobToken) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state
            .entries
            .get(&token.job_id)
            .filter(|entry| entry.token == token && !entry.cancel.is_cancelled())
        {
            entry.wake.notify_one();
        }
    }
    pub(crate) fn cancel(&self, job_id: JobId) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state.entries.get(&job_id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
    /// A delayed execution result may cancel only its own generation. User
    /// actions use job-level cancellation; callbacks carry captured authority.
    pub(crate) fn cancel_execution(&self, token: JobToken) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state
            .entries
            .get(&token.job_id)
            .filter(|entry| entry.token == token)
        {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
    /// Operator controls retire executions no newer than their durable cut.
    /// A newer explicit start must survive a delayed stop's publication.
    pub(crate) fn cancel_through(&self, token: JobToken) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state
            .entries
            .get(&token.job_id)
            .filter(|entry| entry.token.generation <= token.generation)
        {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
    pub(crate) fn cancel_all(&self) {
        self.search_callbacks.retire();
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        for entry in state.entries.values() {
            entry.cancel.cancel();
        }
    }

    pub(crate) fn try_verify(
        self: &Arc<Self>,
        token: JobToken,
        hash: Ed2kHash,
    ) -> Result<DownloadVerificationGuard, AdmissionDenied> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.verifications.contains_key(&token.job_id) {
            return Err(AdmissionDenied::Duplicate);
        }
        if state.verifications.len() >= MAX_VERIFICATIONS
            || state.verifications.values().any(|entry| entry.hash == hash)
        {
            return Err(AdmissionDenied::Busy);
        }
        let nonce = state
            .nonce
            .checked_add(1)
            .ok_or(AdmissionDenied::Exhausted)?;
        state.nonce = nonce;
        state
            .verifications
            .insert(token.job_id, VerificationEntry { token, hash, nonce });
        for entry in state
            .entries
            .values()
            .filter(|entry| entry.token.job_id == token.job_id || entry.hash == hash)
        {
            entry.cancel.cancel();
        }
        Ok(DownloadVerificationGuard {
            control: Arc::clone(self),
            id: token.job_id,
            hash,
            nonce,
        })
    }

    pub(crate) fn verifications(&self) -> Vec<JobToken> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .verifications
            .values()
            .map(|entry| entry.token)
            .collect()
    }
}

impl DownloadVerificationGuard {
    pub(crate) async fn wait_for_execution(&self) {
        loop {
            let changed = self.control.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let draining = self
                .control
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entries
                .values()
                .any(|entry| entry.token.job_id == self.id || entry.hash == self.hash);
            if !draining {
                return;
            }
            changed.await;
        }
    }
    pub(crate) fn rebind(&self, token: JobToken) {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state
            .verifications
            .get_mut(&self.id)
            .filter(|entry| entry.nonce == self.nonce)
        {
            entry.token = token;
        }
    }
}

impl Drop for DownloadVerificationGuard {
    fn drop(&mut self) {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .verifications
            .get(&self.id)
            .is_some_and(|entry| entry.nonce == self.nonce)
        {
            state.verifications.remove(&self.id);
        }
        drop(state);
        self.control.changed.notify_waiters();
        self.control.changed.notify_one();
    }
}
impl DownloadAttemptGuard {
    pub(crate) fn live_peer_handoff(&self) -> Option<PeerHandoff> {
        let state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = state
            .entries
            .get(&self.token.job_id)
            .filter(|entry| entry.nonce == self.nonce && entry.token == self.token)?;
        entry
            .handoff
            .as_ref()
            .filter(|handoff| handoff.live())
            .cloned()
    }

    pub(crate) async fn drain_peer_handoff(&self) {
        if let Some(handoff) = self.live_peer_handoff() {
            handoff.cancel.cancel();
            handoff.released().await;
        }
    }

    pub(crate) fn was_waiting_for_storage(&self) -> bool {
        self.control
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .storage_waits
            .contains_key(&self.token)
    }

    /// Called under the storage admission gate, so another job sees this
    /// reservation before it checks the aggregate.
    pub(crate) fn reserve_storage(&self) -> Option<bool> {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = state.entries.get_mut(&self.token.job_id).filter(|entry| {
            entry.nonce == self.nonce && entry.token == self.token && !entry.cancel.is_cancelled()
        })?;
        entry.storage_reserved = entry.kind == Kind::Active;
        Some(state.storage_waits.remove(&self.token).is_some())
    }

    /// An unstarted attempt keeps its token. A retired execution contributes
    /// only the successor returned by its own committed Native End.
    pub(crate) fn defer_for_storage(&self, retired_to: Option<JobToken>) -> bool {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state
            .entries
            .get(&self.token.job_id)
            .filter(|entry| entry.nonce == self.nonce && entry.token == self.token)
        else {
            return false;
        };
        let token = match retired_to {
            Some(token)
                if token.job_id == self.token.job_id
                    && self.token.generation.checked_add(1) == Some(token.generation) =>
            {
                token
            }
            None if !entry.cancel.is_cancelled() => self.token,
            _ => return false,
        };
        state.remember_storage_wait(token)
    }

    /// Publish existing preparation evidence, never a new waiter or admission.
    pub(crate) fn mark_ready(&self, deadline: Option<tokio::time::Instant>) {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state.entries.get_mut(&self.token.job_id).filter(|entry| {
            entry.nonce == self.nonce
                && entry.token == self.token
                && entry.kind == Kind::Preparation
                && !entry.cancel.is_cancelled()
        }) {
            entry.ready = Some(ReadyObservation { deadline });
        }
    }
    /// Avoid spending a peer reask on readiness the current cohort cannot admit.
    /// Native reservations and promotion still recheck after the network wait.
    pub(crate) fn preparation_has_headroom(&self, construction_starts: usize) -> bool {
        let state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let active = state
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .count();
        let preparing = state.entries.len() - active;
        state.entries.get(&self.token.job_id).is_some_and(|entry| {
            entry.nonce == self.nonce && entry.token == self.token && !entry.cancel.is_cancelled()
        }) && state.entries.len() <= state.window.total
            && preparing <= state.window.preparing
            && preparing <= construction_starts
    }

    /// Promote the same ownership record before resident/storage admission.
    /// Refusal leaves preparation owned; it never drops/recreates the guard.
    pub(crate) fn promote(&self) -> bool {
        self.promote_ready(false)
    }

    /// Rarity only relaxes the ordinary count ceiling. The same owner and
    /// cohort accounting remain in force; Native admission still owns bytes.
    pub(crate) fn promote_ready(&self, rare: bool) -> bool {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state.entries.get(&self.token.job_id).filter(|entry| {
            entry.nonce == self.nonce && entry.token == self.token && !entry.cancel.is_cancelled()
        }) else {
            return false;
        };
        if entry.kind == Kind::Active {
            return true;
        }
        let active = state
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::Active)
            .count();
        let limit = if rare {
            state.rare_active_limit()
        } else {
            state.active_limit()
        };
        if active >= limit || state.entries.len() > state.window.total {
            return false;
        }
        let entry = state
            .entries
            .get_mut(&self.token.job_id)
            .expect("owned preparation");
        entry.kind = Kind::Active;
        entry.selected_at = Instant::now();
        entry.rare_until = rare.then(|| entry.selected_at + Duration::from_secs(30));
        true
    }

    pub(crate) fn token(&self) -> JobToken {
        self.token
    }

    pub(crate) fn hash(&self) -> Ed2kHash {
        self.control
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(&self.token.job_id)
            .filter(|entry| entry.nonce == self.nonce)
            .expect("owned download attempt disappeared")
            .hash
    }

    /// Bind the reserved slot to the generation issued by initial allocation.
    /// Cancellation survives this handoff; no later start can revive this guard.
    pub(crate) fn rebind(&mut self, token: JobToken) -> bool {
        if token.job_id != self.token.job_id || token.generation < self.token.generation {
            return false;
        }
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = state
            .entries
            .get_mut(&token.job_id)
            .filter(|entry| entry.nonce == self.nonce && entry.token == self.token)
        else {
            return false;
        };
        // WHY: native Begin may commit before cancellation wins its reply.
        // Remember that exact generation for retirement without reactivating
        // the canceled attempt or granting its callbacks new authority.
        let active = !entry.cancel.is_cancelled();
        entry.token = token;
        self.token = token;
        entry.ready = None;
        active
    }
    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub(crate) async fn notified(&self) {
        self.wake.notified().await;
    }
}
impl Drop for DownloadAttemptGuard {
    fn drop(&mut self) {
        let mut state = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .entries
            .get(&self.token.job_id)
            .is_some_and(|entry| entry.nonce == self.nonce)
        {
            state.entries.remove(&self.token.job_id);
            drop(state);
            self.control.changed.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests;
