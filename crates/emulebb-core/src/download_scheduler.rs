//! One SQLite cursor and retry clock for the bounded selected cohort.
use crate::{
    EmulebbCore, LocalMutationError, Transfer,
    disk_guard::{DownloadStorageCapacity, DownloadStoragePaths},
    download_attempts::{AdmissionDenied, DownloadAttemptGuard, HandoffRequest},
    download_preparation::DownloadPreparation,
};
use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};
use std::cmp::Reverse;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Duration, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

const PAGE_SIZE: usize = 32;
const SOURCE_FRESHNESS: Duration = Duration::from_secs(30);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const IDLE_SELECTION_INTERVAL: Duration = Duration::from_secs(30);
mod displacement;

#[cfg(test)]
mod pressure_tests;
#[cfg(test)]
mod retirement_tests;

/// Only selected jobs own this scalar clock. Completed network rounds may yield
/// after inactivity; an in-flight payload operation is never timed out by it.
struct SelectionProgress {
    bytes: u64,
    changed_at: tokio::time::Instant,
}
impl SelectionProgress {
    fn new(bytes: u64) -> Self {
        Self {
            bytes,
            changed_at: tokio::time::Instant::now(),
        }
    }
    fn idle(&mut self, bytes: u64) -> bool {
        if bytes != self.bytes {
            self.bytes = bytes;
            self.changed_at = tokio::time::Instant::now();
        }
        self.changed_at.elapsed() >= IDLE_SELECTION_INTERVAL
    }
}

#[derive(Default)]
struct DownloadSelection {
    after: Option<JobId>,
    pending: Vec<DownloadCandidate>,
    consecutive_ranked: u8,
    remembered_after: Option<JobId>,
    remembered_exhausted: bool,
    remembered: Vec<DownloadCandidate>,
    last_was_remembered: bool,
}

struct DownloadCandidate {
    token: JobToken,
    hash: Ed2kHash,
    remaining_bytes: Option<u64>,
    useful_sources: u8,
}

fn source_band(count: u8) -> u8 {
    match count {
        0..=1 => count,
        2..=4 => 2,
        _ => 3,
    }
}

impl DownloadSelection {
    fn take_next(&mut self) -> Option<DownloadCandidate> {
        let oldest_unknown = self.pending.iter().position(|job| job.useful_sources == 0);
        let index = if let Some(index) = oldest_unknown
            && self.consecutive_ranked >= 3
        {
            index
        } else {
            self.pending
                .iter()
                .enumerate()
                .min_by_key(|(_, job)| {
                    (
                        Reverse(source_band(job.useful_sources)),
                        if job.useful_sources == 0 {
                            u64::MAX
                        } else {
                            job.remaining_bytes.unwrap_or(u64::MAX)
                        },
                        job.token.job_id,
                    )
                })?
                .0
        };
        // Keep keyset order in the bounded pending page for the rotating probe.
        let job = self.pending.remove(index);
        if job.useful_sources == 0 {
            self.consecutive_ranked = 0;
        } else {
            self.consecutive_ranked = self.consecutive_ranked.saturating_add(1);
        }
        Some(job)
    }

    fn take_for_preparation(&mut self) -> Option<(DownloadCandidate, bool)> {
        // Alternate when both lanes have work. A direct hint earns a probe,
        // while only verified availability can rank a ready peer.
        if !self.last_was_remembered
            && let Some(job) = self.remembered.pop()
        {
            self.pending
                .retain(|candidate| candidate.token != job.token);
            self.last_was_remembered = true;
            return Some((job, true));
        }
        if let Some(job) = self.take_next() {
            self.remembered
                .retain(|candidate| candidate.token != job.token);
            self.last_was_remembered = false;
            return Some((job, false));
        }
        let job = self.remembered.pop()?;
        self.last_was_remembered = true;
        Some((job, true))
    }
}

/// Ready owners still consume the existing preparation allowance until promotion.
struct ReadyDownload {
    guard: DownloadAttemptGuard,
    source: crate::download_preparation::DownloadPreparation,
    remaining_bytes: u64,
    rare: bool,
    useful_sources: u8,
}
impl ReadyDownload {
    fn expired(&self) -> bool {
        match &self.source {
            DownloadPreparation::Handoff(request) => !request.live(),
            _ => self
                .deadline()
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline),
        }
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        match &self.source {
            DownloadPreparation::Direct(source) => Some(source.admission_deadline),
            DownloadPreparation::Callback(source) => Some(source.admission_deadline),
            DownloadPreparation::Handoff(request) => Some(request.deadline),
            DownloadPreparation::Finalization | DownloadPreparation::Waiting => None,
        }
    }
}

impl EmulebbCore {
    pub(crate) fn start_download_scheduler(&self) {
        let core = self.clone();
        self.ed2k_download_tasks
            .spawn(move |shutdown| core.run_download_scheduler(shutdown));
    }

    async fn run_download_scheduler(self, shutdown: CancellationToken) {
        let mut workers = JoinSet::new();
        let mut preparations = JoinSet::new();
        let mut ready = Vec::new();
        let mut selection = DownloadSelection::default();
        let mut last_admitted = None;
        let (ticks, clock) = watch::channel(());
        let mut interval = tokio::time::interval(RETRY_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut memory = crate::download_admission::MemorySampler::new();
        self.refresh_download_admission(&mut memory).await;
        if let Err(error) = self
            .select_download_page(&mut selection, &mut preparations, &shutdown)
            .await
        {
            tracing::warn!(%error, "download selection deferred");
        }
        interval.tick().await;
        loop {
            // Collect every preparation which has already settled before ranking.
            while let Some(result) = preparations.try_join_next() {
                collect_ready(&mut ready, result);
            }
            self.admit_ready_downloads(
                &mut ready,
                &mut last_admitted,
                &mut workers,
                &clock,
                &shutdown,
            )
            .await;
            // WHY: source-less preparations retire without retaining a wake.
            // Refill their bounded slots during this cursor pass; once the
            // pass is exhausted, keep the retry clock instead of hot rescanning.
            if (selection.after.is_some()
                || selection.remembered_after.is_some()
                || !selection.remembered.is_empty())
                && self.download_attempts.available().1 > 0
                && let Err(error) = self
                    .select_download_page(&mut selection, &mut preparations, &shutdown)
                    .await
            {
                tracing::warn!(%error, "download selection deferred");
            }
            // Connection admission precedes metadata exchange. Tests of cohort
            // ordering must synchronize on ready ownership, not socket count.
            #[cfg(test)]
            self.download_ready_count
                .store(ready.len(), std::sync::atomic::Ordering::Release);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = self.download_attempts.handoff_requested.notified() => {
                    self.collect_handoff_requests(&mut ready);
                }
                result = workers.join_next(), if !workers.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!(%error, "selected download worker failed");
                    }
                }
                result = preparations.join_next(), if !preparations.is_empty() => {
                    if let Some(result) = result { collect_ready(&mut ready, result); }
                }
                () = self.download_attempts.changed.notified(), if workers.is_empty() && preparations.is_empty() => {
                    if let Err(error) = self.select_download_page(&mut selection, &mut preparations, &shutdown).await {
                        tracing::warn!(%error, "download selection deferred");
                    }
                }
                _ = interval.tick() => {
                    ticks.send_replace(());
                    selection.remembered_exhausted = false;
                    self.refresh_download_admission(&mut memory).await;
                    if let Err(error) = self.select_download_page(&mut selection, &mut preparations, &shutdown).await {
                        tracing::warn!(%error, "download selection deferred");
                    }
                }
            }
        }
        self.download_attempts.cancel_all();
        while let Some(result) = preparations.join_next().await {
            collect_ready(&mut ready, result);
        }
        for entry in ready {
            self.discard_download_preparation(&entry.guard, entry.source)
                .await;
        }
        while let Some(result) = workers.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "selected download worker failed during shutdown");
            }
        }
    }

    fn collect_handoff_requests(&self, ready: &mut Vec<ReadyDownload>) {
        for request in self.download_attempts.take_handoff_requests() {
            if !request.live() || self.download_attempts.available().0 == 0 {
                continue;
            }
            let Ok(guard) = self
                .download_attempts
                .try_prepare(request.token, request.hash)
            else {
                continue;
            };
            // Ordinary ready ranking, storage checks and hydration still
            // apply. The first file's availability proves nothing about B.
            guard.mark_ready(Some(request.deadline));
            ready.push(ReadyDownload {
                guard,
                remaining_bytes: request.remaining,
                source: DownloadPreparation::Handoff(Box::new(request)),
                rare: false,
                useful_sources: 0,
            });
        }
    }

    async fn discard_download_preparation(
        &self,
        guard: &DownloadAttemptGuard,
        source: DownloadPreparation,
    ) {
        match source {
            crate::download_preparation::DownloadPreparation::Direct(source) => {
                self.discard_prepared_source(source).await;
            }
            crate::download_preparation::DownloadPreparation::Callback(source) => {
                source.cancel_and_settle().await
            }
            // A pending handoff has no lease of its own to retire.
            DownloadPreparation::Handoff(_) => return,
            DownloadPreparation::Finalization | DownloadPreparation::Waiting => {}
        }
        self.release_download_source_file(guard.token(), guard.hash())
            .await;
        // The guard remains owned until its actual prepared producer settles.
    }

    async fn admit_ready_downloads(
        &self,
        ready: &mut Vec<ReadyDownload>,
        last_admitted: &mut Option<JobId>,
        workers: &mut JoinSet<()>,
        clock: &watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) {
        // Re-evaluate current proof rather than retaining a score across waits.
        // Missing/stale proof is ordinary work, never evidence of rarity.
        let mut index = 0;
        while index < ready.len() {
            if shutdown.is_cancelled()
                || ready[index].guard.cancellation().is_cancelled()
                || ready[index].expired()
            {
                let entry = ready.swap_remove(index);
                self.discard_download_preparation(&entry.guard, entry.source)
                    .await;
            } else {
                index += 1;
            }
        }
        if ready.is_empty() {
            return;
        }
        let counts = self
            .useful_source_counts(ready.iter().map(|entry| entry.guard.token()))
            .await;
        for (entry, count) in ready.iter_mut().zip(counts) {
            entry.rare = self.prepare_ready_source_opportunity(entry).await;
            let received = match &entry.source {
                crate::download_preparation::DownloadPreparation::Direct(source) => {
                    Some(source.peer.availability().observed_at)
                }
                crate::download_preparation::DownloadPreparation::Callback(source) => {
                    Some(source.observed_at)
                }
                _ => None,
            };
            entry.useful_sources = count.max(u8::from(
                received.is_some_and(|at| at.elapsed() <= SOURCE_FRESHNESS),
            ));
        }
        while !ready.is_empty() && !shutdown.is_cancelled() {
            if crate::download_admission::hydration_starts(
                self.ed2k_transfers.download_resource_snapshot(),
            ) == 0
            {
                if let Some(entry) = ready.iter().find(|entry| entry.rare) {
                    self.displace_ordinary_download(entry, shutdown).await;
                }
                break;
            }
            let index = ready
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| {
                    let id = entry.guard.token().job_id;
                    (
                        !entry.rare,
                        Reverse(if entry.rare {
                            0
                        } else {
                            source_band(entry.useful_sources)
                        }),
                        entry.remaining_bytes,
                        last_admitted.is_some_and(|last| id <= last),
                        id,
                    )
                })
                .expect("nonempty ready cohort")
                .0;
            if ready[index].rare
                && !self
                    .prepare_ready_source_opportunity(&mut ready[index])
                    .await
            {
                ready[index].rare = false;
                continue;
            }
            // Both ranking and the rarity recheck can yield. A retired
            // socket must not consume the next active slot or displace work.
            if ready[index].expired() {
                let entry = ready.swap_remove(index);
                self.discard_download_preparation(&entry.guard, entry.source)
                    .await;
                continue;
            }
            if !ready[index].guard.promote_ready(ready[index].rare) {
                if ready[index].rare {
                    self.displace_ordinary_download(&ready[index], shutdown)
                        .await;
                }
                break;
            }
            let ready = ready.swap_remove(index);
            *last_admitted = Some(ready.guard.token().job_id);
            let core = self.clone();
            let clock = clock.clone();
            let shutdown = shutdown.clone();
            workers.spawn(async move {
                core.run_selected_download(ready.guard, ready.source, clock, shutdown)
                    .await;
            });
        }
        // An offer is valid for one pass. If capacity shrank or another
        // job won the slot, disconnect the waiter now. Before promotion
        // the donor still owns the peer and no source needs settling.
        ready.retain(|entry| !matches!(entry.source, DownloadPreparation::Handoff(_)));
    }

    async fn useful_source_counts(&self, tokens: impl Iterator<Item = JobToken>) -> Vec<u8> {
        let tokens: Vec<_> = tokens.collect();
        let count = tokens.len();
        if count == 0 {
            return Vec::new();
        }
        self.ed2k_transfers
            .download_useful_source_counts(tokens)
            .await
            .unwrap_or_else(|error| {
                tracing::debug!(%error, "ordinary source ranking deferred");
                vec![0; count]
            })
    }

    async fn select_download_page(
        &self,
        selection: &mut DownloadSelection,
        workers: &mut JoinSet<Option<ReadyDownload>>,
        shutdown: &CancellationToken,
    ) -> Result<()> {
        if self.download_attempts.available().1 == 0 {
            return Ok(());
        }
        if selection.remembered.is_empty() && !selection.remembered_exhausted {
            let page = self
                .ed2k_transfers
                .remembered_download_candidates(selection.remembered_after, PAGE_SIZE)
                .await?;
            selection.remembered_after = page.next_after;
            selection.remembered_exhausted = page.next_after.is_none();
            selection.remembered = page
                .candidates
                .iter()
                .rev()
                .map(|job| DownloadCandidate {
                    token: job.token,
                    hash: Ed2kHash::from_bytes(job.hash),
                    remaining_bytes: Some(job.remaining_bytes),
                    useful_sources: 0,
                })
                .collect();
        }
        if selection.pending.is_empty() {
            let page = self
                .ed2k_transfers
                .download_jobs_after(selection.after, PAGE_SIZE, true)
                .await?;
            // Keep only scalar keys after releasing the retained database page.
            selection.pending = page
                .iter()
                .map(|job| {
                    Ok(DownloadCandidate {
                        token: job.token,
                        hash: job.file_hash.parse()?,
                        remaining_bytes: job
                            .expected_size_bytes
                            .map(|size| size.saturating_sub(job.checkpointed_bytes)),
                        useful_sources: 0,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            selection.after = selection.pending.last().map(|job| job.token.job_id);
        }
        let counts = self
            .useful_source_counts(selection.pending.iter().map(|job| job.token))
            .await;
        for (job, count) in selection.pending.iter_mut().zip(counts) {
            job.useful_sources = count;
        }
        while !shutdown.is_cancelled() && self.download_attempts.available().1 > 0 {
            let Some((
                DownloadCandidate {
                    token,
                    hash,
                    remaining_bytes,
                    ..
                },
                remembered,
            )) = selection.take_for_preparation()
            else {
                break;
            };
            let admission = self.download_attempts.try_prepare(token, hash);
            let guard = match admission {
                Ok(guard) => guard,
                Err(AdmissionDenied::Duplicate | AdmissionDenied::Busy) => continue,
                Err(AdmissionDenied::Exhausted) => {
                    anyhow::bail!("download admission nonce exhausted")
                }
            };
            tracing::debug!(
                target: "emulebb_core::download_source_preparation",
                job_id = token.job_id.get(),
                generation = token.generation,
                remembered,
                "download preparation admitted"
            );
            let core = self.clone();
            let shutdown = shutdown.clone();
            workers.spawn(async move {
                if let Some(remaining_bytes) = remaining_bytes {
                    match core.prepare_download_sources(&guard, &shutdown, remembered).await {
                        Ok(crate::download_preparation::DownloadPreparation::Waiting) => None,
                        Ok(source) => {
                            let ready = ReadyDownload { guard, source, remaining_bytes, rare: false, useful_sources: 0 };
                            ready.guard.mark_ready(ready.deadline());
                            Some(ready)
                        },
                        Err(error) => {
                            tracing::warn!(job_id = %token.job_id, error = %format_args!("{error:#}"), "download source preparation deferred");
                            None
                        }
                    }
                } else {
                    if let Err(error) = core.prepare_download_metadata(guard, shutdown).await {
                        tracing::warn!(job_id = %token.job_id, %error, "download metadata preparation deferred");
                    }
                    None
                }
            });
        }
        Ok(())
    }

    async fn refresh_download_admission(
        &self,
        memory: &mut crate::download_admission::MemorySampler,
    ) {
        use crate::download_admission::{AdmissionWindow, next_window};
        let admitted = self.admitted_ed2k_network();
        let Some(network) = admitted.as_deref() else {
            self.download_attempts
                .apply_admission_window(AdmissionWindow {
                    active: 0,
                    burst: 0,
                    preparing: 0,
                    total: 0,
                });
            return;
        };
        let available = memory.available().await;
        self.ed2k_transfers.set_persistence_memory_pressure(
            available.is_some_and(|bytes| bytes < 32 * 1024 * 1024),
        );
        let native = self.ed2k_transfers.download_resource_snapshot();
        let (previous, active) = self.download_attempts.admission_counts();
        let next = next_window(
            previous,
            native,
            available,
            network.ed2k.max_parallel_download_peers,
            active,
        );
        self.download_attempts.apply_admission_window(next);
    }

    async fn prepare_download_metadata(
        &self,
        mut guard: DownloadAttemptGuard,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let admitted = self.admitted_ed2k_network();
        let Some(network) = admitted.as_deref() else {
            return Ok(());
        };
        let selected = self
            .ed2k_transfers
            .begin_download_job_execution(guard.token(), None)
            .await?;
        let Some(job) = selected.as_ref() else {
            return Ok(());
        };
        let hash = job.file_hash.parse()?;
        let accepted_size = job
            .accepted_size_bytes
            .filter(|size| (1..=emulebb_metadata::ED2K_MAX_FILE_SIZE).contains(size));
        if !guard.rebind(job.token) {
            return Ok(());
        }
        drop(selected);
        let cancel = guard.cancellation();
        let resolution = async {
            match accepted_size {
                Some(size) => Ok(Some(size)),
                None => self.resolve_download_size(network, hash, &cancel).await,
            }
        };
        tokio::pin!(resolution);
        let size = tokio::select! {
            biased;
            () = shutdown.cancelled() => { cancel.cancel(); resolution.await? }
            size = &mut resolution => size?,
        };
        if !cancel.is_cancelled()
            && !shutdown.is_cancelled()
            && let Some(size) = size
        {
            self.ed2k_transfers
                .learn_download_job_size(guard.token(), size, Some(self.download_change_observer()))
                .await?;
        }
        Ok(())
    }

    // Reprobe just this job before beginning another execution. A prolonged
    // outage should not rewrite its generation at every storage retry.
    async fn finalization_waiting_on_storage(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
    ) -> bool {
        if !guard.was_waiting_for_storage() {
            return false;
        }
        let cancel = guard.cancellation();
        tokio::select! {
            biased;
            () = shutdown.cancelled() => true,
            () = cancel.cancelled() => true,
            ready = tokio::time::timeout(crate::disk_guard::STORAGE_ADMISSION_DEADLINE, self.ed2k_transfers.download_storage_ready_for_retry(guard.token())) => match ready {
                Err(_) => true,
                Ok(Ok(ready)) => !ready,
                Ok(Err(error)) => {
                    tracing::debug!(job_id = %guard.token().job_id, %error, "storage retry preflight deferred");
                    true
                }
            }
        }
    }

    /// At the end of a joined network round only transferred endpoint
    /// leases can remain. Wait on the selected job's existing wake. The
    /// global scheduler clock checks pressure and bounds rediscovery work.
    async fn wait_for_queued_download(
        &self,
        guard: &DownloadAttemptGuard,
        clock: &mut watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) -> bool {
        let token = guard.token();
        let cancel = guard.cancellation();
        let parked = tokio::time::Instant::now();
        loop {
            let (mut waiting, mut incoming) = (false, false);
            {
                let state = self.state.lock().await;
                for (&endpoint, &owner) in &state.active_download_peer_endpoints {
                    if owner == token {
                        waiting = true;
                        incoming |= self.has_download_route(token, endpoint);
                    }
                }
                waiting |= state
                    .download_source_registry
                    .has_ready_reask(token, tokio::time::Instant::now().into_std());
            }
            // Another selected job owns the physical connection. Keep
            // this execution alive through the bounded file negotiation.
            if let Some(handoff) = guard.live_peer_handoff() {
                return tokio::select! {
                    biased;
                    () = shutdown.cancelled() => false,
                    () = cancel.cancelled() => false,
                    () = handoff.released() => true,
                };
            }
            if !waiting {
                // A release could race the preceding round. Consume an
                // already latched wake before relinquishing this selection.
                return tokio::select! {
                    biased;
                    () = guard.notified() => true,
                    () = std::future::ready(()) => false,
                };
            }
            if !incoming && !self.download_attempts.can_keep_idle_waiter(token) {
                return false;
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return false,
                () = cancel.cancelled() => return false,
                () = guard.notified() => return true,
                tick = clock.changed() => {
                    if tick.is_err() { return false; }
                    if parked.elapsed() >= SOURCE_FRESHNESS { return true; }
                }
            }
        }
    }

    pub(crate) async fn run_selected_download(
        &self,
        mut guard: DownloadAttemptGuard,
        mut source: DownloadPreparation,
        mut clock: watch::Receiver<()>,
        shutdown: CancellationToken,
    ) {
        // Disconnect unpublishes the sender before stopping selected jobs.
        // An inbound grant can still be flushing this selection's payload.
        guard.reask = self.ed2k_reask_handle.lock().unwrap().clone();
        // Finalization skips the capacity probe used by payload admissions.
        if matches!(&source, DownloadPreparation::Finalization)
            && self
                .finalization_waiting_on_storage(&guard, &shutdown)
                .await
        {
            self.discard_download_preparation(&guard, source).await;
            if !shutdown.is_cancelled() {
                self.finish_download_for_storage(guard, None).await;
            }
            return;
        }
        let uses_payload = matches!(
            &source,
            DownloadPreparation::Direct(_)
                | DownloadPreparation::Callback(_)
                | DownloadPreparation::Handoff(_)
        );
        let mut first_storage = if uses_payload {
            let offer = match &mut source {
                DownloadPreparation::Handoff(request) => Some(request.as_mut()),
                _ => None,
            };
            match self
                .selected_download_storage(&guard, &shutdown, None, offer)
                .await
            {
                DownloadStorageCapacity::Ready(paths) => Some(paths),
                refusal => {
                    self.discard_download_preparation(&guard, source).await;
                    if refusal == DownloadStorageCapacity::Waiting {
                        self.finish_download_for_storage(guard, None).await;
                    }
                    return;
                }
            }
        } else {
            None
        };
        let mut callback = None;
        let mut handoff = None;
        let mut prepared = match source {
            DownloadPreparation::Direct(source) => Some(source),
            DownloadPreparation::Callback(source) => {
                callback = Some(source);
                None
            }
            DownloadPreparation::Handoff(request) => {
                handoff = Some(request);
                None
            }
            DownloadPreparation::Finalization => None,
            DownloadPreparation::Waiting => return,
        };
        let deadline = prepared
            .as_ref()
            .map(|ready| ready.admission_deadline)
            .or_else(|| callback.as_ref().map(|ready| ready.admission_deadline))
            .or_else(|| handoff.as_ref().map(|request| request.deadline));
        let result = self
            .wait_for_download_hydration(
                &mut guard,
                prepared.as_mut().map(|ready| &mut ready.reservation),
                deadline,
                &mut clock,
                &shutdown,
            )
            .await;
        if !matches!(result, Ok(Some(_))) {
            if let Some(ready) = prepared.take() {
                self.discard_prepared_source(ready).await;
            }
            if let Some(ready) = callback.take() {
                ready.cancel_and_settle().await;
            }
        }
        if result
            .as_ref()
            .is_err_and(|error| error.is::<emulebb_ed2k::ed2k_transfer::OwnedStorageUnavailable>())
        {
            if let Some(next) = self
                .retire_download_selection(&guard, &mut clock, &shutdown)
                .await
            {
                self.finish_download_for_storage(guard, Some(next)).await;
            }
            return;
        }
        let Some(transfer) = self
            .finish_download_hydration(&guard, result, &mut clock, &shutdown)
            .await
        else {
            return;
        };
        let cancel = guard.cancellation();
        let mut progress =
            SelectionProgress::new(self.ed2k_transfers.downloaded_session_bytes(guard.token()));
        let mut storage_deferred = false;
        loop {
            if shutdown.is_cancelled()
                || cancel.is_cancelled()
                || self.ed2k_transfers.download_yield_requested(guard.token())
                || prepared
                    .as_ref()
                    .is_some_and(|ready| tokio::time::Instant::now() >= ready.admission_deadline)
            {
                break;
            }
            // Whole-file verification reads existing backing and can finish
            // independently of free space for subsequent network payload.
            let final_rehash_pending = self
                .ed2k_transfers
                .manifest(guard.token())
                .await
                .is_ok_and(|manifest| manifest.final_rehash_pending);
            if uses_payload && !final_rehash_pending {
                let previous = first_storage.take();
                let capacity = self
                    .selected_download_storage(
                        &guard,
                        &shutdown,
                        previous.as_ref(),
                        handoff.as_deref_mut(),
                    )
                    .await;
                if !matches!(capacity, DownloadStorageCapacity::Ready(_)) {
                    storage_deferred = capacity == DownloadStorageCapacity::Waiting;
                    break;
                }
            }
            crate::diag_sched::download_attempt_started(&transfer.hash, false);
            let attempt = async {
                if final_rehash_pending {
                    let completed = self
                        .ed2k_transfers
                        .finalize_pending_transfer(guard.token())
                        .await?;
                    Ok(Some(if completed {
                        "completed"
                    } else {
                        "downloading"
                    }))
                } else if let Some(request) = handoff.take() {
                    self.wait_for_file_handoff(&guard, *request, &shutdown)
                        .await
                } else if let Some(ready) = callback.take() {
                    use emulebb_ed2k::ed2k_tcp::Ed2kPeerDownloadOutcome;
                    match ready.execute(guard.token(), &cancel, &shutdown).await? {
                        None => Ok(None),
                        Some(Ed2kPeerDownloadOutcome::Completed) => {
                            let completed = self
                                .ed2k_transfers
                                .finalize_pending_transfer(guard.token())
                                .await?;
                            Ok(Some(if completed {
                                "completed"
                            } else {
                                "downloading"
                            }))
                        }
                        Some(
                            Ed2kPeerDownloadOutcome::AcceptedButIncomplete
                            | Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask,
                        ) => Ok(Some("downloading")),
                        Some(
                            Ed2kPeerDownloadOutcome::NoNeededParts
                            | Ed2kPeerDownloadOutcome::FileNotFound,
                        ) => Ok(Some("queued")),
                    }
                } else {
                    self.run_ed2k_download_attempt(
                        &transfer,
                        guard.token(),
                        &cancel,
                        prepared.take(),
                        guard.reask.as_ref(),
                    )
                    .await
                }
            };
            tokio::pin!(attempt);
            let result = tokio::select! {
                result = &mut attempt => result,
                () = shutdown.cancelled() => { cancel.cancel(); attempt.await }
            };
            let state = match &result {
                Ok(Some(state)) => *state,
                Ok(None) => "cancelled",
                Err(_) => "error",
            };
            crate::diag_sched::download_task_settled(
                &transfer.hash,
                state,
                !matches!(&result, Ok(None | Some("completed"))),
            );
            match result {
                Ok(Some("completed")) => {
                    guard.drain_peer_handoff().await;
                    #[cfg(test)]
                    {
                        let gate = self.download_delivery_gate.lock().await.take();
                        if let Some((reached, release)) = gate {
                            let _ = reached.send(());
                            let _ = release.await;
                        }
                    }
                    if let Err(error) = self.deliver_completed_download(guard.token()).await {
                        tracing::warn!(job_id = %guard.token().job_id, %error, "download delivery deferred");
                    }
                    break;
                }
                Ok(None) => break,
                Ok(Some(state)) => {
                    if let Err(error) = self
                        .refresh_transfer_from_manifest(guard.token(), &transfer.hash, state)
                        .await
                    {
                        tracing::warn!(job_id = %guard.token().job_id, %error, "selected download projection deferred");
                    }
                }
                Err(error) => {
                    tracing::warn!(job_id = %guard.token().job_id, %error, "download network attempt deferred")
                }
            }
            if self.ed2k_transfers.download_yield_requested(guard.token()) {
                break;
            }
            if progress.idle(self.ed2k_transfers.downloaded_session_bytes(guard.token())) {
                if !self
                    .wait_for_queued_download(&guard, &mut clock, &shutdown)
                    .await
                {
                    break;
                }
            } else {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = cancel.cancelled() => break,
                    () = guard.notified() => {},
                    tick = clock.changed() => { if tick.is_err() { break; } },
                }
            }
            crate::diag_sched::download_retry_outcome(
                &transfer.hash,
                state,
                !cancel.is_cancelled() && !shutdown.is_cancelled(),
            );
        }
        // Cancellation can arrive after hydration but before the first attempt.
        // Settle the unstarted listener owner before retiring Native execution.
        if let Some(ready) = callback.take() {
            ready.cancel_and_settle().await;
        }
        if let Some(ready) = prepared.take() {
            self.discard_prepared_source(ready).await;
        }
        storage_deferred |= self
            .ed2k_transfers
            .download_storage_unavailable(guard.token());
        let retired_to = self
            .retire_download_selection(&guard, &mut clock, &shutdown)
            .await;
        if storage_deferred && let Some(token) = retired_to {
            self.finish_download_for_storage(guard, Some(token)).await;
        }
    }

    async fn wait_for_file_handoff(
        &self,
        guard: &DownloadAttemptGuard,
        request: HandoffRequest,
        shutdown: &CancellationToken,
    ) -> Result<Option<&'static str>> {
        let cancel = guard.cancellation();
        if !request.live() || request.admitted.send(guard.token()).is_err() {
            return Ok(None);
        }
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(None),
            () = cancel.cancelled() => return Ok(None),
            claim = tokio::time::timeout_at(request.deadline, request.claimed) =>
                if !matches!(claim, Ok(Ok(()))) { return Ok(None); },
        }
        // Only the first job drives the TCP stream. Keep this storage
        // owner alive until the dispatcher has released its loan.
        if let Some(loan) = guard.live_peer_handoff() {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                () = cancel.cancelled() => return Ok(None),
                () = loan.released() => {}
            }
        }
        let manifest = self.ed2k_transfers.manifest(guard.token()).await?;
        if manifest.completed {
            return Ok(Some("completed"));
        }
        if manifest.final_rehash_pending
            && self
                .ed2k_transfers
                .finalize_pending_transfer(guard.token())
                .await?
        {
            return Ok(Some("completed"));
        }
        Ok(Some("downloading"))
    }

    async fn selected_download_storage(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
        previous: Option<&DownloadStoragePaths>,
        handoff: Option<&mut HandoffRequest>,
    ) -> DownloadStorageCapacity {
        let probe = async {
            match previous {
                Some(paths) => {
                    self.revalidate_download_storage_space(guard, shutdown, paths)
                        .await
                }
                None => self.check_download_storage_space(guard, shutdown).await,
            }
        };
        // An expired socket offer is not evidence of a full disk. Only the
        // probe is cancellable. A started allocation still runs to settlement.
        let result = if let Some(request) = handoff {
            if !request.live() {
                return DownloadStorageCapacity::Ineligible;
            }
            tokio::select! {
                biased;
                () = request.admitted.closed() => return DownloadStorageCapacity::Ineligible,
                () = tokio::time::sleep_until(request.deadline) => return DownloadStorageCapacity::Ineligible,
                value = probe => value,
            }
        } else {
            probe.await
        };
        match result {
            Ok(capacity) => capacity,
            Err(error)
                if matches!(
                    error.downcast_ref::<LocalMutationError>(),
                    Some(LocalMutationError::Busy)
                ) =>
            {
                DownloadStorageCapacity::Waiting
            }
            Err(error) => {
                tracing::debug!(job_id = %guard.token().job_id, %error, "storage capacity check deferred");
                DownloadStorageCapacity::Ineligible
            }
        }
    }

    /// Keep one bounded ready owner while only refused local work is retried.
    async fn wait_for_download_hydration(
        &self,
        guard: &mut DownloadAttemptGuard,
        mut reservation: Option<&mut crate::download_preparation::PreparedSourceReservation>,
        deadline: Option<tokio::time::Instant>,
        clock: &mut watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) -> Result<Option<Transfer>> {
        let cancel = guard.cancellation();
        let mut selected = None;
        loop {
            if cancel.is_cancelled()
                || shutdown.is_cancelled()
                || deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
            {
                return Ok(None);
            }
            if selected.is_none()
                && crate::download_admission::hydration_starts(
                    self.ed2k_transfers.download_resource_snapshot(),
                ) > 0
                && guard.promote()
            {
                match self.begin_selected_download(guard).await {
                    Ok(Some(plan)) => {
                        if let Some(reservation) = reservation.as_deref_mut()
                            && !self
                                .rebind_prepared_source(reservation, guard.token())
                                .await
                        {
                            return Ok(None);
                        }
                        selected = Some(plan);
                    }
                    Ok(None) => return Ok(None),
                    Err(error)
                        if matches!(
                            error.downcast_ref(),
                            Some(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy)
                        ) =>
                    {
                        tracing::debug!(job_id = %guard.token().job_id, generation = guard.token().generation, phase = "begin", %error, "download hydration awaiting local capacity");
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(plan) = selected.as_ref() {
                match self.finish_selected_download(guard, plan).await {
                    Err(error)
                        if matches!(
                            error.downcast_ref(),
                            Some(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy)
                        ) =>
                    {
                        tracing::debug!(job_id = %guard.token().job_id, generation = guard.token().generation, phase = "finish", %error, "download hydration awaiting local capacity");
                    }
                    result => return result,
                }
            }
            // No Native read loan, category lock or mutation workspace crosses
            // this wait. The caller retains its ready socket and source lease.
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(None),
                () = shutdown.cancelled() => return Ok(None),
                () = async {
                    if let Some(deadline) = deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => return Ok(None),
                tick = clock.changed() => { if tick.is_err() { return Ok(None); } },
            }
        }
    }

    /// Every unsuccessful hydration can already own native storage/cache state.
    /// Keep attempt ownership until the same retirement as a network worker ends.
    async fn finish_download_hydration(
        &self,
        guard: &DownloadAttemptGuard,
        result: Result<Option<Transfer>>,
        clock: &mut watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) -> Option<Transfer> {
        match result {
            Ok(Some(transfer)) => return Some(transfer),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(job_id = %guard.token().job_id, %error, "download hydration deferred");
                if !matches!(
                    error.downcast_ref::<emulebb_ed2k::ed2k_transfer::LocalMutationError>(),
                    Some(
                        emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy
                            | emulebb_ed2k::ed2k_transfer::LocalMutationError::Closing
                    )
                ) {
                    self.persist_selection_storage_failure(
                        guard,
                        "STORAGE_PREPARATION_FAILED",
                        &error,
                        clock,
                        shutdown,
                    )
                    .await;
                }
            }
        }
        let _ = self.retire_download_selection(guard, clock, shutdown).await;
        None
    }

    async fn retire_download_selection(
        &self,
        guard: &DownloadAttemptGuard,
        clock: &mut watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) -> Option<JobToken> {
        guard.cancellation().cancel();
        guard.drain_peer_handoff().await;
        // Retire on the same UDP owner used by this selection, including
        // on disconnect or VPN route loss. A closed UDP channel still has
        // to drain grants handed to the TCP listener before Native can seal.
        if let Some(reask) = &guard.reask
            && let Err(error) = reask.retire_execution(guard.token()).await
        {
            tracing::warn!(job_id = %guard.token().job_id, error, "UDP execution retirement ended with its runtime");
        }
        let successor = match self
            .ed2k_transfers
            .release_download_job_execution(guard.token())
            .await
        {
            Ok(successor) => successor,
            Err(error) => {
                tracing::error!(job_id = %guard.token().job_id, %error, "download selection release failed");
                self.persist_selection_storage_failure(
                    guard,
                    "STORAGE_CHECKPOINT_FAILED",
                    &error,
                    clock,
                    shutdown,
                )
                .await;
                None
            }
        };
        self.release_download_source_file(guard.token(), guard.hash())
            .await;
        successor
    }

    async fn persist_selection_storage_failure(
        &self,
        guard: &DownloadAttemptGuard,
        code: &str,
        error: &anyhow::Error,
        clock: &mut watch::Receiver<()>,
        shutdown: &CancellationToken,
    ) {
        guard.cancellation().cancel();
        let message: String = error
            .to_string()
            .chars()
            .filter(|value| *value != '\0')
            .take(1000)
            .collect();
        let failure = emulebb_metadata::DownloadJobStorageFailure::new(
            code,
            &message,
            time::OffsetDateTime::now_utc().unix_timestamp().max(0),
        )
        .expect("bounded failure fields");
        // Keep ownership while fault persistence is refused. Releasing this
        // guard first would turn a storage failure into an automatic retry.
        let observer = self.download_change_observer();
        loop {
            match self
                .ed2k_transfers
                .fail_download_job_storage(guard.token(), &failure, None, Some(observer.clone()))
                .await
            {
                Ok(_) => return,
                Err(error) => {
                    tracing::error!(job_id = %guard.token().job_id, %error, "download storage fault publication pending")
                }
            }
            tokio::select! {
                () = shutdown.cancelled() => return,
                tick = clock.changed() => { if tick.is_err() { return; } },
            }
        }
    }

    /// A network callback wakes its existing owner; it never creates a worker
    /// for a queued row or takes a second slot for the same execution.
    pub(crate) fn queue_ed2k_download_attempt(&self, transfer: Transfer) {
        self.download_attempts.wake(transfer.job_token());
    }
}

fn collect_ready(
    ready: &mut Vec<ReadyDownload>,
    result: std::result::Result<Option<ReadyDownload>, tokio::task::JoinError>,
) {
    match result {
        Ok(Some(entry)) => ready.push(entry),
        Ok(None) => {}
        Err(error) => tracing::error!(%error, "download preparation worker failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DownloadCreate, DownloadCreateSource};

    #[test]
    fn remembered_downloads_alternate_with_older_jobs_and_deduplicate_admission() {
        let candidate = |id| DownloadCandidate {
            token: JobToken {
                job_id: JobId::new(id).unwrap(),
                generation: 0,
            },
            hash: Ed2kHash([0; 16]),
            remaining_bytes: Some(1024),
            useful_sources: 0,
        };
        let mut selection = DownloadSelection {
            pending: vec![candidate(1), candidate(2), candidate(100)],
            remembered: vec![candidate(101), candidate(100)],
            ..Default::default()
        };
        let order = std::iter::from_fn(|| selection.take_for_preparation())
            .map(|(job, remembered)| (job.token.job_id.get(), remembered))
            .collect::<Vec<_>>();
        assert_eq!(order, [(100, true), (1, false), (101, true), (2, false)]);
    }

    #[test]
    fn source_bands_prioritize_useful_jobs_and_preserve_an_unknown_probe() {
        let pending = [
            (1, 0, 1024),
            (2, 1, 200),
            (3, 2, 500),
            (4, 5, 900),
            (5, 4, 450),
            (6, 0, 1),
            (7, 8, 900),
        ]
        .into_iter()
        .map(|(id, useful_sources, remaining_bytes)| DownloadCandidate {
            token: JobToken {
                job_id: JobId::new(id).unwrap(),
                generation: 0,
            },
            hash: Ed2kHash([0; 16]),
            remaining_bytes: Some(remaining_bytes),
            useful_sources,
        })
        .collect();
        let mut selection = DownloadSelection {
            pending,
            ..Default::default()
        };
        let sequence = std::iter::from_fn(|| selection.take_next())
            .map(|candidate| candidate.token.job_id.to_string())
            .collect::<Vec<_>>();
        assert_eq!(sequence, ["4", "7", "5", "1", "3", "2", "6"]);
    }

    #[tokio::test(start_paused = true)]
    async fn progress_extends_selection_but_idle_rounds_eventually_yield() {
        let mut progress = SelectionProgress::new(0);
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!progress.idle(0));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(progress.idle(0));
        assert!(!progress.idle(8192));
        tokio::time::advance(Duration::from_secs(29)).await;
        assert!(!progress.idle(8192));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(progress.idle(8192));
    }

    #[tokio::test(start_paused = true)]
    async fn queued_waiter_survives_idle_ticks_until_a_wake_or_competing_work() {
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        let token = JobToken {
            job_id: JobId::new(1).unwrap(),
            generation: 7,
        };
        let guard = core
            .download_attempts
            .try_enter(token, Ed2kHash([1; 16]))
            .unwrap();
        let shutdown = CancellationToken::new();
        let (tick, mut clock) = watch::channel(());
        assert!(
            !core
                .wait_for_queued_download(&guard, &mut clock, &shutdown)
                .await
        );
        let endpoint = (std::net::Ipv4Addr::LOCALHOST, 4662);
        core.state
            .lock()
            .await
            .active_download_peer_endpoints
            .insert(endpoint, token);
        for _ in 0..58 {
            let (retry, ()) = tokio::join!(biased;
                core.wait_for_queued_download(&guard, &mut clock, &shutdown),
                async {
                    tokio::time::advance(SOURCE_FRESHNESS).await;
                    tick.send_replace(());
                }
            );
            assert!(retry && core.download_attempts.owns(token));
        }
        core.download_attempts.wake(token);
        assert!(
            core.wait_for_queued_download(&guard, &mut clock, &shutdown)
                .await
        );
        let other = JobToken {
            job_id: JobId::new(2).unwrap(),
            generation: 1,
        };
        let next = core
            .download_attempts
            .try_prepare(other, Ed2kHash([2; 16]))
            .unwrap();
        next.mark_ready(None);
        assert!(
            !core
                .wait_for_queued_download(&guard, &mut clock, &shutdown)
                .await
        );
        drop(next);
        assert!(core.download_attempts.can_keep_idle_waiter(token));
        core.download_attempts.mark_yielding(token);
        assert!(
            !core
                .wait_for_queued_download(&guard, &mut clock, &shutdown)
                .await
        );
    }

    #[tokio::test]
    async fn metadata_preparation_uses_later_verified_local_size_without_allocating_storage() {
        use crate::tests::download_preparation::local_preparation_core;
        use md4::{Digest, Md4};

        let root = crate::unique_runtime_dir("core-later-verified-download-size");
        let (core, _) = local_preparation_core(&root, [0x71; 16], None);
        let payload = b"known local payload";
        let size = payload.len() as u64;
        let hash = Ed2kHash::from_bytes(Md4::digest(payload).into());
        let (_, created) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Ed2kLink {
                    link: format!("ed2k://|file|Sample.bin||{hash}|/"),
                },
                category: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                redownload: false,
            })
            .await
            .unwrap();
        let id = created.id;
        drop(created);
        let original = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
        assert_eq!(original.expected_size_bytes, None);
        assert_eq!(original.accepted_size_bytes, None);
        drop(original);

        let path = root.join("Sample.bin");
        std::fs::write(&path, payload).unwrap();
        let share = core
            .share_native_local_file_with_progress(&path, None, None)
            .await
            .unwrap();
        assert_eq!(share.hash, hash.to_string());
        let mut events =
            core.subscribe_download_events(crate::DownloadEventResetReason::Initial, None);

        for shutting_down in [true, false] {
            let job = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
            assert_eq!(job.expected_size_bytes, None);
            assert_eq!(job.accepted_size_bytes, Some(size));
            let guard = core.download_attempts.try_prepare(job.token, hash).unwrap();
            drop(job);
            let shutdown = CancellationToken::new();
            if shutting_down {
                shutdown.cancel();
            }
            core.prepare_download_metadata(guard, shutdown)
                .await
                .unwrap();

            let updated = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
            assert_eq!(updated.token.job_id, id);
            assert_eq!(
                updated.expected_size_bytes,
                (!shutting_down).then_some(size)
            );
            assert!(updated.selected_temp.is_none());
            assert!(updated.storage.is_none());
            drop(updated);
            if !shutting_down {
                assert!(matches!(
                    events.receiver.try_recv().as_deref(),
                    Ok(crate::DownloadEvent::Changed { download_id, .. }) if *download_id == id
                ));
            }
            assert!(matches!(
                events.receiver.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ));
            let detail = core.download_detail(id).await.unwrap().unwrap();
            assert_eq!(detail.summary.size_bytes, (!shutting_down).then_some(size));
        }
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn failed_storage_preparation_persists_manual_retry_and_preserves_the_foreign_object() {
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        let (_, created) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Content {
                    hash: "45454545454545454545454545454545".into(),
                    name: "Sample.bin".into(),
                    size_bytes: Some(16),
                },
                category: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                redownload: false,
            })
            .await
            .unwrap();
        let id = created.id;
        drop(created);
        let job = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
        let token = job.token;
        drop(job);
        let allocated = core
            .ed2k_transfers
            .start_download_job(token, &core.transfer_root, None)
            .await
            .unwrap();
        let job = allocated.as_ref().unwrap();
        let token = job.token;
        let path = job.storage.as_ref().unwrap().path.clone();
        drop(allocated);
        std::fs::write(&path, b"foreign object").unwrap();
        let mut guard = core
            .download_attempts
            .try_enter(token, "45454545454545454545454545454545".parse().unwrap())
            .unwrap();
        let (_ticks, mut clock) = watch::channel(());
        let mut events =
            core.subscribe_download_events(crate::DownloadEventResetReason::Initial, None);
        let result = core.hydrate_selected_download(&mut guard).await;
        assert!(
            core.finish_download_hydration(&guard, result, &mut clock, &CancellationToken::new())
                .await
                .is_none()
        );
        drop(guard);
        assert!(matches!(
            events.receiver.try_recv().as_deref(),
            Ok(crate::DownloadEvent::Changed { download_id, .. }) if *download_id == id
        ));
        assert!(matches!(
            events.receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        let detail = core.download_detail(id).await.unwrap().unwrap();
        assert_eq!(
            detail.summary.state,
            crate::downloads::DownloadState::Failed
        );
        assert_eq!(
            detail.failure.as_ref().unwrap().code,
            "STORAGE_PREPARATION_FAILED"
        );
        drop(detail);
        let failed = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
        assert_eq!(
            failed.storage_failure.as_ref().unwrap().code(),
            "STORAGE_PREPARATION_FAILED"
        );
        assert_eq!(failed.intent, emulebb_metadata::DownloadIntent::Started);
        drop(failed);
        assert!(
            core.ed2k_transfers
                .download_jobs_after(None, 1, true)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"foreign object");
        assert_eq!(core.download_attempts.available(), (16, 2));
        assert_eq!(
            core.start_download(id).await.unwrap(),
            crate::download_controls::DownloadChange::Changed
        );
        assert!(
            core.ed2k_transfers
                .download_job(id)
                .await
                .unwrap()
                .unwrap()
                .storage_failure
                .is_none()
        );
    }
}
