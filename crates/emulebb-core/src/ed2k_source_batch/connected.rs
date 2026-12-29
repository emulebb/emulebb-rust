//! The connected TCP inbox owns writes. A single download task owns the
//! outstanding frame so a silent hash cannot withhold unrelated replies.

use super::{
    ClaimedConnectedServerSourceBatch, DownloadSourceTarget,
    ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES, claim_connected_server_source_batch, frame_due,
    is_server_source_batch_transfer_candidate,
};
use crate::{EmulebbCore, drop_self_sources, source_allowed_by_policy};
use anyhow::Result;
use emulebb_ed2k::ed2k_server::{
    Ed2kFoundSource, Ed2kServerSourceBatch, Ed2kServerSourceSearchResult,
    emit_server_source_result_applied,
};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{DownloadDiscoverySource, JobId};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const PENDING_LIMIT: usize = 4 * ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES;

#[derive(Default)]
pub(crate) struct ConnectedSourceWalk {
    after: Option<JobId>,
}

impl ConnectedSourceWalk {
    /// Retain scalar identities only. Limit the scan independently of the
    /// library size, including short byte-capped pages and one wrap.
    async fn pending(
        &self,
        core: &EmulebbCore,
    ) -> Result<(Vec<(Ed2kHash, DownloadSourceTarget)>, Option<JobId>)> {
        let mut after = self.after;
        let mut wrapped = false;
        let mut files = Vec::new();
        let mut left = PENDING_LIMIT;
        for _ in 0..3 {
            let page = core
                .ed2k_transfers
                .download_jobs_after(after, left, true)
                .await?;
            if page.is_empty() {
                if wrapped || self.after.is_none() || after.is_none() {
                    break;
                }
                after = None;
                wrapped = true;
                continue;
            }
            for job in page.iter() {
                if wrapped && Some(job.token.job_id) > self.after {
                    return Ok((files, after));
                }
                after = Some(job.token.job_id);
                left -= 1;
                let Some(size_bytes) = job.expected_size_bytes else {
                    continue;
                };
                // Full byte coverage can still be waiting on the final rehash.
                if job.payload_verified || job.checkpointed_bytes >= size_bytes {
                    continue;
                }
                let hash = job.file_hash.parse()?;
                if core.download_attempts.may_discover(job.token, hash) {
                    files.push((
                        hash,
                        DownloadSourceTarget {
                            token: job.token,
                            hash: job.file_hash.clone(),
                            size_bytes,
                        },
                    ));
                }
            }
            if left == 0 || self.after.is_none() {
                break;
            }
        }
        Ok((files, after))
    }

    pub(crate) async fn claim(
        &mut self,
        core: &EmulebbCore,
        current: &DownloadSourceTarget,
        hash: Ed2kHash,
        flags: Option<u32>,
        now: Instant,
    ) -> Result<ClaimedConnectedServerSourceBatch> {
        if !frame_due(&*core.state.lock().await, now) {
            return Ok(ClaimedConnectedServerSourceBatch::empty(now));
        }
        let (pending, scanned_to) = self.pending(core).await?;
        let mut state = core.state.lock().await;
        let batch =
            claim_connected_server_source_batch(&mut state, current, hash, flags, now, &pending);
        // A full frame can have unused jobs at the end of the page. Resume
        // after the last one selected, never after the page's unconsumed tail.
        self.after = if batch.targets.len() == ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES {
            pending
                .iter()
                .rev()
                .find(|(file, _)| *file != hash && batch.transfers.contains_key(file))
                .map_or(scanned_to, |(_, target)| Some(target.token.job_id))
        } else {
            scanned_to
        };
        Ok(batch)
    }
}

impl EmulebbCore {
    pub(crate) async fn connected_source_results(
        &self,
        session: Ed2kServerSourceBatch,
        flags: Option<u32>,
        current: &DownloadSourceTarget,
        hash: Ed2kHash,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Vec<Ed2kFoundSource> {
        let Ok(mut walk) = Arc::clone(&self.ed2k_connected_source_walk).try_lock_owned() else {
            return Vec::new();
        };
        if cancel.is_cancelled() || !frame_due(&*self.state.lock().await, Instant::now()) {
            return Vec::new();
        }
        let core = self.clone();
        let current = current.clone();
        let cancel = cancel.child_token();
        let (send, receive) = oneshot::channel();
        self.ed2k_download_tasks.spawn(move |shutdown| async move {
            if shutdown.is_cancelled() || cancel.is_cancelled() {
                return;
            }
            let batch = match walk
                .claim(&core, &current, hash, flags, Instant::now())
                .await
            {
                Ok(batch) => batch,
                Err(error) => {
                    tracing::warn!(%error, "connected source discovery deferred");
                    return;
                }
            };
            if batch.targets.is_empty() {
                return;
            }
            // The requester can use its own reply immediately. The supervisor
            // retains the other downloads and all unsent reservations through
            // network shutdown. The walk lock bounds this to one task.
            let reply = batch.transfers.contains_key(&hash).then_some(send);
            let work =
                core.run_connected_source_batch(session, &batch, hash, reply, timeout, &cancel);
            tokio::pin!(work);
            tokio::select! {
                () = shutdown.cancelled() => {
                    cancel.cancel();
                    work.await;
                },
                () = &mut work => {}
            }
        });
        receive.await.unwrap_or_default()
    }

    pub(crate) async fn run_connected_source_batch(
        &self,
        mut session: Ed2kServerSourceBatch,
        batch: &ClaimedConnectedServerSourceBatch,
        current: Ed2kHash,
        mut reply: Option<oneshot::Sender<Vec<Ed2kFoundSource>>>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) {
        for target in &batch.targets {
            let hash = target.file_hash;
            let job = &batch.transfers[&hash];
            if cancel.is_cancelled() {
                break;
            }
            if !self.download_attempts.may_discover(job.token, hash) {
                continue;
            }
            match self
                .ed2k_transfers
                .download_source_permit(job.token, hash, job.size_bytes)
                .await
            {
                Ok(Some(permit)) => session.admit(hash, permit),
                Ok(None) => {}
                Err(error) => tracing::debug!(%hash, %error, "source request admission deferred"),
            }
        }

        let mut unsent = Vec::new();
        let outcome = session
            .search(
                &batch.targets,
                timeout,
                cancel,
                &mut unsent,
                |hash, result| {
                    let sender = if hash == current { reply.take() } else { None };
                    async move {
                        if cancel.is_cancelled() {
                            return;
                        }
                        let Some(job) = batch.transfers.get(&hash) else {
                            return;
                        };
                        match self.apply_connected_source_reply(job, hash, result, hash != current, cancel).await {
                            Ok(sources) => {
                                if let Some(sender) = sender {
                                    let _ = sender.send(sources);
                                }
                            }
                            Err(error) => tracing::warn!(%hash, %error, "could not apply connected source reply"),
                        }
                    }
                },
            )
            .await;
        if !unsent.is_empty() {
            batch.release_unsent(&mut *self.state.lock().await, &unsent);
        }
        if let Err(error) = outcome {
            tracing::warn!(target_count = batch.targets.len(), %error,
                "connected server source discovery interrupted");
        }
    }

    async fn apply_connected_source_reply(
        &self,
        job: &DownloadSourceTarget,
        hash: Ed2kHash,
        mut result: Ed2kServerSourceSearchResult,
        secondary: bool,
        cancel: &CancellationToken,
    ) -> Result<Vec<Ed2kFoundSource>> {
        let Some(network) = self.admitted_ed2k_network() else {
            return Ok(Vec::new());
        };
        let count = result.sources.len();
        let mut sources = std::mem::take(&mut result.sources);
        let bans = self.ed2k_transfers.ban_store();
        sources.retain(|source| source_allowed_by_policy(source, &network.ip_filter, &bans));
        drop_self_sources(&mut sources, &self.own_ed2k_source_identity(&network));
        let Some(permit) = self
            .ed2k_transfers
            .download_source_permit(job.token, hash, job.size_bytes)
            .await?
        else {
            return Ok(Vec::new());
        };
        let registered = {
            let mut state = self.state.lock().await;
            if cancel.is_cancelled()
                || !permit.admits(hash, job.size_bytes)
                || !self.download_attempts.may_discover(job.token, hash)
                || state.transfers.get(&hash).is_some_and(|active| {
                    active.job_token() != job.token
                        || !is_server_source_batch_transfer_candidate(active)
                })
            {
                return Ok(Vec::new());
            }
            // A cold job has no execution to retire in-memory peer state.
            // Keep its source on the job until normal preparation probes it.
            (!secondary || self.download_attempts.owns_observation(job.token))
                .then(|| Self::register_source_candidates_locked(&mut state, hash, &sources))
        };
        if let Some((before, after)) = registered {
            emit_server_source_result_applied(&result, hash, count, before, after);
        }
        if secondary && !sources.is_empty() {
            self.remember_ed2k_sources(
                job.token,
                &sources,
                Some(DownloadDiscoverySource::ServerTcp),
            )
            .await?;
            if self.download_attempts.owns_observation(job.token) {
                self.download_attempts.wake(job.token);
            } else {
                // Coalesced wake for an idle scheduler. No per-job waiter.
                self.download_attempts.changed.notify_one();
            }
        }
        Ok(sources)
    }
}
