//! Late file selection on an already admitted direct socket. The physical
//! lease never leaves the original attempt. The borrower must already own
//! storage and an active execution, so a switch cannot bypass the scheduler.
use super::*;
use crate::download_source_registry::DownloadSourceLeaseId;
use emulebb_ed2k::ed2k_tcp::{Ed2kPeerFileBoundary, Ed2kPeerFileChoice, Ed2kPeerFileSelector};
use emulebb_metadata::JobToken;

pub(super) struct DirectFileSelector {
    pub core: EmulebbCore,
    pub network: Arc<Ed2kNetworkConfig>,
    pub primary: JobToken,
    pub file: Ed2kHash,
    pub leases: HashMap<(Ipv4Addr, u16), DownloadSourceLeaseId>,
}

#[derive(Default)]
struct Candidates {
    active: Vec<Candidate>,
    waiting: Option<(JobToken, Ed2kHash)>,
}

struct Candidate {
    remaining: u64,
    token: JobToken,
    hash: Ed2kHash,
    size: u64,
}

impl Ed2kPeerFileSelector for DirectFileSelector {
    fn route_current(&self, peer: SocketAddr, identity: [u8; 16]) -> bool {
        let SocketAddr::V4(peer) = peer else {
            return false;
        };
        emulebb_metadata::has_usable_peer_user_hash(&identity)
            && identity != self.network.user_hash
            && self
                .core
                .admitted_ed2k_network()
                .is_some_and(|current| Arc::ptr_eq(&self.network, &current))
            && !self.network.ip_filter.is_filtered(*peer.ip())
            && !self
                .core
                .ed2k_transfers
                .is_client_banned(Some(*peer.ip()), Some(&identity))
    }

    fn select(
        &self,
        peer: SocketAddr,
        identity: [u8; 16],
        boundary: Ed2kPeerFileBoundary,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Ed2kPeerFileChoice>> + Send + '_>>
    {
        Box::pin(async move {
            let choice = self.choose(peer, identity, boundary).await;
            if choice.is_none() {
                tracing::trace!(job_id = %self.primary.job_id, ?boundary, "no eligible peer handoff");
            }
            choice
        })
    }
}

impl DirectFileSelector {
    fn candidates(
        &self,
        state: &CoreState,
        endpoint: (Ipv4Addr, u16),
        identity: [u8; 16],
        boundary: Ed2kPeerFileBoundary,
        now: Instant,
    ) -> Option<Candidates> {
        let runtime = &self.core.ed2k_transfers;
        let registry = &state.download_source_registry;
        let primary = state.transfers.get(&self.file)?;
        let lease = *self.leases.get(&endpoint)?;
        let source =
            registry.sole_candidate_source_by_endpoint(endpoint, Some(identity), self.file)?;
        if !self.route_current(endpoint.into(), identity)
            || primary.job_token() != self.primary
            || primary.stopped
            || state.active_download_peer_endpoints.get(&endpoint) != Some(&self.primary)
            || registry.source_lease_id(&source, self.file)? != lease
            || !self.core.download_attempts.owns(self.primary)
            || runtime.download_yield_requested(self.primary)
        {
            return None;
        }
        if boundary == Ed2kPeerFileBoundary::Contended
            && !runtime.has_saturated_download_backup(
                self.primary,
                primary.size_bytes,
                endpoint.into(),
                identity,
            )
        {
            return None;
        }
        let mut targets = Candidates::default();
        let waiting = registry.waiting_job(endpoint, lease);
        for candidate in registry.swap_targets_for_peer(&source, self.file).take(8) {
            let hash = candidate.file_hash;
            let peer = &candidate.source;
            let resident = state.transfers.get(&hash);
            let token = match resident {
                Some(target)
                    if matches!(target.state.as_str(), "queued" | "downloading")
                        && !target.stopped
                        && target.completed_bytes < target.size_bytes =>
                {
                    target.job_token()
                }
                Some(_) => continue,
                None => match waiting {
                    Some((token, file))
                        if file == hash && boundary == Ed2kPeerFileBoundary::Completed =>
                    {
                        token
                    }
                    _ => continue,
                },
            };
            if peer.low_id
                || source_endpoint_key(peer) != endpoint
                || (boundary == Ed2kPeerFileBoundary::Contended && peer.user_hash != Some(identity))
                || download_source_registry::is_stale(candidate, now)
                || self.core.has_download_route(token, endpoint)
                || registry.reask_ready(token, peer, hash)
                || !runtime.can_engage_file_source(registry.leased_peer_count_for_file(hash))
                || registry
                    .endpoint_retry_delay(
                        now,
                        ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN,
                        peer,
                        hash,
                        token.job_id,
                    )
                    .is_some()
                || state.ed2k_dead_sources.is_dead_source(now, hash, peer)
            {
                continue;
            }
            let Some(target) = resident else {
                targets.waiting = Some((token, hash));
                continue;
            };
            if !self.core.download_attempts.owns(token)
                || !runtime.can_borrow_download_peer(token, hash)
            {
                continue;
            }
            targets.active.push(Candidate {
                remaining: target.size_bytes - target.completed_bytes,
                token,
                hash,
                size: target.size_bytes,
            });
        }
        targets
            .active
            .sort_unstable_by_key(|candidate| (candidate.remaining, candidate.token.job_id));
        Some(targets)
    }

    /// At a clean completion only, give one queued job a short chance at
    /// ordinary scheduler admission. Idle sockets never wait for capacity.
    async fn request_borrower(
        &self,
        token: JobToken,
        hash: Ed2kHash,
    ) -> Option<(JobToken, tokio::sync::oneshot::Sender<()>)> {
        use crate::download_attempts::HandoffRequest;
        use tokio::sync::oneshot;
        use tokio::time::{Instant, timeout_at};

        let attempts = &self.core.download_attempts;
        // Leave room for the final lease checks inside the TCP selector's
        // existing 250 ms budget. No admission can extend that outer bound.
        let deadline = Instant::now() + std::time::Duration::from_millis(200);
        let remaining = {
            let job = timeout_at(
                deadline,
                self.core.ed2k_transfers.download_job(token.job_id),
            )
            .await
            .inspect_err(|_| {
                tracing::debug!(job_id = %token.job_id, "peer reuse timed out reading the queued job");
            })
            .ok()?
            .ok()??;
            if job.token != token
                || job.file_hash.parse::<Ed2kHash>().ok()? != hash
                || job.intent != emulebb_metadata::DownloadIntent::Started
                || job.removed_at_s.is_some()
                || job.storage_failure.is_some()
                || job.payload_verified
            {
                return None;
            }
            job.expected_size_bytes?
                .saturating_sub(job.checkpointed_bytes)
        };
        let (admitted, ready) = oneshot::channel();
        let (claim, claimed) = oneshot::channel();
        let request = HandoffRequest {
            token,
            hash,
            remaining,
            deadline,
            admitted,
            claimed,
        };
        if !attempts.request_handoff(self.primary, request).await {
            tracing::debug!(job_id = %token.job_id, "declined peer reuse before scheduler admission");
            return None;
        }
        let borrower = match timeout_at(deadline, ready).await {
            Ok(Ok(borrower)) => borrower,
            result => {
                tracing::debug!(job_id = %token.job_id, timed_out = result.is_err(), "peer reuse admission ended without an owner");
                return None;
            }
        };
        Some((borrower, claim))
    }

    async fn choose(
        &self,
        peer: SocketAddr,
        identity: [u8; 16],
        boundary: Ed2kPeerFileBoundary,
    ) -> Option<Ed2kPeerFileChoice> {
        let SocketAddr::V4(addr) = peer else {
            return None;
        };
        let endpoint = (*addr.ip(), addr.port());
        let lease_id = *self.leases.get(&endpoint)?;
        let mut candidates = {
            let state = self.core.state.lock().await;
            self.candidates(&state, endpoint, identity, boundary, Instant::now())?
        };
        let mut claim = None;
        if candidates.active.is_empty() {
            let (token, hash) = candidates.waiting?;
            tracing::debug!(job_id = %token.job_id, "requesting peer reuse for a queued download");
            let (borrower, sender) = self.request_borrower(token, hash).await?;
            let state = self.core.state.lock().await;
            candidates = self.candidates(&state, endpoint, identity, boundary, Instant::now())?;
            candidates
                .active
                .retain(|c| c.token == borrower && c.hash == hash);
            claim = Some(sender);
        }
        let runtime = &self.core.ed2k_transfers;
        // Only the primary's first, empty request window may give up a
        // contended slot. Do not infer scarcity from file popularity.
        if boundary == Ed2kPeerFileBoundary::Contended {
            let donor = runtime
                .download_scheduling_state(self.primary)
                .await
                .ok()??;
            if donor.acquiring_rare || donor.endgame || donor.yielding {
                return None;
            }
        }
        for Candidate {
            token, hash, size, ..
        } in candidates.active.into_iter().take(4)
        {
            if boundary == Ed2kPeerFileBoundary::Contended
                && !runtime
                    .download_source_has_rare_part(token, identity)
                    .await
                    .ok()?
            {
                continue;
            }
            // Only the donor can lose a useful slot. Ranking the borrower's
            // piece frequencies here could reject a valid switch on a busy
            // manifest lock. Both candidate checks fence its live session.
            let Some(permit) = runtime
                .download_source_permit(token, hash, size)
                .await
                .ok()?
            else {
                continue;
            };
            // None of the async reads holds Core state. Recheck the actual
            // socket owner, route, budgets and intent at reservation time.
            let mut state = self.core.state.lock().await;
            let now = Instant::now();
            if !permit.admits(hash, size)
                || !self
                    .candidates(&state, endpoint, identity, boundary, now)?
                    .active
                    .iter()
                    .any(|c| (c.token, c.hash, c.size) == (token, hash, size))
            {
                return None;
            }
            let file = Ed2kPeerDownloadFile {
                job_token: token,
                file_hash: hash,
                file_size: size,
                display_name: state.transfers.get(&hash)?.name.clone(),
                current_source_count: state
                    .download_source_registry
                    .candidate_count_for_file(now, hash),
            };
            let (cancel, loan) = self
                .core
                .download_attempts
                .begin_peer_handoff(self.primary, token)?;
            let reservation = state
                .download_source_registry
                .reserve_peer_handoff(endpoint, lease_id, hash, now)?;
            if let Some(sender) = claim {
                sender.send(()).ok()?;
            }
            tracing::debug!(
                job_id = %self.primary.job_id,
                borrower = %token.job_id,
                "reserved direct peer for a second download"
            );
            return Some(Ed2kPeerFileChoice {
                file,
                permit,
                cancel,
                loan,
                reservation,
            });
        }
        None
    }
}
