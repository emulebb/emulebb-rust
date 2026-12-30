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
        Box::pin(self.choose(peer, identity, boundary))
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
    ) -> Option<Vec<Candidate>> {
        let runtime = &self.core.ed2k_transfers;
        let registry = &state.download_source_registry;
        let primary = state.transfers.get(&self.file)?;
        let source =
            registry.sole_candidate_source_by_endpoint(endpoint, Some(identity), self.file)?;
        if !self.route_current(endpoint.into(), identity)
            || primary.job_token() != self.primary
            || primary.stopped
            || state.active_download_peer_endpoints.get(&endpoint) != Some(&self.primary)
            || registry.source_lease_id(&source, self.file)? != *self.leases.get(&endpoint)?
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
        let mut targets = Vec::new();
        for candidate in registry.swap_targets_for_peer(&source, self.file).take(8) {
            let hash = candidate.file_hash;
            let peer = &candidate.source;
            let Some(target) = state.transfers.get(&hash) else {
                continue;
            };
            let token = target.job_token();
            if !matches!(target.state.as_str(), "queued" | "downloading")
                || target.stopped
                || target.completed_bytes >= target.size_bytes
                || peer.low_id
                || source_endpoint_key(peer) != endpoint
                || (boundary == Ed2kPeerFileBoundary::Contended && peer.user_hash != Some(identity))
                || download_source_registry::is_stale(candidate, now)
                || !self.core.download_attempts.owns(token)
                || runtime.download_yield_requested(token)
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
            targets.push(Candidate {
                remaining: target.size_bytes - target.completed_bytes,
                token,
                hash,
                size: target.size_bytes,
            });
        }
        targets.sort_unstable_by_key(|candidate| (candidate.remaining, candidate.token.job_id));
        Some(targets)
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
        let candidates = {
            let state = self.core.state.lock().await;
            self.candidates(&state, endpoint, identity, boundary, Instant::now())?
        };
        if candidates.is_empty() {
            return None;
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
        } in candidates.into_iter().take(4)
        {
            if boundary == Ed2kPeerFileBoundary::Contended
                && !runtime
                    .download_source_has_rare_part(token, identity)
                    .await
                    .ok()?
            {
                continue;
            }
            if runtime
                .download_scheduling_state(token)
                .await
                .ok()??
                .yielding
            {
                continue;
            }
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
            if !state
                .download_source_registry
                .reserve_peer_handoff(endpoint, lease_id, hash, now)
            {
                return None;
            }
            return Some(Ed2kPeerFileChoice {
                file,
                permit,
                cancel,
                loan,
            });
        }
        None
    }
}
