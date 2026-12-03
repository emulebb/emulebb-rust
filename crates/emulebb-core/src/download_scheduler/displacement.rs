//! One rare-opportunity displacement, with actual owner retirement accounting.
use super::*;
use crate::download_preparation::DownloadPreparation;
use emulebb_ed2k::ed2k_transfer::Ed2kRarePartOpportunity;
use emulebb_metadata::JobToken;
use std::{sync::Arc, time::Instant};

impl EmulebbCore {
    async fn ready_source_opportunity(
        &self,
        entry: &ReadyDownload,
    ) -> Option<Ed2kRarePartOpportunity> {
        let (file_size, peer, user_hash, available_parts, observed_at) = match &entry.source {
            DownloadPreparation::Direct(source) => {
                let availability = source.peer.availability();
                (
                    source.peer.file_size(),
                    availability.peer,
                    availability.user_hash,
                    Arc::clone(&availability.available_parts),
                    availability.observed_at,
                )
            }
            DownloadPreparation::Callback(source) => (
                source.file_size,
                source.peer,
                source.user_hash,
                Arc::clone(&source.available_parts),
                source.observed_at,
            ),
            _ => return None,
        };
        match self
            .ed2k_transfers
            .download_live_source_rare_opportunity(
                entry.guard.token(),
                file_size,
                peer,
                user_hash,
                available_parts,
                observed_at,
            )
            .await
        {
            Ok(opportunity) => opportunity,
            Err(error) => {
                tracing::debug!(job_id=%entry.guard.token().job_id,%error,"ready scarcity observation unavailable");
                None
            }
        }
    }

    pub(super) async fn prepare_ready_source_opportunity(&self, entry: &mut ReadyDownload) -> bool {
        let opportunity = self.ready_source_opportunity(entry).await;
        match &mut entry.source {
            DownloadPreparation::Direct(source) => source.peer.set_rare_opportunity(opportunity),
            DownloadPreparation::Callback(source) => source.rare_opportunity = opportunity,
            _ => {}
        }
        opportunity.is_some()
    }

    pub(super) async fn displace_ordinary_download(
        &self,
        ready: &ReadyDownload,
        shutdown: &CancellationToken,
    ) {
        let owners = self.download_attempts.displacement_owners();
        // A requested stop/yield owns its slot until the producer and checkpoint
        // receipt finish. Do not displace more jobs while that owner drains.
        if owners.iter().any(|owner| {
            owner.draining || self.ed2k_transfers.download_yield_requested(owner.token)
        }) {
            return;
        }
        let mut candidate: Option<(Instant, JobToken, u64)> = None;
        for owner in owners
            .into_iter()
            .filter(|owner| !owner.protected_readiness)
        {
            let Ok(Some(state)) = self
                .ed2k_transfers
                .download_scheduling_state(owner.token)
                .await
            else {
                continue;
            };
            if state.yielding {
                return;
            }
            if state.acquiring_rare || state.endgame {
                continue;
            }
            let last = state.last_payload_at.unwrap_or(owner.selected_at);
            if candidate.as_ref().is_none_or(|(previous, token, _)| {
                (last, owner.token.job_id) < (*previous, token.job_id)
            }) {
                candidate = Some((last, owner.token, state.session_bytes));
            }
        }
        let Some((_, token, bytes)) = candidate else {
            return;
        };
        let prepared_opportunity = match &ready.source {
            DownloadPreparation::Direct(source) => source.peer.rare_opportunity(),
            DownloadPreparation::Callback(source) => source.rare_opportunity,
            _ => None,
        };
        if prepared_opportunity.is_none()
            || self.ready_source_opportunity(ready).await != prepared_opportunity
            || shutdown.is_cancelled()
            || ready.guard.cancellation().is_cancelled()
            || ready
                .deadline()
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return;
        }
        match self
            .ed2k_transfers
            .request_download_yield(token, bytes)
            .await
        {
            Ok(true) => {
                self.download_attempts.mark_yielding(token);
            }
            Ok(false) => {}
            Err(error) => {
                tracing::debug!(job_id=%token.job_id,%error,"download displacement deferred")
            }
        }
    }
}
