//! Apply one captured job at a time. A sent packet keeps its cooldown
//! independently of the subsequent fate of any download in the frame.
use super::{DownloadSourceTarget, Ed2kUdpSourceBatch, is_server_source_batch_transfer_candidate};
use crate::{Ed2kNetworkConfig, EmulebbCore, drop_self_sources, source_allowed_by_policy};
use anyhow::Result;
use emulebb_ed2k::ed2k_server::{
    Ed2kFoundSource, Ed2kUdpSourceSearchResult, emit_server_udp_source_result_applied,
};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::DownloadDiscoverySource;
use tokio_util::sync::CancellationToken;

impl EmulebbCore {
    /// Only a sibling persists here. The initiating job writes its merged set
    /// once, with the first discovery mechanism for each route-aware identity.
    pub(super) async fn settle_server_source_reply(
        &self,
        network: &Ed2kNetworkConfig,
        job: &DownloadSourceTarget,
        hash: Ed2kHash,
        sources: &mut Vec<Ed2kFoundSource>,
        sibling: Option<DownloadDiscoverySource>,
        cancel: &CancellationToken,
    ) -> Result<Option<(usize, usize)>> {
        if cancel.is_cancelled() || !self.download_attempts.may_discover(job.token, hash) {
            return Ok(None);
        }
        let bans = self.ed2k_transfers.ban_store();
        sources.retain(|source| {
            source.file_hash == hash && source_allowed_by_policy(source, &network.ip_filter, &bans)
        });
        drop_self_sources(sources, &self.own_ed2k_source_identity(network));
        let Some(permit) = self
            .ed2k_transfers
            .download_source_permit(job.token, hash, job.size_bytes)
            .await?
        else {
            return Ok(None);
        };
        if let Some(origin) = sibling
            && !self
                .ed2k_transfers
                .remember_discovered_sources(job.token, hash, sources, |_| Some(origin), cancel)
                .await?
        {
            return Ok(None);
        }
        let registered = {
            // A pause or replacement can win during the write. Recheck the
            // captured revision inside the registry mutation, with no I/O.
            let mut state = self.state.lock().await;
            if cancel.is_cancelled()
                || !permit.admits(hash, job.size_bytes)
                || !self.download_attempts.may_discover(job.token, hash)
                || state.transfers.get(&hash).is_some_and(|active| {
                    active.job_token() != job.token
                        || !is_server_source_batch_transfer_candidate(active)
                })
            {
                return Ok(None);
            }
            // A cold job has no execution to retire in-memory peer state.
            (sibling.is_none() || self.download_attempts.owns_observation(job.token))
                .then(|| Self::register_source_candidates_locked(&mut state, hash, sources))
        };
        if sibling.is_some() && !sources.is_empty() {
            if self.download_attempts.owns_observation(job.token) {
                self.download_attempts.wake(job.token);
            } else {
                self.download_attempts.changed.notify_one();
            }
        }
        Ok(registered)
    }

    pub(crate) async fn apply_udp_source_results(
        &self,
        network: &Ed2kNetworkConfig,
        batch: &Ed2kUdpSourceBatch,
        current: Ed2kHash,
        replies: impl IntoIterator<Item = (Ed2kHash, Vec<Ed2kUdpSourceSearchResult>)>,
        cancel: &CancellationToken,
        mut accept: impl FnMut(Vec<Ed2kFoundSource>),
    ) -> Result<()> {
        let mut primary_error = None;
        for (hash, results) in replies {
            let Some(job) = batch.transfers.get(&hash) else {
                continue;
            };
            let sibling = (hash != current).then_some(DownloadDiscoverySource::ServerUdp);
            for mut result in results {
                if cancel.is_cancelled() {
                    break;
                }
                let count = result.sources.len();
                match self
                    .settle_server_source_reply(
                        network,
                        job,
                        hash,
                        &mut result.sources,
                        sibling,
                        cancel,
                    )
                    .await
                {
                    Ok(Some((before, after))) => {
                        // Preserve the UDP receive trace through this exact registry change.
                        emit_server_udp_source_result_applied(&result, hash, count, before, after);
                        if hash == current {
                            accept(result.sources);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%hash, job_id = job.token.job_id.get(), generation = job.token.generation,
                            server = %result.server_endpoint, %error, "could not apply UDP source reply");
                        if hash == current {
                            primary_error.get_or_insert(error);
                        }
                    }
                }
            }
        }
        primary_error.map_or(Ok(()), Err)
    }
}
