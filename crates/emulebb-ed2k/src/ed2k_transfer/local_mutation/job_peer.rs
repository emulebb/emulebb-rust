//! Retained exact-generation peer/name deltas, without manifest snapshots.
use super::*;
use crate::ed2k_transfer as transfer;
use emulebb_metadata::{JobId, JobToken, MetadataDownloadHostnameHint, MetadataDownloadPeerDelta};
use std::{net::Ipv4Addr, sync::atomic::Ordering};
use tokio_util::sync::CancellationToken;

impl LocalMutationRegistry {
    fn submit_peer_delta(
        &self,
        runtime: &transfer::Ed2kTransferRuntime,
        token: JobToken,
        delta: &MetadataDownloadPeerDelta,
        guard: transfer::store::ScopedLockGuard<JobId>,
        p2p_cancel: Option<&CancellationToken>,
        kad: Option<&transfer::buddy_source::KadDiscovery>,
    ) -> Result<oneshot::Receiver<Result<bool>>> {
        let bytes = delta.payload_bytes()?;
        ensure!(bytes <= 512 * 1024, LocalMutationError::TooLarge);
        // Both the waiting caller's bounded input and the owner's clone are
        // covered; the compact job header/publication has separate headroom.
        let charge = bytes
            .checked_mul(2)
            .and_then(|n| n.checked_add(1024 * 1024))
            .ok_or(LocalMutationError::TooLarge)?;
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        Self::reap(&mut state);
        // WHY: only explicit renaming writes a cached manifest. Hint/status/name
        // observations must remain possible without resident execution backing.
        let (resident_write, lease) = if matches!(delta, MetadataDownloadPeerDelta::Rename(_)) {
            let (write, lease) = self.residents.reserve_with(token.job_id, || {
                Self::reserve_unit(&mut state, charge, false, false)
            })?;
            (Some(write), lease)
        } else {
            (None, Self::reserve_unit(&mut state, charge, false, false)?)
        };
        let delta = delta.clone();
        let p2p_cancel = p2p_cancel.cloned();
        let kad = kad.cloned();
        let metadata = runtime.metadata.clone();
        let locks = Arc::clone(&runtime.content_locks);
        let cache = Arc::clone(&runtime.manifest_cache);
        let catalog = Arc::clone(&runtime.shared_catalog);
        let generation = Arc::clone(&runtime.shared_catalog_generation);
        let demand = Arc::clone(&runtime.shared_publish_demand_revision);
        let notify = Arc::clone(&runtime.shared_publish_demand_notify);
        let (sender, receipt) = oneshot::channel();
        #[cfg(test)]
        let publication_gate = state.publication_gate.take();
        Self::spawn_unit_reply(&mut state, lease, sender, move |_capacity| {
            let _guard = guard;
            let mut committed = false;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let job = metadata.download_job(token.job_id)?;
                if (kad.is_some()
                    || matches!(
                        &delta,
                        MetadataDownloadPeerDelta::DiscoveryBatch { .. }
                            | MetadataDownloadPeerDelta::VerifiedDirect { .. }
                            | MetadataDownloadPeerDelta::RemoveSourceById(_)
                            | MetadataDownloadPeerDelta::RemoveCallbackSource { .. }
                            | MetadataDownloadPeerDelta::ConsumeHostnameHint { .. }
                    ))
                    && job.as_ref().is_none_or(|job| job.token != token)
                {
                    return Ok(false);
                }
                let job = job.ok_or_else(|| anyhow!("missing peer callback job"))?;
                ensure!(job.token == token, "stale peer callback generation");
                let hash = job.file_hash.parse::<emulebb_kad_proto::Ed2kHash>()?;
                // Delayed source results cannot seed a different file or a
                // replacement job, even for the same user hash and address.
                if kad.as_ref().is_some_and(|source| source.file != hash) {
                    return Ok(false);
                }
                let _content =
                    transfer::store::scoped_lock(&locks, job.file_hash).blocking_lock_owned();
                if p2p_cancel
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
                {
                    return Ok(false);
                }
                let result = metadata.apply_download_peer_delta(token, &delta)?;
                committed = true;
                #[cfg(test)]
                if let Some((reached, release)) = publication_gate {
                    let _ = reached.send(());
                    let _ = release.recv();
                }
                // Also refresh a current relay when the durable identity
                // was already known. Never promote an uncommitted result.
                if let Some(source) = kad {
                    source.publish();
                }
                if let Some(name) = result.display_name {
                    if let Some(manifest) = cache
                        .blocking_lock()
                        .get_mut(&token.job_id)
                        .filter(|value| value.token == token)
                    {
                        manifest.write_with(
                            resident_write.expect("rename reserved resident credit"),
                            |manifest| {
                                manifest.display_name = name.clone();
                                Ok(())
                            },
                        )?;
                    }
                    let mut catalog = catalog.blocking_write();
                    let mut changed = false;
                    catalog.update_by_hash(&hash, |entry| {
                        if !entry.verified_complete && entry.display_name != name {
                            entry.display_name = name.clone();
                            changed = true;
                        }
                    });
                    if changed {
                        generation.fetch_add(1, Ordering::AcqRel);
                    }
                    drop(catalog);
                    demand.fetch_add(1, Ordering::AcqRel);
                    notify.notify_waiters();
                }
                Ok(result.changed)
            }));
            let (result, outcome) = match result {
                Ok(Ok(changed)) => (Ok(changed), 0),
                Ok(Err(error)) if committed => {
                    tracing::error!(%error, "peer delta committed but publication failed");
                    (Err(LocalMutationError::Committed.into()), 1)
                }
                Ok(Err(error)) => (Err(error), 0),
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            (result, outcome)
        });
        Ok(receipt)
    }
}
impl transfer::Ed2kTransferRuntime {
    pub(in crate::ed2k_transfer) async fn apply_peer_delta(
        &self,
        token: JobToken,
        delta: MetadataDownloadPeerDelta,
    ) -> Result<bool> {
        self.apply_peer_delta_checked(token, delta, None, None)
            .await
    }

    /// Consume a pending file-link hostname using the P2P generation that resolved it.
    pub async fn consume_download_hostname_hint(
        &self,
        token: JobToken,
        hint: MetadataDownloadHostnameHint,
        accepted_ipv4: Option<Ipv4Addr>,
        p2p_cancel: CancellationToken,
    ) -> Result<bool> {
        self.apply_peer_delta_checked(
            token,
            MetadataDownloadPeerDelta::ConsumeHostnameHint {
                hint,
                accepted_ipv4,
            },
            Some(&p2p_cancel),
            None,
        )
        .await
    }

    pub(in crate::ed2k_transfer) async fn apply_peer_delta_checked(
        &self,
        token: JobToken,
        delta: MetadataDownloadPeerDelta,
        p2p_cancel: Option<&CancellationToken>,
        kad: Option<&transfer::buddy_source::KadDiscovery>,
    ) -> Result<bool> {
        #[cfg(test)]
        let admission_start = std::time::Instant::now();
        let mut priority = None;
        loop {
            if p2p_cancel.is_some_and(CancellationToken::is_cancelled) {
                return Ok(false);
            }
            let capacity_revision = self.local_mutations.capacity_revision();
            let Some(guard) = wait_for_admission(p2p_cancel, self.lock_manifest(token)).await
            else {
                return Ok(false);
            };
            let submitted = self
                .local_mutations
                .submit_peer_delta(self, token, &delta, guard, p2p_cancel, kad);
            match submitted {
                Ok(receipt) => {
                    drop(priority.take());
                    // Once admitted, observe the real commit even if the
                    // request is cancelled while its worker is running.
                    #[cfg(test)]
                    let admission_wait = admission_start.elapsed();
                    let changed = receipt.await.map_err(|_| LocalMutationError::Unknown)??;
                    #[cfg(test)]
                    discovery_tests::record_receipt(&delta, changed, admission_wait);
                    #[cfg(feature = "packet-diagnostics")]
                    emit_discovery_writes(token, &delta, changed);
                    return Ok(changed);
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<LocalMutationError>(),
                        Some(LocalMutationError::Busy)
                    ) =>
                {
                    let wait = self
                        .local_mutations
                        .wait_for_durable_capacity(capacity_revision, &mut priority);
                    let Some(result) = wait_for_admission(p2p_cancel, wait).await else {
                        return Ok(false);
                    };
                    result?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

async fn wait_for_admission<T>(
    cancel: Option<&CancellationToken>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let Some(cancel) = cancel else {
        return Some(work.await);
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        result = work => Some(result),
    }
}

#[cfg(feature = "packet-diagnostics")]
fn emit_discovery_writes(token: JobToken, delta: &MetadataDownloadPeerDelta, changed: bool) {
    let emit =
        |source: &emulebb_metadata::MetadataTransferSource,
         discovery_source: Option<emulebb_metadata::DownloadDiscoverySource>| {
            emulebb_diagnostics::emit_kad_overlap_fixture(
                "sched",
                "discovered_source_write",
                || {
                    (
                        serde_json::json!({"downloadId": token.job_id.to_string(), "peer": format!("{}:{}", source.ip, source.tcp_port)}),
                        serde_json::json!({"generation": token.generation, "changed": changed, "discoverySource": discovery_source.map(|value| value as u8)}),
                    )
                },
            );
        };
    match delta {
        MetadataDownloadPeerDelta::DiscoveredSource {
            source,
            discovery_source,
            ..
        } => emit(source, *discovery_source),
        MetadataDownloadPeerDelta::DiscoveryBatch { sources, .. } if changed => {
            for row in sources {
                emit(&row.source, row.discovery_source);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod discovery_tests;
#[cfg(test)]
mod tests;
