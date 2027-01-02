//! Retained physical validation for independent verified download payloads.
use super::*;
use crate::ed2k_transfer as transfer;
use emulebb_metadata::{
    DownloadJobStorage, JobId, JobToken, MetadataDownloadPayload, MetadataStore,
};

// Within the existing 2 MiB long-filesystem sublimit. Provider pages account
// text twice and native paths at least four times; their live representation
// plus one exact snapshot recheck and path/probe scratch fit this workspace.
const WORKSPACE: usize = 2 * 1024 * 1024;
pub(in crate::ed2k_transfer) enum PartialCheck {
    Allocation,
    Peer { verified_end: u64 },
    Source,
}

#[derive(Debug)]
pub(in crate::ed2k_transfer) enum PartialBacking {
    Offline,
    Owned,
    Unreadable,
    LostAfter(u64),
    Readable(u64),
}

pub(in crate::ed2k_transfer) enum Request<'a> {
    Page(Option<JobId>, usize),
    Eligibility(&'a [[u8; 16]]),
    PartialAllocation(JobToken, PartialCheck),
}
enum OwnedRequest {
    Page(Option<JobId>, usize),
    Eligibility(Vec<[u8; 16]>),
    PartialAllocation(JobToken, PartialCheck),
}
#[derive(Debug)]
pub(in crate::ed2k_transfer) struct PayloadPage {
    pub entries: Vec<transfer::Ed2kSharedEntry>,
    pub cursor: Option<JobId>,
    pub(super) _lease: CapacityLease,
}
#[derive(Debug)]
pub(in crate::ed2k_transfer) enum Output {
    Page(PayloadPage),
    PartialAllocation(PartialBacking),
    Eligibility(
        Option<Vec<(bool, Option<emulebb_metadata::MetadataPartialOffer>)>>,
        CapacityLease,
    ),
}

/// No SQL connection or catalog lock is held during these native operations.
/// A matching byte fingerprint is serving evidence, never deletion authority.
pub(super) struct PhysicalProof {
    normalized: std::path::PathBuf,
    evidence: emulebb_metadata::NativeFileIdentityEvidence,
}
impl PhysicalProof {
    pub(super) fn admit(
        self,
        metadata: &MetadataStore,
        candidate: &MetadataDownloadPayload,
    ) -> Result<bool> {
        metadata.admit_download_payload(candidate, &self.normalized, self.evidence)
    }
}
pub(super) fn physical_proof(candidate: &MetadataDownloadPayload) -> Result<Option<PhysicalProof>> {
    if super::job_storage::validate_storage(&candidate.storage).is_err() {
        return Ok(None);
    }
    let path =
        crate::long_path::long_path(&candidate.storage.path).join(transfer::PAYLOAD_FILE_NAME);
    let file = match transfer::ingest::open_regular_file_without_follow(&path) {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    let opened = file.metadata()?;
    let Some(current) = transfer::ingest::native_file_fingerprint_from_handle(&file, &opened)
    else {
        return Ok(None);
    };
    if !candidate.fingerprint.safely_matches(&current) {
        return Ok(None);
    }
    let evidence =
        transfer::ingest::native_file_identity_evidence_from_handle(&file, &opened, &current)?;
    let normalized =
        match std::fs::canonicalize(crate::long_path::long_path(&candidate.storage.path)) {
            Ok(parent) => parent.join(transfer::PAYLOAD_FILE_NAME),
            Err(_) => return Ok(None),
        };
    if transfer::ingest::native_directory_identity(&candidate.storage.path)
        != candidate.storage.identity
    {
        return Ok(None);
    }
    Ok(Some(PhysicalProof {
        normalized,
        evidence,
    }))
}
fn probe(metadata: &MetadataStore, candidate: &MetadataDownloadPayload) -> Result<bool> {
    match physical_proof(candidate)? {
        Some(proof) => proof.admit(metadata, candidate),
        None => Ok(false),
    }
}

fn probe_partial_allocation(
    metadata: &MetadataStore,
    token: JobToken,
    check: PartialCheck,
) -> Result<PartialBacking> {
    let current_storage = || -> Result<Option<DownloadJobStorage>> {
        Ok(metadata
            .download_job(token.job_id)?
            .filter(|job| {
                job.token == token
                    && job.removed_at_s.is_none()
                    && job.finalized_at_s.is_none()
                    && !job.internal_storage_retired
            })
            .and_then(|job| job.storage))
    };
    let Some(storage) = current_storage()? else {
        return Ok(PartialBacking::Offline);
    };
    if super::job_storage::validate_storage(&storage).is_err() {
        return Ok(PartialBacking::Offline);
    }
    // A new job may legitimately have no pieces.bin. Serving and SOURCE
    // selection also require the actual payload to be readable right now.
    let mut backing = if matches!(check, PartialCheck::Allocation) {
        PartialBacking::Owned
    } else {
        let path = crate::long_path::long_path(&storage.path).join(transfer::PAYLOAD_FILE_NAME);
        let result = transfer::ingest::open_regular_file_without_follow(&path)
            .and_then(|file| file.metadata());
        if super::job_storage::validate_storage(&storage).is_err() {
            return Ok(PartialBacking::Offline);
        }
        match result {
            Ok(stat) if stat.is_file() => PartialBacking::Readable(stat.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                PartialBacking::LostAfter(0)
            }
            _ => PartialBacking::Unreadable,
        }
    };
    if let PartialBacking::Readable(len) = backing {
        let end = match check {
            PartialCheck::Peer { verified_end } => Some(verified_end),
            PartialCheck::Source => metadata.partial_offer_end(token)?,
            PartialCheck::Allocation => unreachable!(),
        };
        backing = match end {
            None => PartialBacking::Owned,
            Some(verified) if verified > len => PartialBacking::LostAfter(len),
            Some(_) => PartialBacking::Readable(len),
        };
    }
    // Logical removal and generation changes can race the native reads.
    if current_storage()?.as_ref() != Some(&storage) {
        return Ok(PartialBacking::Offline);
    }
    Ok(backing)
}

impl LocalMutationRegistry {
    pub(in crate::ed2k_transfer) fn submit_payload_read(
        &self,
        metadata: &MetadataStore,
        request: Request<'_>,
    ) -> Result<oneshot::Receiver<Result<Output>>> {
        match &request {
            Request::Page(_, limit) => {
                ensure!((1..=200).contains(limit), "invalid payload catalog page")
            }
            Request::Eligibility(hashes) => {
                ensure!(hashes.len() <= 200, "invalid eligibility batch")
            }
            Request::PartialAllocation(..) => {}
        }
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        Self::reap(&mut state);
        let capacity_lease = Self::reserve_long_fs(&mut state, WORKSPACE)?;
        let request = match request {
            Request::Page(after, limit) => OwnedRequest::Page(after, limit),
            Request::Eligibility(hashes) => OwnedRequest::Eligibility(hashes.to_vec()),
            Request::PartialAllocation(token, check) => {
                OwnedRequest::PartialAllocation(token, check)
            }
        };
        let metadata = metadata.clone();
        let (send, receive) = oneshot::channel();
        #[cfg(test)]
        let gate = state.publication_gate.take();
        Self::spawn_unit_reply(&mut state, capacity_lease, send, move |capacity_lease| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(test)]
                if let Some((reached, release)) = gate {
                    let _ = reached.send(());
                    let _ = release.recv();
                }
                match request {
                    OwnedRequest::PartialAllocation(token, check) => {
                        probe_partial_allocation(&metadata, token, check)
                            .map(Output::PartialAllocation)
                    }
                    OwnedRequest::Page(after, limit) => {
                        let page = metadata.download_payloads_after(after, limit)?;
                        let mut entries = Vec::with_capacity(page.entries.len());
                        for candidate in page.entries {
                            if metadata.library_sharing_enabled(&candidate.catalog.file_hash)?
                                == Some(true)
                                && probe(&metadata, &candidate)?
                            {
                                entries.push(
                                    transfer::transfer_sql::shared_entry_from_catalog_entry(
                                        candidate.catalog,
                                    )?,
                                );
                            }
                        }
                        Ok(Output::Page(PayloadPage {
                            entries,
                            cursor: page.cursor,
                            _lease: capacity_lease.take_result(),
                        }))
                    }
                    OwnedRequest::Eligibility(hashes) => {
                        let Some(mut rows) = metadata.try_verified_share_batch(&hashes)? else {
                            return Ok(Output::Eligibility(None, capacity_lease.take_result()));
                        };
                        for (hash, (complete, _)) in hashes.iter().zip(rows.iter_mut()) {
                            if !*complete
                                // Complete internal payloads obey the same hash policy
                                // as root copies; partial offers remain independent.
                                && metadata.library_sharing_enabled(&hex::encode(hash))? == Some(true)
                                && let Some(candidate) =
                                    metadata.download_payload_candidate(&hex::encode(hash))?
                            {
                                *complete = probe(&metadata, &candidate)?;
                            }
                        }
                        Ok(Output::Eligibility(
                            Some(rows),
                            capacity_lease.take_result(),
                        ))
                    }
                }
            }));
            let (result, outcome) = match result {
                Ok(result) => (result, 0),
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            (result, outcome)
        });
        Ok(receive)
    }
}
impl transfer::Ed2kTransferRuntime {
    /// Only an existing storage wait needs this extra preflight. A first
    /// allocation still follows normal capacity and exclusive creation.
    pub async fn download_storage_ready_for_retry(&self, token: JobToken) -> Result<bool> {
        let Some(job) = self.download_job(token.job_id).await? else {
            return Ok(false);
        };
        if job.token != token || job.intent != emulebb_metadata::DownloadIntent::Started {
            return Ok(false);
        }
        let established = job
            .storage
            .as_ref()
            .is_some_and(|storage| storage.identity.is_some());
        drop(job);
        if established {
            self.partial_allocation_available(token).await
        } else {
            Ok(true)
        }
    }

    /// A partial catalog row can outlive its mounted storage. Recheck only
    /// the part file selected for an outbound SOURCE, without hydrating the
    /// whole manifest or holding the catalog across native I/O.
    pub async fn partial_source_storage_available(&self, hash: &str) -> Result<bool> {
        let probe: Result<bool> = async {
            let Some(token) = self.resolve_protocol_job(hash).await? else {
                return Ok(false);
            };
            // Do not stall all other Kad publications behind a busy part writer.
            let Some(io) =
                transfer::store::scoped_lock(&self.manifest_locks, token.job_id).try_lock_owned()
            else {
                return Ok(false);
            };
            Ok(self
                .partial_offer_bytes(token, PartialCheck::Source, &io)
                .await?
                != 0)
        }
        .await;
        match probe {
            Err(error)
                if matches!(
                    error.downcast_ref::<LocalMutationError>(),
                    Some(LocalMutationError::Busy)
                ) =>
            {
                Ok(false)
            }
            result => result,
        }
    }

    pub(in crate::ed2k_transfer) fn record_unavailable_storage(&self, token: JobToken) {
        let signal = self.active_job_session(token).and_then(|mut sessions| {
            let session = sessions.get_mut(&token.job_id)?;
            session.storage_unavailable = true;
            Some(session.scheduling_yield.clone())
        });
        if let Some(signal) = signal {
            self.invalidate_payload_handle(token);
            signal.cancel();
        }
    }

    /// All peer tasks share this execution. A local storage failure can
    /// precede a different peer's normal completion or inconclusive result.
    pub fn download_storage_unavailable(&self, token: JobToken) -> bool {
        self.active_job_session(token)
            .is_some_and(|sessions| sessions[&token.job_id].storage_unavailable)
    }

    /// Probe one persisted allocation without a writer session. The serving
    /// lookup releases its manifest guard before retrying a busy submission.
    pub(in crate::ed2k_transfer) async fn partial_allocation_available(
        &self,
        token: JobToken,
    ) -> Result<bool> {
        Ok(matches!(
            self.partial_backing(token, PartialCheck::Allocation)
                .await?,
            PartialBacking::Owned
        ))
    }

    pub(in crate::ed2k_transfer) async fn partial_readable_bytes(
        &self,
        token: JobToken,
        verified_end: u64,
        io: &transfer::store::ScopedLockGuard<JobId>,
    ) -> Result<u64> {
        self.partial_offer_bytes(token, PartialCheck::Peer { verified_end }, io)
            .await
    }

    async fn partial_offer_bytes(
        &self,
        token: JobToken,
        check: PartialCheck,
        io: &transfer::store::ScopedLockGuard<JobId>,
    ) -> Result<u64> {
        ensure!(*io.key() == token.job_id, "partial offer changed jobs");
        let readable = match self.partial_backing(token, check).await? {
            PartialBacking::Readable(len) => len,
            PartialBacking::LostAfter(len) => {
                // Never turn newly allocated sparse space into a verified part.
                // Keep the I/O lock through the existing transaction and cache update.
                self.invalidate_payload_handle(token);
                self.retire_lost_partial_ranges(token, len, io).await?
            }
            _ => 0,
        };
        self.note_readable_payload(token, readable);
        Ok(readable)
    }

    pub(in crate::ed2k_transfer) fn note_readable_payload(&self, token: JobToken, bytes: u64) {
        if let Some(mut sessions) = self.active_job_session(token)
            && let Some(session) = sessions.get_mut(&token.job_id)
        {
            session.readable_payload = (bytes != 0).then(|| (tokio::time::Instant::now(), bytes));
        }
    }

    async fn partial_backing(
        &self,
        token: JobToken,
        check: PartialCheck,
    ) -> Result<PartialBacking> {
        let receipt = self
            .local_mutations
            .submit_payload_read(&self.metadata, Request::PartialAllocation(token, check))?;
        let Output::PartialAllocation(backing) =
            receipt.await.map_err(|_| LocalMutationError::Unknown)??
        else {
            unreachable!()
        };
        if matches!(backing, PartialBacking::Offline) {
            self.record_unavailable_storage(token);
        }
        Ok(backing)
    }

    pub(in crate::ed2k_transfer) async fn payload_catalog_page(
        &self,
        after: Option<JobId>,
        limit: usize,
    ) -> Result<PayloadPage> {
        let mut priority = None;
        loop {
            let capacity_revision = self.local_mutations.capacity_revision();
            match self
                .local_mutations
                .submit_payload_read(&self.metadata, Request::Page(after, limit))
            {
                Ok(receipt) => {
                    drop(priority.take());
                    let Output::Page(page) =
                        receipt.await.map_err(|_| LocalMutationError::Unknown)??
                    else {
                        unreachable!()
                    };
                    return Ok(page);
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<LocalMutationError>(),
                        Some(LocalMutationError::Busy)
                    ) =>
                {
                    self.local_mutations
                        .wait_for_durable_capacity(capacity_revision, &mut priority)
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}
#[cfg(test)]
mod tests;
