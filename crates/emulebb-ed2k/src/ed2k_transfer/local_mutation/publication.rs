//! Bounded post-commit content projection shared by exact-job finalizers.
use super::*;
use crate::ed2k_transfer as transfer;
use std::sync::atomic::{AtomicU64, Ordering};

enum Selection {
    Ready(Option<Box<transfer::Ed2kSharedEntry>>),
    NeedProbe,
}
type PayloadProof = (
    emulebb_metadata::MetadataDownloadPayload,
    Option<super::job_payload::PhysicalProof>,
);
type JobGuard = transfer::store::ScopedLockGuard<emulebb_metadata::JobId>;
type ContentGuard = transfer::store::ScopedLockGuard<String>;

#[derive(Debug)]
pub(super) enum Md4PublicationDeferred {
    RootInProgress(u64),
    Contended,
}

impl std::fmt::Display for Md4PublicationDeferred {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootInProgress(epoch) => write!(
                formatter,
                "catalog root publication at epoch {epoch} is still in progress"
            ),
            Self::Contended => formatter.write_str("MD4 catalog projection changed"),
        }
    }
}

impl std::error::Error for Md4PublicationDeferred {}

pub(super) struct Md4PublicationLocks {
    job: JobGuard,
    content: ContentGuard,
}

pub(super) struct PublicationGuards {
    pub content: transfer::store::ScopedLockGuard<String>,
    pub stripe: transfer::SharedFileMutation,
    pub job: Option<(
        emulebb_metadata::JobToken,
        transfer::store::ScopedLockGuard<emulebb_metadata::JobId>,
    )>,
}
pub(super) struct ContentPublication {
    watch: Option<([u8; 16], (u64, u64))>,
    stale_watch: std::cell::Cell<bool>,
    metadata: emulebb_metadata::MetadataStore,
    cache: Arc<tokio::sync::Mutex<transfer::resident_table::ResidentCache>>,
    catalog: transfer::Ed2kSharedCatalog,
    epoch: Arc<AtomicU64>,
    root_ready: Arc<tokio::sync::Notify>,
    generation: Arc<AtomicU64>,
    hashes: Arc<std::sync::Mutex<transfer::ServableSharedHashCache>>,
    demand: Arc<AtomicU64>,
    notify: Arc<tokio::sync::Notify>,
    dirty: Arc<std::sync::atomic::AtomicBool>,
    locks: Arc<
        std::sync::Mutex<
            std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,
        >,
    >,
    eligibility: Arc<transfer::catalog::SharedEligibility>,
    job_locks: Arc<
        std::sync::Mutex<
            std::collections::HashMap<
                emulebb_metadata::JobId,
                std::sync::Weak<tokio::sync::Mutex<()>>,
            >,
        >,
    >,
}
impl ContentPublication {
    pub(super) fn new(runtime: &transfer::Ed2kTransferRuntime) -> Self {
        Self {
            watch: None,
            stale_watch: std::cell::Cell::new(false),
            metadata: runtime.metadata.clone(),
            cache: Arc::clone(&runtime.manifest_cache),
            catalog: Arc::clone(&runtime.shared_catalog),
            epoch: Arc::clone(&runtime.category_root_epoch),
            root_ready: Arc::clone(&runtime.category_root_epoch_ready),
            generation: Arc::clone(&runtime.shared_catalog_generation),
            hashes: Arc::clone(&runtime.servable_shared_hash_cache),
            demand: Arc::clone(&runtime.shared_publish_demand_revision),
            notify: Arc::clone(&runtime.shared_publish_demand_notify),
            dirty: Arc::clone(&runtime.category_root_dirty),
            locks: Arc::clone(&runtime.content_locks),
            eligibility: Arc::clone(&runtime.share_eligibility),
            job_locks: Arc::clone(&runtime.manifest_locks),
        }
    }
    pub(super) fn with_watch(mut self, hash: [u8; 16], watch: Option<(u64, u64)>) -> Self {
        self.watch = watch.map(|watch| (hash, watch));
        self
    }
    pub(super) fn watch_accepted(&self) -> bool {
        !self.stale_watch.get()
    }
    fn partial(
        &self,
        hash: &str,
        stored: Option<emulebb_metadata::MetadataPartialShare>,
    ) -> Result<Option<transfer::Ed2kSharedEntry>> {
        let token = self
            .metadata
            .capture_local_ingest_jobs(&[hash.to_owned()])?[0]
            .token;
        let live = {
            let cache = self.cache.blocking_lock();
            super::ingest::live_partial(token.and_then(|token| {
                cache
                    .get(&token.job_id)
                    .filter(|m| m.token == token)
                    .map(|m| &**m)
            }))?
        };
        Ok(live
            .unwrap_or(stored)
            .map(transfer::Ed2kSharedEntry::from_partial_share))
    }
    fn local(&self, hash: &str) -> Result<Option<transfer::Ed2kSharedEntry>> {
        transfer::transfer_sql::complete_public_catalog_entry(&self.metadata, hash)
    }
    /// Select under the current content guard. Payload evidence is always
    /// rechecked against its captured token, exclusion barrier and exact row.
    fn select(&self, text: &str, prepared: Option<PayloadProof>) -> Result<Selection> {
        let (local, mut partial) = self.metadata.shared_path_projection(text)?;
        if self.metadata.library_sharing_enabled(text)? != Some(true) {
            drop(prepared);
            return Ok(Selection::Ready(
                (self.partial(text, partial)?).map(Box::new),
            ));
        }
        if local && let Some(entry) = self.local(text)? {
            drop(prepared);
            drop(partial);
            return Ok(Selection::Ready(Some(Box::new(entry))));
        }
        if let Some((candidate, proof)) = prepared {
            // Do not overlap a maximum partial with the payload exact-row
            // reread and native evidence. Reload only a needed fallback.
            drop(partial.take());
            let physical = match proof {
                Some(proof) => proof.admit(&self.metadata, &candidate)?,
                None => false,
            };
            if !physical && !self.metadata.download_payload_is_current(&candidate)? {
                return Ok(Selection::NeedProbe);
            }
            if physical {
                drop(partial);
                return Ok(Selection::Ready(Some(Box::new(
                    transfer::transfer_sql::shared_entry_from_catalog_entry(candidate.catalog)?,
                ))));
            }
            drop(candidate);
            let (local, fresh) = self.metadata.shared_path_projection(text)?;
            if local && let Some(entry) = self.local(text)? {
                drop(fresh);
                return Ok(Selection::Ready(Some(Box::new(entry))));
            }
            partial = fresh;
        } else if self.metadata.download_payload_candidate(text)?.is_some() {
            return Ok(Selection::NeedProbe);
        }
        Ok(Selection::Ready(
            (self.partial(text, partial)?).map(Box::new),
        ))
    }
    fn probe(&self, text: &str) -> Result<Option<PayloadProof>> {
        let Some(candidate) = self.metadata.download_payload_candidate(text)? else {
            return Ok(None);
        };
        let proof = super::job_payload::physical_proof(&candidate)?;
        Ok(Some((candidate, proof)))
    }
    fn publish_entries(
        &self,
        cut: u64,
        replacements: Vec<(
            emulebb_kad_proto::Ed2kHash,
            Option<transfer::Ed2kSharedEntry>,
        )>,
    ) -> Result<bool> {
        let mut entries = self.catalog.blocking_write();
        if self.epoch.load(Ordering::Acquire) != cut {
            return Ok(false);
        }
        if let Some((hash, expected)) = self.watch
            && (cut != expected.0 || !entries.finish_category_watch(hash, expected.1))
        {
            self.stale_watch.set(true);
            return Ok(true);
        }
        for (hash, mut next) in replacements {
            if let (Some(previous), Some(next)) = (entries.entry_by_hash(&hash), next.as_mut()) {
                next.publish = previous.publish.clone();
                next.all_time_uploaded_bytes = previous.all_time_uploaded_bytes;
            }
            entries.upsert_verified(hash, next);
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.hashes
            .lock()
            .map_err(|_| LocalMutationError::Unknown)?
            .hashes = None;
        Ok(true)
    }
    fn notify(&self) {
        self.demand.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    /// Enrich an existing offer. The hash stripe also fences concurrent
    /// catalog rebuilds, which read the same durable media fields.
    pub(super) fn publish_local_media(
        &self,
        file_hash: &str,
        path: &std::path::Path,
        fingerprint: &emulebb_metadata::NativeFileFingerprint,
        media: transfer::Ed2kMediaMetadata,
    ) -> Result<()> {
        // An unsupported alias must not erase tags learned through a sibling
        // copy. No derived fields means there is no optional write to make.
        if media == transfer::Ed2kMediaMetadata::default() {
            return Ok(());
        }
        let hash = file_hash.parse::<emulebb_kad_proto::Ed2kHash>()?;
        let _content =
            transfer::store::scoped_lock(&self.locks, file_hash.to_owned()).blocking_lock_owned();
        if transfer::ingest::native_file_fingerprint(path).as_ref() != Some(fingerprint) {
            return Ok(());
        }
        let _stripe = self.eligibility.begin_mutation(&[hash.0])?;
        let persisted = transfer::transfer_sql::media_to_metadata(
            &media,
            transfer::transfer_sql::MEDIA_METADATA_EXTRACTOR_VERSION,
        );
        if !self
            .metadata
            .update_verified_local_media(file_hash, path, fingerprint, &persisted)?
        {
            return Ok(());
        }
        // WHY: the stripe fences a rebuild during persistence. Keep the
        // global catalog lock out of the optional SQLite commit.
        let mut catalog = self.catalog.blocking_write();
        if catalog.update_media(hash, media) {
            self.generation.fetch_add(1, Ordering::AcqRel);
            drop(catalog);
            self.notify();
        }
        Ok(())
    }
    /// Short work retains the original guards. Only the physical phase releases
    /// them, retaining a dirty fence and receipt through capacity waits.
    pub(super) fn publish(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        lease: &mut CapacityLease,
        guards: PublicationGuards,
    ) -> Result<Option<JobGuard>> {
        self.publish_inner(hash, lease, guards, false)
            .map(|(guard, _)| guard)
    }

    pub(super) fn publish_md4(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        lease: &mut CapacityLease,
        guards: PublicationGuards,
    ) -> Result<Option<u64>> {
        self.publish_inner(hash, lease, guards, true)
            .map(|(_, epoch)| epoch)
    }

    pub(super) fn wait_for_root_publication(&self) -> impl Future<Output = ()> + use<> {
        let epoch = Arc::clone(&self.epoch);
        let ready = Arc::clone(&self.root_ready);
        async move {
            transfer::shared_catalog::wait_for_stable_root_epoch(&epoch, &ready).await;
        }
    }

    pub(super) fn lock_md4_publication(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        token: emulebb_metadata::JobToken,
    ) -> impl Future<Output = Md4PublicationLocks> + use<> {
        let jobs = Arc::clone(&self.job_locks);
        let contents = Arc::clone(&self.locks);
        async move {
            let text = hash.to_string();
            loop {
                let job = transfer::store::scoped_lock(&jobs, token.job_id)
                    .lock_owned()
                    .await;
                if let Some(content) =
                    transfer::store::scoped_lock(&contents, text.clone()).try_lock_owned()
                {
                    return Md4PublicationLocks { job, content };
                }
                drop(job);
                drop(
                    transfer::store::scoped_lock(&contents, text.clone())
                        .lock_owned()
                        .await,
                );
            }
        }
    }

    pub(super) fn resume_md4(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        token: emulebb_metadata::JobToken,
        lease: &mut CapacityLease,
        locks: Md4PublicationLocks,
    ) -> Result<Option<u64>> {
        // A command may have retired or replaced this execution while parked.
        // Its own publisher owns that newer projection.
        if !self.md4_token_is_current(token)? {
            return Ok(None);
        }
        let stripe = self.eligibility.begin_mutation(&[hash.0])?;
        self.publish_md4(
            hash,
            lease,
            PublicationGuards {
                content: locks.content,
                stripe,
                job: Some((token, locks.job)),
            },
        )
    }

    fn md4_token_is_current(&self, token: emulebb_metadata::JobToken) -> Result<bool> {
        Ok(self
            .metadata
            .download_job(token.job_id)?
            .is_some_and(|row| row.token == token))
    }

    fn publish_inner(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        lease: &mut CapacityLease,
        guards: PublicationGuards,
        defer_md4: bool,
    ) -> Result<(Option<JobGuard>, Option<u64>)> {
        let PublicationGuards {
            content,
            stripe,
            job,
        } = guards;
        let mut initial = Some((content, stripe));
        let job_token = job.as_ref().map(|(token, _)| *token);
        let mut job_guard = job.map(|(_, guard)| guard);
        let text = hash.to_string();
        for _ in 0..100 {
            if job_guard.is_none()
                && let Some(token) = job_token
            {
                job_guard = Some(
                    transfer::store::scoped_lock(&self.job_locks, token.job_id)
                        .blocking_lock_owned(),
                );
            }
            let (content, stripe) = match initial.take() {
                Some(guards) => guards,
                None => (
                    transfer::store::scoped_lock(&self.locks, text.clone()).blocking_lock_owned(),
                    self.eligibility.begin_mutation(&[hash.0])?,
                ),
            };
            let mut cut = self.epoch.load(Ordering::Acquire);
            if !cut.is_multiple_of(2) {
                if defer_md4 {
                    return Err(Md4PublicationDeferred::RootInProgress(cut).into());
                }
                drop(stripe);
                drop(content);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            let (next, content, stripe) = match self.select(&text, None)? {
                Selection::Ready(next) => (next.map(|entry| *entry), content, stripe),
                Selection::NeedProbe => {
                    self.dirty.store(true, Ordering::Release);
                    drop(stripe);
                    drop(content);
                    drop(job_guard.take());
                    if !lease.is_filesystem() {
                        lease.enter_filesystem(128 * 1024, 2 * 1024 * 1024)?;
                    }
                    let prepared = self.probe(&text)?;
                    #[cfg(test)]
                    lease.pause_after_probe();
                    // Never park behind a long writer with an old physical proof.
                    if let Some(token) = job_token {
                        let Some(guard) =
                            transfer::store::scoped_lock(&self.job_locks, token.job_id)
                                .try_lock_owned()
                        else {
                            if defer_md4 {
                                return Err(Md4PublicationDeferred::Contended.into());
                            }
                            continue;
                        };
                        if defer_md4 && !self.md4_token_is_current(token)? {
                            return Ok((None, None));
                        }
                        job_guard = Some(guard);
                    }
                    let Some(content) =
                        transfer::store::scoped_lock(&self.locks, text.clone()).try_lock_owned()
                    else {
                        if defer_md4 {
                            return Err(Md4PublicationDeferred::Contended.into());
                        }
                        continue;
                    };
                    let stripe = self.eligibility.begin_mutation(&[hash.0])?;
                    cut = self.epoch.load(Ordering::Acquire);
                    if !cut.is_multiple_of(2) {
                        if defer_md4 {
                            return Err(Md4PublicationDeferred::RootInProgress(cut).into());
                        }
                        continue;
                    }
                    let Selection::Ready(next) = self.select(&text, prepared)? else {
                        if defer_md4 {
                            return Err(Md4PublicationDeferred::Contended.into());
                        }
                        continue;
                    };
                    (next.map(|entry| *entry), content, stripe)
                }
            };
            let published = self.publish_entries(cut, vec![(hash, next)])?;
            drop(stripe);
            drop(content);
            if published {
                self.notify();
                return Ok((job_guard, Some(cut)));
            }
            if defer_md4 {
                let current = self.epoch.load(Ordering::Acquire);
                return Err(if current.is_multiple_of(2) {
                    Md4PublicationDeferred::Contended.into()
                } else {
                    Md4PublicationDeferred::RootInProgress(current).into()
                });
            }
        }
        Err(anyhow!("content publication could not stabilize"))
    }
    /// Completion/removal already made this job's internal payload ineligible.
    /// Keep the original content cut and use ordinary headroom, even when all
    /// physical slots are occupied. A different current payload belongs to its
    /// own admitted publisher; removing history must not overwrite that owner.
    pub(super) fn publish_terminal(
        &self,
        hash: emulebb_kad_proto::Ed2kHash,
        guards: PublicationGuards,
    ) -> Result<()> {
        let text = hash.to_string();
        for _ in 0..100 {
            let cut = self.epoch.load(Ordering::Acquire);
            if !cut.is_multiple_of(2) {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            let next = match self.select(&text, None)? {
                Selection::Ready(next) => next.map(|entry| *entry),
                Selection::NeedProbe => return Ok(()),
            };
            if self.publish_entries(cut, vec![(hash, next)])? {
                drop(guards);
                self.notify();
                return Ok(());
            }
        }
        Err(anyhow!("terminal publication could not stabilize"))
    }
    /// Ingest already owns its one prepared representation lease and long-FS
    /// admission. Two sequential proofs/replacements fit its existing 4 MiB
    /// publication workspace; no ordinary reservation or new unit is admitted.
    pub(super) fn publish_prepared_pair(
        &self,
        hashes: &[String],
        _prepared: &super::ingest::PreparationLease,
    ) -> Result<()> {
        ensure!(
            !hashes.is_empty() && hashes.len() <= 2,
            "invalid ingest publication batch"
        );
        let mut ordered = hashes
            .iter()
            .map(|text| text.parse::<emulebb_kad_proto::Ed2kHash>())
            .collect::<Result<Vec<_>, _>>()?;
        ordered.sort_by_key(|hash| hash.0);
        ordered.dedup();
        let texts = ordered.iter().map(ToString::to_string).collect::<Vec<_>>();
        let keys = ordered.iter().map(|h| h.0).collect::<Vec<_>>();
        self.dirty.store(true, Ordering::Release);
        for _ in 0..100 {
            // All waits precede physical proofs. This also gives the retry a
            // bounded wait instead of repeatedly probing a busy content lock.
            let waits = texts
                .iter()
                .map(|text| {
                    transfer::store::scoped_lock(&self.locks, text.clone()).blocking_lock_owned()
                })
                .collect::<Vec<_>>();
            drop(waits);
            let mut proofs = Vec::with_capacity(texts.len());
            for text in &texts {
                let (local, partial) = self.metadata.shared_path_projection(text)?;
                drop(partial);
                proofs.push(if local && self.local(text)?.is_some() {
                    None
                } else {
                    self.probe(text)?
                });
            }
            let mut guards = Vec::with_capacity(texts.len());
            for text in &texts {
                let Some(guard) =
                    transfer::store::scoped_lock(&self.locks, text.clone()).try_lock_owned()
                else {
                    break;
                };
                guards.push(guard);
            }
            if guards.len() != texts.len() {
                continue;
            }
            let stripe = self.eligibility.begin_mutation(&keys)?;
            let cut = self.epoch.load(Ordering::Acquire);
            if !cut.is_multiple_of(2) {
                drop(stripe);
                drop(guards);
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            let mut replacements = Vec::with_capacity(texts.len());
            for ((hash, text), proof) in ordered.iter().zip(&texts).zip(proofs) {
                let Selection::Ready(next) = self.select(text, proof)? else {
                    break;
                };
                replacements.push((*hash, next.map(|entry| *entry)));
            }
            if replacements.len() != texts.len() {
                continue;
            }
            let published = self.publish_entries(cut, replacements)?;
            drop(stripe);
            drop(guards);
            if published {
                self.notify();
                return Ok(());
            }
        }
        Err(anyhow!("ingest publication could not stabilize"))
    }
}
