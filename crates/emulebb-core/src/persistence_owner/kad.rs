//! Serialized Kad routing and publication cache operations.

use super::*;
use emulebb_metadata::{MetadataKadPublishChange, MetadataKadPublishFamily};

#[derive(Clone)]
pub(crate) enum KadPublishCacheWork {
    Delta(Arc<[MetadataKadPublishChange]>),
    BeginReconciliation,
    MarkPage(Arc<[MetadataKadPublishChange]>),
    PrunePage {
        family: MetadataKadPublishFamily,
        after_id: i64,
    },
    FinishReconciliation,
}

impl KadPublishCacheWork {
    pub(super) fn apply(&self, store: &MetadataStore) -> anyhow::Result<Option<i64>> {
        let started = Instant::now();
        let (operation, changes, result) = match self {
            Self::Delta(changes) => (
                "delta",
                changes.as_ref(),
                store.apply_kad_publish_cache_delta(changes).map(|()| None),
            ),
            Self::BeginReconciliation => (
                "begin_reconciliation",
                &[][..],
                store.begin_kad_publish_reconciliation().map(|()| None),
            ),
            Self::MarkPage(changes) => (
                "mark_page",
                changes.as_ref(),
                store
                    .write_kad_publish_reconciliation_page(changes)
                    .map(|()| None),
            ),
            Self::PrunePage { family, after_id } => (
                "prune_page",
                &[][..],
                store.prune_kad_publish_reconciliation_page(*family, *after_id),
            ),
            Self::FinishReconciliation => (
                "finish_reconciliation",
                &[][..],
                store.finish_kad_publish_reconciliation().map(|()| None),
            ),
        };
        let database_elapsed_us = started.elapsed().as_micros() as u64;
        tracing::debug!(
            operation,
            changes = changes.len(),
            charged_bytes = changes
                .iter()
                .map(MetadataKadPublishChange::payload_bytes)
                .sum::<usize>(),
            database_elapsed_us,
            succeeded = result.is_ok(),
            "Kad publish cache database work"
        );
        result
    }
}

async fn load_routing_snapshot(
    db: &mpsc::SyncSender<DbRequest>,
) -> Result<KadRoutingSnapshot, PersistenceError> {
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: DbCommand::KadLoad,
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let DbResponse::KadLoaded(saved) = receive.await.map_err(|_| PersistenceError::Worker)?? else {
        return Err(PersistenceError::Worker);
    };
    Ok(saved)
}

async fn checkpoint_bundle(
    db: &mpsc::SyncSender<DbRequest>,
    runtime: &KadRuntime,
    mut records: Vec<RoutingSnapshotContact>,
) -> Result<i64, PersistenceError> {
    if runtime.baseline.is_none() {
        // WHY: A live import commits before publishing its delta. Concurrent changes
        // can survive publication, so only an exact match can skip the first write.
        let saved = load_routing_snapshot(db).await?;
        if saved.revision != runtime.revision {
            return Err(PersistenceError::Storage("Kad revision conflict".into()));
        }
        // SQLite orders raw bytes, whereas Kad compares little-endian words.
        records.sort_unstable_by_key(|record| record.node_id.0);
        if records
            .iter()
            .map(kad_persistence::to_metadata)
            .eq(saved.contacts)
        {
            return Ok(saved.revision);
        }
    }
    let mut contacts = Vec::with_capacity(records.len());
    if contacts.capacity() > KAD_RESERVED_CAPACITY {
        return Err(PersistenceError::TooLarge);
    }
    contacts.extend(records.iter().map(kad_persistence::to_metadata));
    drop(records);
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: DbCommand::KadReplace {
            expected_revision: runtime.revision,
            contacts,
        },
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let DbResponse::KadReplaced(revision) = receive
        .await
        .map_err(|_| PersistenceError::CommitUnknown)??
    else {
        return Err(PersistenceError::Worker);
    };
    revision.ok_or_else(|| PersistenceError::Storage("Kad revision conflict".into()))
}

pub(super) async fn process_runtime(
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
    slot: &mut KadRuntimeSlot,
) -> Result<Response, PersistenceError> {
    let KadRuntimeSlot {
        attached: kad_runtime,
        bootstrap_seeds,
        recovery_seeds,
    } = slot;
    if matches!(
        &request.command,
        Command::KadAttach(_) | Command::KadCheckpoint { .. } | Command::KadImport { .. }
    ) {
        let command = std::mem::replace(&mut request.command, Command::KadLoad);
        match command {
            Command::KadAttach(dht) => {
                if kad_runtime
                    .as_ref()
                    .is_some_and(|runtime| !runtime.finished)
                {
                    return Err(PersistenceError::Busy);
                }
                let saved = load_routing_snapshot(db).await?;
                let mut records = Vec::with_capacity(saved.contacts.len());
                if records.capacity() > KAD_RESERVED_CAPACITY {
                    return Err(PersistenceError::TooLarge);
                }
                records.extend(saved.contacts.iter().map(kad_persistence::from_metadata));
                let now = std::time::SystemTime::now();
                let outcome = dht
                    .restore_routing_snapshot(&records, now)
                    .await
                    .map_err(|_| PersistenceError::Storage("invalid Kad routing state".into()))?;
                // The old socket may have been retired for longer than every
                // contact lifetime. Only an in-process handoff of the same
                // checkpoint can retain the bounded, untrusted fallback.
                let same_checkpoint = kad_runtime
                    .as_ref()
                    .is_some_and(|old| old.finished && old.revision == saved.revision);
                let recovery = if same_checkpoint {
                    dht.recovery_seeds_for_reattach(&records, &outcome, now, recovery_seeds)
                } else {
                    Default::default()
                };
                drop(records);
                let baseline = if outcome.expired == 0 && outcome.rejected == 0 {
                    let projection = dht
                        .capture_routing_projection()
                        .await
                        .map_err(|_| PersistenceError::Worker)?;
                    let bytes = projection
                        .keys
                        .capacity()
                        .checked_mul(std::mem::size_of::<emulebb_kad_dht::RoutingKeyProjection>())
                        .ok_or(PersistenceError::TooLarge)?;
                    Some((projection, request.permit.transfer_bytes(bytes)?))
                } else {
                    None
                };
                dht.set_bootstrap_only_nodes(bootstrap_seeds.clone());
                dht.set_recovery_seeds(recovery);
                *kad_runtime = Some(KadRuntime {
                    instance: dht.instance(),
                    dht: Some(dht),
                    revision: saved.revision,
                    finished: false,
                    baseline,
                });
                let (handoff, accepted) = oneshot::channel();
                request.handoff = Some(accepted);
                return Ok(Response::KadAttached(KadAttachGuard(Some(handoff))));
            }
            Command::KadCheckpoint {
                dht,
                final_snapshot,
            } => {
                let runtime = kad_runtime.as_mut().ok_or(PersistenceError::Closing)?;
                if !runtime.instance.matches(&dht) {
                    return Err(PersistenceError::Closing);
                }
                if runtime.finished {
                    return Ok(Response::KadCheckpointed);
                }
                if final_snapshot {
                    dht.seal_persistence().await;
                    *recovery_seeds = dht.pending_recovery_seeds();
                }
                let projection = dht
                    .capture_routing_projection()
                    .await
                    .map_err(|_| PersistenceError::Worker)?;
                if let Some((baseline, _)) = &mut runtime.baseline
                    && !projection.differs_from(baseline)
                {
                    baseline.token = projection.token;
                    if final_snapshot {
                        runtime.finished = true;
                        runtime.baseline = None;
                        runtime.dht = None;
                    }
                    return Ok(Response::KadCheckpointed);
                }
                drop(projection);
                let (projection, records) = dht
                    .capture_routing_bundle()
                    .await
                    .map_err(|_| PersistenceError::Worker)?;
                runtime.revision = checkpoint_bundle(db, runtime, records).await?;
                let bytes = projection
                    .keys
                    .capacity()
                    .checked_mul(std::mem::size_of::<emulebb_kad_dht::RoutingKeyProjection>())
                    .ok_or(PersistenceError::TooLarge)?;
                let lease = request.permit.transfer_bytes(bytes)?;
                runtime.baseline = Some((projection, lease));
                if final_snapshot {
                    runtime.finished = true;
                    runtime.baseline = None;
                    runtime.dht = None;
                }
                return Ok(Response::KadCheckpointed);
            }
            Command::KadImport {
                input,
                pending_only,
            } => {
                let identity = if let Some(runtime) =
                    kad_runtime.as_ref().filter(|runtime| !runtime.finished)
                {
                    KadNodeId::try_from(
                        runtime
                            .dht
                            .as_ref()
                            .ok_or(PersistenceError::Closing)?
                            .own_id()
                            .0,
                    )
                    .map_err(|_| PersistenceError::Worker)?
                } else {
                    let (response, receive) = oneshot::channel();
                    db.send(DbRequest {
                        command: DbCommand::KadIdentity,
                        response,
                    })
                    .map_err(|_| PersistenceError::Worker)?;
                    let DbResponse::KadIdentity(identity) = receive
                        .await
                        .map_err(|_| PersistenceError::CommitUnknown)??
                    else {
                        return Err(PersistenceError::Worker);
                    };
                    identity
                };
                let saved = load_routing_snapshot(db).await?;
                if pending_only
                    && saved.initialization
                        == emulebb_metadata::DiscoveryInitializationStatus::Initialized
                {
                    return Ok(Response::KadImported(Ok(DiscoveryImportReport::default())));
                }
                let revision = saved.revision;
                let seed = if let Some(runtime) =
                    kad_runtime.as_ref().filter(|runtime| !runtime.finished)
                {
                    let (_, current) = runtime
                        .dht
                        .as_ref()
                        .ok_or(PersistenceError::Closing)?
                        .capture_routing_bundle()
                        .await
                        .map_err(|_| PersistenceError::Worker)?;
                    current
                } else {
                    let mut records = Vec::with_capacity(saved.contacts.len());
                    if records.capacity() > KAD_RESERVED_CAPACITY {
                        return Err(PersistenceError::TooLarge);
                    }
                    records.extend(saved.contacts.iter().map(kad_persistence::from_metadata));
                    records
                };
                drop(saved);
                let (response, receive) = oneshot::channel();
                db.send(DbRequest {
                    command: DbCommand::KadMerge {
                        input,
                        seed,
                        identity,
                        revision,
                        pending_only,
                    },
                    response,
                })
                .map_err(|_| PersistenceError::Worker)?;
                let DbResponse::KadMerged(outcome) = receive
                    .await
                    .map_err(|_| PersistenceError::CommitUnknown)??
                else {
                    return Err(PersistenceError::Worker);
                };
                request.timing.publish();
                let (updated, report, records) = match outcome {
                    KadMergeOutcome::BootstrapOnly(records_read, nodes) => {
                        let accepted = nodes.endpoints().len();
                        if let Some(dht) = kad_runtime
                            .as_ref()
                            .filter(|runtime| !runtime.finished)
                            .and_then(|runtime| runtime.dht.as_ref())
                        {
                            dht.set_bootstrap_only_nodes(nodes.clone());
                            dht.set_recovery_seeds(Default::default());
                        }
                        *recovery_seeds = Default::default();
                        *bootstrap_seeds = nodes;
                        return Ok(Response::KadImported(Ok(DiscoveryImportReport {
                            records_read,
                            records_accepted: accepted,
                            bootstrap_only: true,
                        })));
                    }
                    KadMergeOutcome::Invalid(error) => {
                        return Ok(Response::KadImported(Err(error)));
                    }
                    KadMergeOutcome::NotApplied(report) => {
                        return Ok(Response::KadImported(Ok(report)));
                    }
                    KadMergeOutcome::Applied {
                        revision,
                        report,
                        records,
                    } => (revision, report, records),
                };
                if let Some(runtime) = kad_runtime.as_mut().filter(|runtime| !runtime.finished) {
                    let published = runtime
                        .dht
                        .as_ref()
                        .ok_or(PersistenceError::Closing)?
                        .restore_routing_snapshot(&records, std::time::SystemTime::now())
                        .await
                        .map_err(|_| PersistenceError::CommitUnknown)?;
                    if let Some(dht) = runtime.dht.as_ref() {
                        dht.set_recovery_seeds(Default::default());
                    }
                    tracing::debug!(
                        applied = published.accepted,
                        rejected = published.rejected,
                        "Kad source delta published to live routing"
                    );
                    runtime.revision = updated;
                    runtime.baseline = None;
                }
                *recovery_seeds = Default::default();
                return Ok(Response::KadImported(Ok(report)));
            }
            _ => unreachable!(),
        }
    }
    Err(PersistenceError::Worker)
}

pub(super) fn merge_in_worker(
    store: &MetadataStore,
    mut input: KadInput,
    seed: Vec<RoutingSnapshotContact>,
    identity: KadNodeId,
    revision: i64,
    pending_only: bool,
    #[cfg(test)] worker_started: &tokio::sync::Notify,
) -> Result<KadMergeOutcome, PersistenceError> {
    let own_id = emulebb_kad_proto::NodeId::from_bytes(*identity.as_bytes());
    if input.local_file && emulebb_kad_dht::bootstrap::is_empty_nodes_dat(&input.bytes) {
        store
            .initialize_empty_discovery(emulebb_metadata::DiscoveryDomain::Kad)
            .map_err(|_| PersistenceError::Storage("database operation failed".into()))?;
        return Ok(KadMergeOutcome::NotApplied(DiscoveryImportReport::default()));
    }
    match emulebb_kad_dht::bootstrap::parse_bootstrap_only_nodes_dat_with_count(
        &input.bytes,
        own_id,
    ) {
        Ok(Some((records_read, nodes))) if nodes.endpoints().is_empty() => {
            return Ok(KadMergeOutcome::NotApplied(DiscoveryImportReport {
                records_read,
                bootstrap_only: true,
                ..Default::default()
            }));
        }
        Ok(Some((read, nodes))) => return Ok(KadMergeOutcome::BootstrapOnly(read, nodes)),
        Err(_) => return Ok(KadMergeOutcome::Invalid("invalid nodes.dat source".into())),
        Ok(None) => {}
    }
    let mut table = emulebb_kad_routing::RoutingTable::new(own_id);
    for record in &seed {
        let contact = emulebb_kad_routing::Contact::try_from(record)
            .map_err(|_| PersistenceError::Storage("invalid Kad routing state".into()))?;
        if !contact
            .expires_at
            .is_some_and(|expiry| expiry <= std::time::SystemTime::now())
            && !table.merge_restored_contact(contact).unwrap_or(false)
        {
            return Err(PersistenceError::Storage(
                "saved Kad contacts could not be re-admitted".into(),
            ));
        }
    }
    drop(seed);
    let mut source_ids = std::collections::HashSet::with_capacity(KAD_ROUTING_MAX_CONTACTS);
    if source_ids.capacity() > KAD_RESERVED_CAPACITY {
        return Err(PersistenceError::TooLarge);
    }
    let mut observed_accepted = 0usize;
    let mut rejected = 0usize;
    let parsed = emulebb_kad_dht::bootstrap::visit_nodes_dat(&input.bytes, |entry| {
        if entry.node_id == emulebb_kad_proto::NodeId::ZERO
            || entry.node_id.0 == *identity.as_bytes()
        {
            rejected += 1;
            return;
        }
        let mut contact = emulebb_kad_routing::Contact::new(
            entry.node_id,
            entry.ip,
            entry.udp_port,
            entry.tcp_port,
            entry.version,
        );
        contact.udp_key = entry.udp_key;
        contact.udp_key_ip = entry.udp_key_ip;
        contact.verified = entry.verified;
        if table
            .merge_restored_contact(contact)
            .is_ok_and(|accepted| accepted)
        {
            observed_accepted += 1;
            if source_ids.len() == KAD_ROUTING_MAX_CONTACTS {
                source_ids.retain(|id| table.get(id).is_some());
            }
            source_ids.insert(entry.node_id);
        } else {
            rejected += 1;
        }
    });
    // WHY: release the body first but retain its byte lease while the worker
    // materializes and commits the simultaneous routing/output buffers.
    input.bytes = Vec::new();
    let declared = match parsed {
        Ok(count) => count,
        Err(_) => {
            return Ok(KadMergeOutcome::Invalid("invalid nodes.dat source".into()));
        }
    };
    if input.local_file && declared == 0 {
        return Ok(KadMergeOutcome::Invalid(
            "invalid empty nodes.dat source".into(),
        ));
    }
    let report = DiscoveryImportReport {
        records_read: declared,
        ..Default::default()
    };
    if observed_accepted == 0 {
        return Ok(KadMergeOutcome::NotApplied(report));
    }
    let scratch_bytes = table.owned_bytes();
    if scratch_bytes > kad_scratch_tree_bound()? {
        return Err(PersistenceError::TooLarge);
    }
    tracing::info!(
        declared,
        observed_accepted,
        rejected,
        filtered = declared.saturating_sub(observed_accepted + rejected),
        retained = table.len(),
        scratch_bytes,
        "Kad source routing admission completed"
    );
    let mut contacts = Vec::with_capacity(table.len());
    let mut records = Vec::with_capacity(table.len());
    if records.capacity() > KAD_RESERVED_CAPACITY || contacts.capacity() > KAD_RESERVED_CAPACITY {
        return Err(PersistenceError::TooLarge);
    }
    let mut invalid = false;
    table.visit_contacts(|contact| match RoutingSnapshotContact::try_from(contact) {
        Ok(record) => {
            contacts.push(kad_persistence::to_metadata(&record));
            if source_ids.contains(&contact.id) {
                records.push(record);
            }
        }
        Err(_) => invalid = true,
    });
    drop(table);
    drop(source_ids);
    if invalid {
        return Err(PersistenceError::Storage(
            "invalid Kad routing state".into(),
        ));
    }
    let accepted = records.len();
    #[cfg(test)]
    worker_started.notify_one();
    let revision = store
        .replace_kad_routing_snapshot(revision, pending_only, &contacts)
        .map_err(|_| PersistenceError::Storage("database operation failed".into()))?;
    drop(contacts);
    drop(input);
    match revision {
        Some(revision) => Ok(KadMergeOutcome::Applied {
            revision,
            report: DiscoveryImportReport {
                records_accepted: accepted,
                ..report
            },
            records,
        }),
        None => Ok(KadMergeOutcome::NotApplied(report)),
    }
}

impl PersistenceOwner {
    pub(crate) fn reserve_discovery_ingress(
        &self,
        payload_bytes: usize,
    ) -> Result<DiscoveryImportReservation, PersistenceError> {
        let preparation_bytes = payload_bytes
            .checked_mul(2)
            .filter(|bytes| *bytes != 0 && *bytes <= MAX_BYTES)
            .ok_or(PersistenceError::TooLarge)?;
        let admission = self
            .admission
            .lock()
            .map_err(|_| PersistenceError::Worker)?;
        let mut quota = admission
            .quota
            .lock()
            .map_err(|_| PersistenceError::Worker)?;
        if admission.sender.is_none() || admission.stopping {
            return Err(PersistenceError::Closing);
        }
        let bytes = quota
            .bytes
            .checked_add(preparation_bytes)
            .ok_or(PersistenceError::Busy)?;
        if bytes > MAX_BYTES {
            return Err(PersistenceError::Busy);
        }
        quota.bytes = bytes;
        Ok(DiscoveryImportReservation {
            lease: ByteLease {
                quota: Arc::clone(&admission.quota),
                bytes: preparation_bytes,
            },
            payload_bytes,
            cancellation: admission.cancel_ingress.clone(),
        })
    }

    /// eD2K startup serializes these admissions. Wait only before sending a
    /// command. In particular, KadAttach may report Busy after its worker sees
    /// another live attachment, which must never requeue the original request.
    async fn submit_kad_startup(
        &self,
        charge: usize,
        make_command: impl Fn() -> Command,
    ) -> Result<Response, PersistenceError> {
        let available = self.kad_persistence_available()?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        let receipt = loop {
            let wake = available.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            match self.try_submit_reserved(charge, false, || Ok(make_command())) {
                Err(PersistenceError::Busy) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(PersistenceError::Busy);
                    }
                    tokio::time::timeout_at(deadline, wake)
                        .await
                        .map_err(|_| PersistenceError::Busy)?;
                }
                other => break other?,
            }
        };
        receipt.finish().await
    }

    pub(crate) async fn load_or_create_kad_node_id(&self) -> Result<KadNodeId, PersistenceError> {
        match self
            .submit_kad_startup(FIXED_CHARGE, || Command::KadIdentity)
            .await?
        {
            Response::KadIdentity(id) => Ok(id),
            _ => Err(PersistenceError::Worker),
        }
    }

    pub(crate) async fn attach_kad(
        &self,
        dht: &DhtNode,
    ) -> Result<KadAttachGuard, PersistenceError> {
        match self
            .submit_kad_startup(kad_runtime_charge()?, || Command::KadAttach(dht.clone()))
            .await?
        {
            Response::KadAttached(handoff) => Ok(handoff),
            _ => Err(PersistenceError::Worker),
        }
    }

    pub(crate) async fn checkpoint_kad(
        &self,
        dht: &DhtNode,
        final_snapshot: bool,
    ) -> Result<(), PersistenceError> {
        match self
            .submit_reserved_inner(kad_runtime_charge()?, final_snapshot, || {
                Ok(Command::KadCheckpoint {
                    dht: dht.clone(),
                    final_snapshot,
                })
            })
            .await?
        {
            Response::KadCheckpointed => Ok(()),
            _ => Err(PersistenceError::Worker),
        }
    }

    pub(crate) async fn finish_kad(&self, dht: &DhtNode) -> Result<(), PersistenceError> {
        let available = self.kad_persistence_available()?;
        loop {
            let notified = available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.checkpoint_kad(dht, true).await {
                Err(PersistenceError::Busy) => {
                    #[cfg(test)]
                    self.final_quota_wait.notify_one();
                    notified.await;
                }
                other => return other,
            }
        }
    }

    pub(crate) async fn finish_kad_buddy_candidates(
        &self,
        candidates: &[emulebb_metadata::KadBuddyCandidate],
    ) -> Result<(), PersistenceError> {
        if candidates.len() > emulebb_metadata::KadBuddyCandidate::CAPACITY {
            return Err(PersistenceError::TooLarge);
        }
        let charge = FIXED_CHARGE + std::mem::size_of_val(candidates);
        let available = self.kad_persistence_available()?;
        loop {
            let notified = available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self
                .submit_reserved_inner(charge, true, || {
                    Ok(Command::KadBuddyCandidates(candidates.into()))
                })
                .await
            {
                Ok(Response::KadCheckpointed) => return Ok(()),
                Ok(_) => return Err(PersistenceError::Worker),
                Err(PersistenceError::Busy) => notified.await,
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) async fn persist_kad_publish_cache(
        &self,
        work: &KadPublishCacheWork,
        final_write: bool,
    ) -> Result<Option<i64>, PersistenceError> {
        let changes = match work {
            KadPublishCacheWork::Delta(changes) | KadPublishCacheWork::MarkPage(changes) => {
                changes.as_ref()
            }
            _ => &[],
        };
        let charge = changes.iter().try_fold(FIXED_CHARGE, |charge, change| {
            charge
                .checked_add(change.payload_bytes())
                .ok_or(PersistenceError::TooLarge)
        })?;
        let available = self.kad_persistence_available()?;
        loop {
            let notified = available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self
                .submit_reserved_inner(charge, final_write, || {
                    Ok(Command::KadPublishCache(work.clone()))
                })
                .await
            {
                Ok(Response::KadPublishCacheWritten(cursor)) => return Ok(cursor),
                Ok(_) => return Err(PersistenceError::Worker),
                Err(PersistenceError::Busy) if final_write => notified.await,
                Err(error) => return Err(error),
            }
        }
    }

    fn kad_persistence_available(&self) -> Result<Arc<tokio::sync::Notify>, PersistenceError> {
        let admission = self
            .admission
            .lock()
            .map_err(|_| PersistenceError::Worker)?;
        let quota = admission
            .quota
            .lock()
            .map_err(|_| PersistenceError::Worker)?;
        Ok(Arc::clone(&quota.available))
    }

    pub(crate) async fn import_kad_owned(
        &self,
        bytes: Vec<u8>,
        pending_only: bool,
        reservation: DiscoveryImportReservation,
    ) -> Result<Result<usize, String>, PersistenceError> {
        Ok(self
            .import_kad_report(
                bytes,
                if pending_only {
                    DiscoverySource::FirstRun
                } else {
                    DiscoverySource::Import
                },
                reservation,
            )
            .await?
            .map(|report| report.records_accepted))
    }

    pub(crate) async fn import_kad_report(
        &self,
        bytes: Vec<u8>,
        source: DiscoverySource,
        reservation: DiscoveryImportReservation,
    ) -> Result<Result<DiscoveryImportReport, String>, PersistenceError> {
        let pending_only = source == DiscoverySource::FirstRun;
        let input = KadInput {
            local_file: source == DiscoverySource::LocalFile,
            bytes,
            _ingress: reservation.lease,
        };
        if input.bytes.len() > crate::NODES_DAT_MAX_BYTES
            || input.bytes.capacity() > crate::NODES_DAT_MAX_BYTES
        {
            return Err(PersistenceError::TooLarge);
        }
        {
            let admission = self
                .admission
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            if !Arc::ptr_eq(&admission.quota, &input._ingress.quota) {
                return Err(PersistenceError::Worker);
            }
        }
        let charge = kad_import_charge()?
            .checked_sub(crate::NODES_DAT_MAX_BYTES)
            .ok_or(PersistenceError::Worker)?;
        match self
            .submit_reserved(charge, || {
                Ok(Command::KadImport {
                    input,
                    pending_only,
                })
            })
            .await?
        {
            Response::KadImported(result) => Ok(result),
            _ => Err(PersistenceError::Worker),
        }
    }

    pub(crate) async fn load_kad(&self) -> Result<LeasedKadSnapshot, PersistenceError> {
        match self
            .submit_reserved(kad_charge()?, || Ok(Command::KadLoad))
            .await?
        {
            Response::KadLoaded(snapshot) => Ok(snapshot),
            _ => Err(PersistenceError::Worker),
        }
    }
}

pub(super) fn kad_charge() -> Result<usize, PersistenceError> {
    KAD_RESERVED_CAPACITY
        .checked_mul(std::mem::size_of::<KadRoutingContact>())
        .and_then(|bytes| bytes.checked_add(FIXED_CHARGE))
        .ok_or(PersistenceError::TooLarge)
}

pub(super) fn kad_runtime_charge() -> Result<usize, PersistenceError> {
    let per_contact = std::mem::size_of::<KadRoutingContact>()
        + std::mem::size_of::<RoutingSnapshotContact>()
        + std::mem::size_of::<emulebb_kad_routing::Contact>()
        + 2 * std::mem::size_of::<emulebb_kad_dht::RoutingKeyProjection>()
        + std::mem::size_of::<(std::net::Ipv4Addr, Option<u32>)>()
        + 4 * std::mem::size_of::<emulebb_kad_proto::NodeId>();
    KAD_RESERVED_CAPACITY
        .checked_mul(per_contact)
        .and_then(|bytes| bytes.checked_add(FIXED_CHARGE))
        .ok_or(PersistenceError::TooLarge)
}

pub(super) fn kad_scratch_tree_bound() -> Result<usize, PersistenceError> {
    // WHY: can_split bounds internal nodes: all nodes below KBASE, then at
    // most KK nodes at each remaining depth. Each leaf has at most K contacts.
    let splits = (1usize << emulebb_kad_proto::KBASE) - 1
        + emulebb_kad_proto::KK * (127 - emulebb_kad_proto::KBASE);
    let zones = 1 + 2 * splits;
    let leaves = 1 + splits;
    zones
        .checked_mul(std::mem::size_of::<emulebb_kad_routing::RoutingZone>())
        .and_then(|n| {
            n.checked_add(
                (leaves + 3)
                    * emulebb_kad_proto::K.next_power_of_two()
                    * std::mem::size_of::<emulebb_kad_routing::Contact>(),
            )
        })
        .and_then(|n| {
            n.checked_add(
                2 * KAD_RESERVED_CAPACITY
                    * (std::mem::size_of::<(std::net::Ipv4Addr, usize)>()
                        + std::mem::size_of::<([u8; 3], usize)>()
                        + 2),
            )
        })
        .ok_or(PersistenceError::TooLarge)
}

pub(super) fn kad_import_charge() -> Result<usize, PersistenceError> {
    let tree = kad_scratch_tree_bound()?;
    let snapshot = KAD_RESERVED_CAPACITY
        .checked_mul(std::mem::size_of::<RoutingSnapshotContact>())
        .ok_or(PersistenceError::TooLarge)?;
    let loaded = KAD_RESERVED_CAPACITY
        .checked_mul(
            std::mem::size_of::<KadRoutingContact>()
                + std::mem::size_of::<emulebb_kad_dht::RoutingKeyProjection>()
                + std::mem::size_of::<(std::net::Ipv4Addr, Option<u32>)>(),
        )
        .ok_or(PersistenceError::TooLarge)?;
    let ids = 2usize
        .checked_mul(KAD_RESERVED_CAPACITY)
        .and_then(|n| n.checked_mul(std::mem::size_of::<emulebb_kad_proto::NodeId>() + 1))
        .ok_or(PersistenceError::TooLarge)?;
    let preparation = tree
        .max(loaded)
        .checked_add(snapshot)
        .and_then(|n| n.checked_add(ids))
        .and_then(|n| n.checked_add(crate::NODES_DAT_MAX_BYTES))
        .ok_or(PersistenceError::TooLarge)?;
    let publication = tree
        .checked_add(ids)
        .and_then(|n| n.checked_add(snapshot))
        .and_then(|n| {
            n.checked_add(KAD_RESERVED_CAPACITY * std::mem::size_of::<KadRoutingContact>())
        })
        .ok_or(PersistenceError::TooLarge)?;
    preparation
        .max(publication)
        .checked_add(FIXED_CHARGE)
        .ok_or(PersistenceError::TooLarge)
}
