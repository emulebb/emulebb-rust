//! Aggregate latency for the bounded persistence coordinator.
use super::{Command, Instant, StdMutex, category};
use std::{sync::Arc, time::Duration};

const SLOW_MS: u64 = 100;
const SLOW: Duration = Duration::from_millis(SLOW_MS);

/// Owner-lifetime threshold crossings. A command can cross multiple thresholds.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceLatency {
    pub admitted: u64,
    pub slow_admission: u64,
    pub slow_queue: u64,
    pub slow_service: u64,
    pub slow_publication: u64,
}

/// In-memory observations only. Availability indicates a lazy owner exists.
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceDiagnostics {
    pub available: bool,
    pub faulted: bool,
    /// Attempts rejected by the bounded command queue or admission quota.
    pub busy: u64,
    pub slow_threshold_ms: u64,
    pub bulk: PersistenceLatency,
    pub operator: PersistenceLatency,
    pub background: PersistenceLatency,
}

impl Default for PersistenceDiagnostics {
    fn default() -> Self {
        Self {
            available: false,
            faulted: false,
            busy: 0,
            slow_threshold_ms: SLOW_MS,
            bulk: PersistenceLatency::default(),
            operator: PersistenceLatency::default(),
            background: PersistenceLatency::default(),
        }
    }
}

impl crate::EmulebbCore {
    /// Read the existing owner without opening a profile or submitting work.
    pub fn persistence_diagnostics(&self) -> PersistenceDiagnostics {
        let owner = match self.persistence_owner.inner.lock() {
            Ok(slot) => slot.owner.clone(),
            Err(_) => {
                return PersistenceDiagnostics {
                    faulted: true,
                    ..Default::default()
                };
            }
        };
        let Some(owner) = owner else {
            return PersistenceDiagnostics::default();
        };
        let faulted = owner.check_coherent_state().is_err();
        let counts = *owner.counters.lock();
        PersistenceDiagnostics {
            available: true,
            faulted,
            ..counts
        }
    }
}

#[derive(Default)]
pub(super) struct Counters(StdMutex<PersistenceDiagnostics>);

impl Counters {
    fn lock(&self) -> std::sync::MutexGuard<'_, PersistenceDiagnostics> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn busy(&self) {
        let mut counts = self.lock();
        counts.busy = counts.busy.saturating_add(1);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Class {
    Bulk,
    Operator,
    Background,
}

impl Command {
    pub(super) fn class(&self) -> Class {
        match self {
            Self::Downloads(command) if command.is_bulk() => Class::Bulk,
            Self::LibraryTags(crate::LibraryTagRequest::Change { hashes, .. })
                if hashes.len() > 1 =>
            {
                Class::Bulk
            }
            Self::LibrarySharing(command) if command.is_bulk() => Class::Bulk,
            Self::Servers(command) if command.is_bulk() => Class::Bulk,
            Self::Category(
                category::CategoryCommand::DeleteRoot { .. }
                | category::CategoryCommand::Delete { .. },
            )
            | Self::KadImport { .. }
            | Self::KadCheckpoint { .. } => Class::Bulk,
            Self::RootLoss(_)
            | Self::ContentObservations(_)
            | Self::SearchTransition(_)
            | Self::KadLoad
            | Self::KadIdentity
            | Self::KadAttach(_)
            | Self::KadPublishCache(_)
            | Self::KadBuddyCandidates(_) => Class::Background,
            Self::Settings(_)
            | Self::Servers(_)
            | Self::RootRead(_)
            | Self::Add { .. }
            | Self::Delete { .. }
            | Self::Category(_)
            | Self::SearchSessions(_)
            | Self::SearchCreate(_)
            | Self::SearchRead(_)
            | Self::LibraryTags(_)
            | Self::IgnoreRules(_)
            | Self::LibrarySharing(_)
            | Self::LibraryMetadata(_)
            | Self::Downloads(_) => Class::Operator,
        }
    }
}

impl Class {
    fn update(self, counters: &Counters, update: impl FnOnce(&mut PersistenceLatency)) {
        let mut counts = counters.lock();
        update(match self {
            Self::Bulk => &mut counts.bulk,
            Self::Operator => &mut counts.operator,
            Self::Background => &mut counts.background,
        });
    }

    pub(super) fn admit(self, counters: &Counters, admission: Duration) {
        self.update(counters, |counts| {
            counts.admitted = counts.admitted.saturating_add(1);
            if admission >= SLOW {
                counts.slow_admission = counts.slow_admission.saturating_add(1);
            }
        });
    }
}

/// Keep the class after dispatch consumes the command. Deferred search retries
/// retain active time but their intentional backoff is neither service nor queue.
pub(super) struct Timing {
    class: Class,
    counters: Arc<Counters>,
    started: Instant,
    queued: bool,
    publication: Option<Instant>,
    service_time: Duration,
    publication_time: Duration,
}

impl Timing {
    pub(super) fn new(class: Class, counters: Arc<Counters>, enqueued: Instant) -> Self {
        Self {
            class,
            counters,
            started: enqueued,
            queued: true,
            publication: None,
            service_time: Duration::ZERO,
            publication_time: Duration::ZERO,
        }
    }

    pub(super) fn dispatch(&mut self, now: Instant) {
        if self.queued && now.duration_since(self.started) >= SLOW {
            self.class.update(&self.counters, |counts| {
                counts.slow_queue = counts.slow_queue.saturating_add(1);
            });
        }
        self.queued = false;
        self.started = now;
    }

    /// Service includes preparation and worker round trips until a distinct
    /// cache, runtime or reply projection begins. Opaque native calls stay whole.
    pub(super) fn publish(&mut self) {
        self.publication = Some(Instant::now());
    }

    pub(super) fn pause(&mut self, now: Instant) {
        let end = self.publication.take().unwrap_or(now);
        self.service_time += end.duration_since(self.started);
        self.publication_time += now.duration_since(end);
    }

    pub(super) fn finish(&mut self, now: Instant) {
        self.pause(now);
        if self.service_time >= SLOW || self.publication_time >= SLOW {
            self.class.update(&self.counters, |counts| {
                if self.service_time >= SLOW {
                    counts.slow_service = counts.slow_service.saturating_add(1);
                }
                if self.publication_time >= SLOW {
                    counts.slow_publication = counts.slow_publication.saturating_add(1);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence_owner::{PublicationGate, tests::wait_for_slots};

    #[tokio::test]
    async fn bulk_service_and_operator_queue_are_distinct() {
        let core =
            crate::EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap())
                .unwrap();
        assert!(!core.persistence_diagnostics().available);
        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        core.metadata_store.create_library_tag("Sample").unwrap();
        let gate = Arc::new(PublicationGate::default());
        *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
        // The tag gate precedes SQLite dispatch, so this is still service.
        let bulk = {
            let owner = Arc::clone(&owner);
            tokio::spawn(async move {
                owner
                    .library_tags(&crate::LibraryTagRequest::Change {
                        tag: "Sample".into(),
                        hashes: vec!["11".repeat(16), "22".repeat(16)],
                        assigned: true,
                    })
                    .await
                    .unwrap()
                    .is_ok()
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .unwrap();
        *owner.publication_gate.lock().unwrap() = None;
        let short = {
            let owner = Arc::clone(&owner);
            tokio::spawn(async move { owner.delete("33".repeat(16)).await })
        };
        wait_for_slots(&owner, 2).await;
        assert!(matches!(
            owner.try_submit_reserved(super::super::MAX_BYTES, false, || unreachable!()),
            Err(crate::PersistenceError::Busy)
        ));
        tokio::time::sleep(SLOW + Duration::from_millis(20)).await;
        gate.release.notify_one();
        assert!(bulk.await.unwrap());
        assert!(short.await.unwrap().unwrap().is_none());
        let snapshot = core.persistence_diagnostics();
        assert!(snapshot.available && !snapshot.faulted);
        assert_eq!(snapshot.busy, 1);
        assert_eq!(snapshot.bulk.admitted, 1);
        assert_eq!(snapshot.bulk.slow_service, 1);
        assert_eq!(snapshot.bulk.slow_publication, 0);
        assert_eq!(snapshot.operator.admitted, 1);
        assert_eq!(snapshot.operator.slow_queue, 1);
        let quota = Arc::clone(&owner.admission.lock().unwrap().quota);
        super::super::fault_profile_admission(
            &core.state,
            &Arc::downgrade(&owner.admission),
            &quota,
        )
        .await
        .unwrap();
        assert!(core.persistence_diagnostics().faulted);
        owner.close_and_drain().await.unwrap();
    }

    #[test]
    fn admission_threshold_is_inclusive_and_counts_saturate() {
        let counts = Counters::default();
        counts.lock().operator.admitted = u64::MAX;
        Class::Operator.admit(&counts, SLOW - Duration::from_millis(1));
        Class::Operator.admit(&counts, SLOW);
        let snapshot = counts.lock().operator;
        assert_eq!(snapshot.admitted, u64::MAX);
        assert_eq!(snapshot.slow_admission, 1);
    }

    #[test]
    fn publication_and_backoff_do_not_inflate_service_or_queue() {
        let counts = Arc::new(Counters::default());
        let start = Instant::now();
        let mut timing = Timing::new(Class::Background, Arc::clone(&counts), start);
        timing.dispatch(start);
        timing.pause(start);
        timing.dispatch(start + SLOW);
        timing.publication = Some(start + SLOW);
        timing.finish(start + SLOW + SLOW);
        let snapshot = counts.lock().background;
        assert_eq!(snapshot.slow_publication, 1);
        assert_eq!(snapshot.slow_service, 0);
        assert_eq!(snapshot.slow_queue, 0);
    }
}
