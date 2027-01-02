//! Bounded ordered persistence for durable mutations.

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex, Weak, mpsc},
    time::Instant,
};
use tokio::sync::{Mutex, mpsc as async_mpsc, oneshot};

use crate::{DiscoveryImportReport, Friend, core_state::CoreState, kad_persistence, profile_state};
use emulebb_kad_dht::{
    DhtNode, RoutingProjection, RoutingSnapshotContact, bootstrap::BootstrapOnlyNodes,
};
use emulebb_metadata::{
    KAD_ROUTING_MAX_CONTACTS, KadNodeId, KadRoutingContact, KadRoutingSnapshot, MetadataStore,
};

pub(crate) mod category;
pub(crate) mod content_observations;
mod diagnostics;
pub use diagnostics::{PersistenceDiagnostics, PersistenceLatency};
mod download;
mod download_create;
pub(crate) use download_create::DownloadCreateCommand;
mod download_patch;
mod kad;
pub(crate) use kad::KadPublishCacheWork;
pub(crate) mod ignore_rules;
mod library_metadata;
mod library_roots;
mod library_sharing;
mod library_tags;
mod network_hints;
use network_hints::NetworkHints;
pub(crate) mod search_create;
mod search_read;
mod search_sessions;
pub(crate) mod search_transition;
mod servers;
mod settings;

#[cfg(test)]
mod download_tests;
#[cfg(test)]
#[path = "persistence_owner/kad_tests.rs"]
mod kad_tests;
#[cfg(test)]
mod tests;

const MAX_SLOTS: usize = 64;
const MAX_BYTES: usize = 8 * 1024 * 1024;
// Charge four copies of variable backing storage for request, worker/SQL
// conversion, cache publication and response, plus fixed command overhead.
// Allocator bookkeeping and thread stacks are outside this payload budget.
const FIXED_CHARGE: usize = 1024;
// Reserve for the next power-of-two allocation as well as an exact-capacity
// allocation; capacity is checked before filling a returned buffer.
const KAD_RESERVED_CAPACITY: usize = 16_384;

#[derive(Debug, Clone)]
pub enum PersistenceError {
    Busy,
    TooLarge,
    Closing,
    Storage(String),
    Worker,
    CommittedAfterWorkerFailure,
    CommittedPublicationFailed,
    CommittedReplyTooLarge,
    CommitUnknown,
}

impl std::fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("persistence capacity is exhausted"),
            Self::TooLarge => f.write_str("persistence request exceeds the payload limit"),
            Self::Closing => f.write_str("persistence is shutting down"),
            Self::Storage(error) => write!(f, "persistence failed: {error}"),
            Self::Worker => f.write_str("persistence worker failed"),
            Self::CommittedAfterWorkerFailure => {
                f.write_str("persistence committed despite a worker failure")
            }
            Self::CommittedPublicationFailed => {
                f.write_str("persistence committed but derived publication did not complete")
            }
            Self::CommittedReplyTooLarge => {
                f.write_str("persistence committed but the response exceeds the payload limit")
            }
            Self::CommitUnknown => f.write_str("persistence commit outcome is unknown"),
        }
    }
}
impl std::error::Error for PersistenceError {}

impl From<&emulebb_ed2k::ed2k_transfer::LocalMutationError> for PersistenceError {
    fn from(error: &emulebb_ed2k::ed2k_transfer::LocalMutationError) -> Self {
        use emulebb_ed2k::ed2k_transfer::LocalMutationError;
        match error {
            LocalMutationError::Busy => Self::Busy,
            LocalMutationError::Closing => Self::Closing,
            LocalMutationError::TooLarge => Self::TooLarge,
            LocalMutationError::Storage => Self::Storage("database operation failed".into()),
            LocalMutationError::Committed => Self::CommittedPublicationFailed,
            LocalMutationError::Unknown => Self::CommitUnknown,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CategoryNameConflict;
impl std::fmt::Display for CategoryNameConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("category name already exists")
    }
}
impl std::error::Error for CategoryNameConflict {}

enum Command {
    Settings(settings::SettingsCommand),
    Servers(servers::ServerCommand),
    RootRead(crate::library_roots::Query),
    RootLoss(i64),
    Add {
        hash: String,
        name: String,
        browse_key_sha256: Option<[u8; 32]>,
    },
    Delete {
        hash: String,
    },
    Category(category::CategoryCommand),
    ContentObservations(Box<content_observations::ObservationCommand>),
    SearchSessions(search_sessions::SearchCommand),
    SearchCreate(search_create::CreateCommand),
    SearchTransition(search_transition::Attempt),
    SearchRead(search_read::Query),
    LibraryTags(crate::LibraryTagRequest),
    IgnoreRules(ignore_rules::IgnoreRuleCommand),
    LibrarySharing(library_sharing::SharingCommand),
    LibraryMetadata(library_metadata::MetadataCommand),
    Downloads(download::DownloadCommand),
    KadLoad,
    KadIdentity,
    KadAttach(DhtNode),
    KadCheckpoint {
        dht: DhtNode,
        final_snapshot: bool,
    },
    KadPublishCache(KadPublishCacheWork),
    NetworkHints(NetworkHints),
    KadImport {
        input: KadInput,
        pending_only: bool,
    },
}

enum Response {
    SettingsRead(Box<crate::LibraryReply<crate::SettingsSnapshot>>),
    SettingsWrite(Box<settings::WriteOutcome>),
    Servers(Result<servers::ServerOutcome, emulebb_metadata::ServerEndpointConflict>),
    RootRead(crate::LibraryReply<crate::library_roots::Value>),
    RootLoss,
    ContentObserved(Result<(), PersistenceError>),
    SearchMutated(bool),
    SearchCreated(anyhow::Result<crate::Search>),
    SearchTransitioned,
    RetrySearchTransition,
    SearchRead(crate::LibraryReply<search_read::Value>),
    Friend(Option<Friend>),
    Category(Result<Option<crate::Category>, CategoryNameConflict>),
    LibraryTags(Result<crate::LibraryTagReply, emulebb_metadata::LibraryTagError>),
    IgnoreRules(Option<crate::SharedFileIgnoresReply>),
    LibrarySharing(crate::LibrarySharingReply),
    LibraryMetadata(bool),
    Downloads(crate::DownloadControlBatch),
    DownloadPatched(Result<crate::DownloadChange, emulebb_metadata::DownloadPatchError>),
    DownloadCreated(anyhow::Result<(bool, crate::DownloadCreateReply)>),
    RootWatch(Option<crate::LibraryRootWriteReply>),
    RootCreated(Option<crate::LibraryRootWriteReply>),
    RootDeleted(emulebb_metadata::MetadataLibraryRootDelete),
    KadLoaded(LeasedKadSnapshot),
    KadIdentity(KadNodeId),
    KadAttached(KadAttachGuard),
    Checkpointed,
    KadPublishCacheWritten(Option<i64>),
    KadImported(Result<DiscoveryImportReport, String>),
}

impl Response {
    /// Bulk receipts retain earlier outcomes even if one item faults the owner.
    fn has_uncertain_commit(&self) -> bool {
        match self {
            Self::LibraryTags(Ok(reply)) => {
                matches!(reply.value(), crate::LibraryTagValue::Assignments(items) if items.iter().any(|item| {
                    matches!(&item.change, crate::LibraryTagChange::Failed(PersistenceError::CommitUnknown))
                }))
            }
            Self::LibrarySharing(reply) => reply
                .value()
                .iter()
                .any(|item| matches!(&item.outcome, Err(PersistenceError::CommitUnknown))),
            Self::Downloads(batch) => batch
                .results()
                .iter()
                .any(|item| item.outcome == Err(crate::DownloadControlError::CommitUnknown)),
            _ => false,
        }
    }
}

async fn fault_profile_admission(
    state: &Mutex<CoreState>,
    admission: &Weak<StdMutex<Admission>>,
    quota: &StdMutex<Quota>,
) -> Result<(), PersistenceError> {
    // Serialize the fault with readers of the cache.
    if let Some(shared) = admission.upgrade() {
        let _state = state.lock().await;
        let mut admission = shared.lock().map_err(|_| PersistenceError::Worker)?;
        quota.lock().map_err(|_| PersistenceError::Worker)?.faulted = true;
        admission.cancel_ingress.cancel();
        admission.sender.take();
    } else {
        quota.lock().map_err(|_| PersistenceError::Worker)?.faulted = true;
    }
    Ok(())
}

/// Keeps a returned snapshot charged independently of a request slot.
pub(crate) struct LeasedKadSnapshot {
    snapshot: KadRoutingSnapshot,
    _lease: ByteLease,
}

impl LeasedKadSnapshot {
    pub(crate) fn snapshot(&self) -> &KadRoutingSnapshot {
        &self.snapshot
    }
}

struct CommandReceipt {
    response: oneshot::Receiver<Result<Response, PersistenceError>>,
    release_complete: oneshot::Receiver<()>,
    transfers_attach_permit: bool,
}

impl CommandReceipt {
    async fn finish(self) -> Result<Response, PersistenceError> {
        let result = self.response.await.map_err(|_| PersistenceError::Worker)?;
        if !self.transfers_attach_permit {
            self.release_complete
                .await
                .map_err(|_| PersistenceError::Worker)?;
        }
        result
    }
}

struct Request {
    command: Command,
    permit: Permit,
    response: oneshot::Sender<Result<Response, PersistenceError>>,
    enqueued: Instant,
    timing: diagnostics::Timing,
    handoff: Option<oneshot::Receiver<()>>,
    released: oneshot::Sender<()>,
}

struct ActiveCategory {
    request: Request,
    result: Result<Response, PersistenceError>,
    completion: Pin<Box<dyn Future<Output = Result<(), PersistenceError>> + Send>>,
}

/// Dropping an uncommitted startup handoff retires its unpublished DHT.
pub(crate) struct KadAttachGuard(Option<oneshot::Sender<()>>);

impl KadAttachGuard {
    pub(crate) fn commit(mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

struct Admission {
    sender: Option<async_mpsc::Sender<Request>>,
    stopping: bool,
    cancel_ingress: tokio_util::sync::CancellationToken,
    quota: Arc<StdMutex<Quota>>,
}

struct Quota {
    faulted: bool,
    slots: usize,
    bytes: usize,
    available: Arc<tokio::sync::Notify>,
}

struct Permit {
    quota: Arc<StdMutex<Quota>>,
    bytes: usize,
}

pub(crate) struct ByteLease {
    quota: Arc<StdMutex<Quota>>,
    bytes: usize,
}

impl ByteLease {
    pub(crate) fn output_limit(&self) -> usize {
        MAX_BYTES - self.bytes
    }

    pub(crate) fn reserve_output(&self, bytes: usize) -> Result<Self, PersistenceError> {
        if bytes > self.output_limit() {
            return Err(PersistenceError::TooLarge);
        }
        let mut quota = self.quota.lock().map_err(|_| PersistenceError::Worker)?;
        quota.bytes = quota
            .bytes
            .checked_add(bytes)
            .filter(|&total| total <= MAX_BYTES)
            .ok_or(PersistenceError::Busy)?;
        Ok(Self {
            quota: Arc::clone(&self.quota),
            bytes,
        })
    }

    pub(crate) fn shrink_to(&mut self, bytes: usize) -> Result<(), PersistenceError> {
        let released = self
            .bytes
            .checked_sub(bytes)
            .ok_or(PersistenceError::Worker)?;
        let mut quota = self.quota.lock().map_err(|_| PersistenceError::Worker)?;
        quota.bytes -= released;
        self.bytes = bytes;
        quota.available.notify_waiters();
        Ok(())
    }
}

/// Local uploads can acknowledge an empty profile. Fetched sources must
/// contribute usable seeds, and first-run sources can only claim pending lists.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoverySource {
    FirstRun,
    Import,
    LocalFile,
}

struct KadInput {
    local_file: bool,
    bytes: Vec<u8>,
    _ingress: ByteLease,
}

/// A bounded discovery response reservation, released on cancellation.
pub(crate) struct DiscoveryImportReservation {
    lease: ByteLease,
    payload_bytes: usize,
    cancellation: tokio_util::sync::CancellationToken,
}

impl DiscoveryImportReservation {
    /// Resolve when shutdown cancels pre-enqueue discovery preparation.
    pub(crate) async fn cancelled(&self) {
        self.cancellation.cancelled().await;
    }

    /// The transport frame is gone once body collection returns.
    pub(crate) fn finish_preparation(&mut self) -> Result<(), PersistenceError> {
        self.lease.shrink_to(self.payload_bytes)
    }
}

#[derive(Default)]
struct KadRuntimeSlot {
    attached: Option<KadRuntime>,
    bootstrap_seeds: BootstrapOnlyNodes,
    recovery_seeds: emulebb_kad_dht::bootstrap::RecoverySeeds,
}

struct KadRuntime {
    dht: Option<DhtNode>,
    instance: emulebb_kad_dht::DhtInstance,
    revision: i64,
    finished: bool,
    baseline: Option<(RoutingProjection, ByteLease)>,
}

impl Drop for ByteLease {
    fn drop(&mut self) {
        if let Ok(mut quota) = self.quota.lock() {
            quota.bytes -= self.bytes;
            quota.available.notify_waiters();
        }
    }
}

impl Permit {
    fn transfer_bytes(&mut self, bytes: usize) -> Result<ByteLease, PersistenceError> {
        if bytes > self.bytes {
            return Err(PersistenceError::TooLarge);
        }
        self.bytes -= bytes;
        Ok(ByteLease {
            quota: Arc::clone(&self.quota),
            bytes,
        })
    }
    fn extend(&mut self, extra: usize) -> Result<(), PersistenceError> {
        if self.bytes.checked_add(extra).is_none_or(|n| n > MAX_BYTES) {
            return Err(PersistenceError::TooLarge);
        }
        let mut quota = self.quota.lock().map_err(|_| PersistenceError::Worker)?;
        let bytes = quota
            .bytes
            .checked_add(extra)
            .ok_or(PersistenceError::Busy)?;
        if bytes > MAX_BYTES {
            return Err(PersistenceError::Busy);
        }
        quota.bytes = bytes;
        self.bytes += extra;
        Ok(())
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut quota) = self.quota.lock() {
            quota.slots -= 1;
            quota.bytes -= self.bytes;
            quota.available.notify_waiters();
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "The SQLite worker has a one-slot channel and search creation reserves fixed overhead and payload bytes before submission."
)]
enum DbCommand {
    Settings(settings::SqlCommand),
    Servers(servers::SqlCommand),
    RootRead(crate::library_roots::Query),
    RootLoss(i64),
    SearchRead(search_read::Query),
    SearchCreate(emulebb_metadata::MetadataSearchData),
    SearchUpdate(i64, emulebb_metadata::MetadataSearchTransition, Vec<String>),
    SearchRemove(Option<i64>),
    SearchStop(i64),
    Add(Friend, Option<[u8; 32]>),
    Delete(Friend),
    Category(category::CategoryDbCommand),
    ContentObservations {
        events: Vec<emulebb_metadata::MetadataContentObservationEvent>,
        projection: Option<emulebb_metadata::MetadataSearchProjection>,
    },
    LibraryTags(crate::LibraryTagRequest),
    IgnoreRules(ignore_rules::IgnoreRuleRequest),
    KadLoad,
    KadIdentity,
    KadReplace {
        expected_revision: i64,
        contacts: Vec<KadRoutingContact>,
    },
    KadPublishCache(KadPublishCacheWork),
    NetworkHints(NetworkHints),
    KadMerge {
        input: KadInput,
        seed: Vec<RoutingSnapshotContact>,
        identity: KadNodeId,
        revision: i64,
        pending_only: bool,
    },
}

enum KadMergeOutcome {
    BootstrapOnly(usize, BootstrapOnlyNodes),
    Invalid(String),
    NotApplied(DiscoveryImportReport),
    Applied {
        revision: i64,
        report: DiscoveryImportReport,
        records: Vec<RoutingSnapshotContact>,
    },
}

enum DbResponse {
    Settings(Box<settings::SqlOutcome>),
    Servers(Result<servers::ServerWrite, emulebb_metadata::ServerEndpointConflict>),
    RootRead(crate::library_roots::Value),
    RootLoss,
    SearchRead(search_read::Value),
    SearchCreated(Result<i64, emulebb_metadata::MissingSearchParent>),
    SearchUpdated(emulebb_metadata::MetadataSearchTransitionReceipt),
    SearchMutated(bool),
    ContentObserved(Option<emulebb_metadata::MetadataSearchPublication>),
    Friend(Friend, bool),
    Category(category::CategoryWrite),
    LibraryTags(library_tags::Outcome),
    IgnoreRules(bool, Option<emulebb_metadata::SharedIgnoreSnapshot>),
    KadLoaded(KadRoutingSnapshot),
    KadIdentity(KadNodeId),
    KadReplaced(Option<i64>),
    NetworkHintsSaved,
    KadPublishCacheWritten(Option<i64>),
    KadMerged(KadMergeOutcome),
}
pub(crate) struct DbRequest {
    command: DbCommand,
    response: oneshot::Sender<Result<DbResponse, PersistenceError>>,
}

#[derive(Default)]
pub(crate) struct PersistenceSlot {
    inner: StdMutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    closed: bool,
    stopping: bool,
    owner: Option<Arc<PersistenceOwner>>,
}

impl PersistenceSlot {
    pub(crate) fn stop_regular_admission(&self) -> Result<(), PersistenceError> {
        let mut slot = self.inner.lock().map_err(|_| PersistenceError::Worker)?;
        slot.stopping = true;
        if let Some(owner) = &slot.owner {
            let mut admission = owner
                .admission
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            admission.stopping = true;
            admission.cancel_ingress.cancel();
        }
        Ok(())
    }
    pub(crate) fn check_coherent_state(&self) -> Result<(), PersistenceError> {
        let slot = self.inner.lock().map_err(|_| PersistenceError::Worker)?;
        if let Some(owner) = &slot.owner {
            owner.check_coherent_state()?;
        }
        Ok(())
    }
    pub(crate) fn owner(
        &self,
        store: &MetadataStore,
        state: &Arc<Mutex<CoreState>>,
    ) -> Result<Arc<PersistenceOwner>, PersistenceError> {
        let mut slot = self.inner.lock().map_err(|_| PersistenceError::Worker)?;
        if slot.closed {
            return Err(PersistenceError::Closing);
        }
        if let Some(owner) = &slot.owner {
            return Ok(Arc::clone(owner));
        }
        if slot.stopping {
            return Err(PersistenceError::Closing);
        }
        let owner = PersistenceOwner::start(store.clone(), Arc::clone(state))?;
        slot.owner = Some(Arc::clone(&owner));
        Ok(owner)
    }

    pub(crate) async fn close_and_drain(&self) -> Result<(), PersistenceError> {
        let owner = {
            let mut slot = self.inner.lock().map_err(|_| PersistenceError::Worker)?;
            slot.closed = true;
            slot.owner.clone()
        };
        if let Some(owner) = owner {
            owner.close_and_drain().await
        } else {
            Ok(())
        }
    }
}

/// One coordinator and one blocking worker. Clones share admission and ordering.
pub(crate) struct PersistenceOwner {
    counters: Arc<diagnostics::Counters>,
    admission: Arc<StdMutex<Admission>>,
    join: Mutex<DrainState>,
    #[cfg(test)]
    fault: Arc<std::sync::atomic::AtomicU8>,
    #[cfg(test)]
    publication_gate: Arc<StdMutex<Option<Arc<PublicationGate>>>>,
    #[cfg(test)]
    worker_started: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    category_page_gate: crate::TestWorkerGate,
    #[cfg(test)]
    kad_publish_cache_gate: crate::TestWorkerGate,
    #[cfg(test)]
    final_quota_wait: Arc<tokio::sync::Notify>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct PublicationGate {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

struct DrainState {
    join: Option<tokio::task::JoinHandle<Result<(), PersistenceError>>>,
    outcome: Option<Result<(), PersistenceError>>,
}

impl PersistenceOwner {
    pub(crate) fn check_coherent_state(&self) -> Result<(), PersistenceError> {
        let admission = self
            .admission
            .lock()
            .map_err(|_| PersistenceError::Worker)?;
        if admission
            .quota
            .lock()
            .map_err(|_| PersistenceError::Worker)?
            .faulted
        {
            return Err(PersistenceError::CommitUnknown);
        }
        Ok(())
    }

    pub(crate) fn start(
        store: MetadataStore,
        state: Arc<Mutex<CoreState>>,
    ) -> Result<Arc<Self>, PersistenceError> {
        let (db_tx, db_rx) = mpsc::sync_channel::<DbRequest>(1);
        #[cfg(test)]
        let fault = Arc::new(std::sync::atomic::AtomicU8::new(0));
        #[cfg(test)]
        let worker_fault = Arc::clone(&fault);
        #[cfg(test)]
        let worker_started = Arc::new(tokio::sync::Notify::new());
        #[cfg(test)]
        let worker_started_signal = Arc::clone(&worker_started);
        #[cfg(test)]
        let publication_gate = Arc::new(StdMutex::new(None::<Arc<PublicationGate>>));
        #[cfg(test)]
        let coordinator_gate = Arc::clone(&publication_gate);
        #[cfg(test)]
        let category_page_gate = Arc::new(StdMutex::new(
            None::<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
        ));
        #[cfg(test)]
        let worker_page_gate = Arc::clone(&category_page_gate);
        #[cfg(test)]
        let kad_publish_cache_gate: crate::TestWorkerGate = Arc::default();
        #[cfg(test)]
        let worker_kad_publish_cache_gate = Arc::clone(&kad_publish_cache_gate);
        #[cfg(test)]
        let final_quota_wait = Arc::new(tokio::sync::Notify::new());
        let worker = std::thread::Builder::new()
            .name("emulebb-persistence".into())
            .spawn(move || {
                let mut nat_ports_retired = false;
                while let Ok(request) = db_rx.recv() {
                    if let DbCommand::Settings(command) = &request.command {
                        let writing = command.writes();
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            settings::execute(&store, command, &mut nat_ports_retired)
                        }));
                        let result = match outcome {
                            Ok(value) => value.map(|outcome| DbResponse::Settings(Box::new(outcome))),
                            Err(_) => Err(if writing { PersistenceError::CommitUnknown } else { PersistenceError::Worker }),
                        };
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::RootLoss(id) = &request.command {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.mark_library_root_scan_required(*id)));
                        let result = match outcome {
                            Ok(Ok(_)) => Ok(DbResponse::RootLoss),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "failed to persist watcher loss");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::RootRead(query) = &request.command {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| library_roots::load(&store, query)));
                        let result = match outcome {
                            Ok(Ok(value)) => Ok(DbResponse::RootRead(value)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "library root read failed");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::Worker),
                        };
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::SearchRead(query) = &request.command {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| search_read::load(&store, query)));
                        let result = match outcome {
                            Ok(Ok(seed)) => Ok(DbResponse::SearchRead(seed)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "search page read failed");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::Worker),
                        };
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::SearchUpdate(id, header, hashes) = &request.command {
                        let result = search_transition::execute(
                            &store,
                            *id,
                            header,
                            hashes,
                            #[cfg(test)]
                            worker_fault.swap(0, std::sync::atomic::Ordering::SeqCst),
                        );
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::SearchCreate(header) = &request.command {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.create_search(header)));
                        let result = match outcome {
                            Ok(Ok(id)) => Ok(DbResponse::SearchCreated(Ok(id))),
                            Ok(Err(error)) if error.is::<emulebb_metadata::MissingSearchParent>() => Ok(DbResponse::SearchCreated(Err(emulebb_metadata::MissingSearchParent))),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "search creation SQL failed");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::SearchStop(id) = &request.command {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.stop_search(*id, time::OffsetDateTime::now_utc().unix_timestamp())));
                        let result = match outcome {
                            Ok(Ok(found)) => Ok(DbResponse::SearchMutated(found)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "search stop SQL failed");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = request.response.send(result);
                        continue;
                    }
                    if let DbCommand::SearchRemove(id) = &request.command {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            match id {
                                Some(id) => store.delete_search(*id),
                                None => store.clear_searches().map(|()| true),
                            }
                        }));
                        let result = match result {
                            Ok(Ok(removed)) => Ok(DbResponse::SearchMutated(removed)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "search removal SQL failed");
                                Err(PersistenceError::Storage("database operation failed".into()))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = request.response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::ContentObservations { .. }) {
                        let DbRequest { command, response } = request;
                        let DbCommand::ContentObservations { events, projection } = command else { unreachable!() };
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            content_observations::execute(&store, &events, projection.as_ref())
                        }));
                        let result = match outcome {
                            Ok(value) => value.map(DbResponse::ContentObserved),
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::LibraryTags(_)) {
                        let DbRequest { command, response } = request;
                        let DbCommand::LibraryTags(command) = command else { unreachable!() };
                        let writing = command.writes();
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| library_tags::execute(&store, command)));
                        let result = match outcome {
                            Ok(value) => value.map(DbResponse::LibraryTags),
                            Err(_) if writing => Err(PersistenceError::CommitUnknown),
                            Err(_) => Err(PersistenceError::Worker),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::IgnoreRules(_)) {
                        let DbRequest { command, response } = request;
                        let DbCommand::IgnoreRules(command) = command else { unreachable!() };
                        let writing = command.writes();
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            ignore_rules::execute(&store, command)
                        }));
                        let result = match outcome {
                            Ok(value) => value.map(|(changed, rules)| DbResponse::IgnoreRules(changed, rules)),
                            Err(_) if writing => Err(PersistenceError::CommitUnknown),
                            Err(_) => Err(PersistenceError::Worker),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::Servers(_)) {
                        let DbRequest { command, response } = request;
                        let DbCommand::Servers(command) = command else { unreachable!() };
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| servers::execute(&store, command)));
                        let result = match outcome {
                            Ok(Ok(value)) => Ok(DbResponse::Servers(value)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "server persistence failed");
                                Err(error.downcast::<PersistenceError>().unwrap_or_else(|_| PersistenceError::Storage("server database operation failed".into())))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::Category(_)) {
                        let DbRequest { command, response } = request;
                        let DbCommand::Category(command) = command else {
                            unreachable!()
                        };
                        #[cfg(test)]
                        if matches!(&command, category::CategoryDbCommand::RootPage { after, .. } if *after > 0) {
                            let gate = worker_page_gate.lock().unwrap().take();
                            if let Some((entered, release)) = gate {
                                let _ = entered.send(());
                                let _ = release.recv();
                            }
                        }
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                category::execute(&store, command)
                            }));
                        let result = match outcome {
                            Ok(Ok(value)) => Ok(DbResponse::Category(value)),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "category persistence failed");
                                Err(error.downcast::<PersistenceError>().unwrap_or_else(|_| {
                                    PersistenceError::Storage("database operation failed".into())
                                }))
                            }
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(&request.command, DbCommand::KadMerge { .. }) {
                        let DbRequest { command, response } = request;
                        let DbCommand::KadMerge {
                            input,
                            seed,
                            identity,
                            revision,
                            pending_only,
                        } = command
                        else {
                            unreachable!()
                        };
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            kad::merge_in_worker(
                                &store,
                                input,
                                seed,
                                identity,
                                revision,
                                pending_only,
                                #[cfg(test)]
                                &worker_started_signal,
                            )
                        }));
                        let result = match result {
                            Ok(Ok(outcome)) => Ok(DbResponse::KadMerged(outcome)),
                            Ok(Err(error)) => Err(error),
                            Err(_) => Err(PersistenceError::CommitUnknown),
                        };
                        let _ = response.send(result);
                        continue;
                    }
                    if matches!(
                        &request.command,
                        DbCommand::KadLoad | DbCommand::KadIdentity | DbCommand::KadReplace { .. }
                            | DbCommand::KadPublishCache(_) | DbCommand::NetworkHints(_)
                    ) {
                        let writing = matches!(
                            &request.command,
                            DbCommand::KadIdentity | DbCommand::KadReplace { .. } | DbCommand::KadPublishCache(_) | DbCommand::NetworkHints(_)
                        );
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                            || match &request.command {
                                DbCommand::KadLoad => {
                                    store.load_kad_routing_snapshot().map(DbResponse::KadLoaded)
                                }
                                DbCommand::KadIdentity => store
                                    .load_or_create_kad_node_id()
                                    .map(DbResponse::KadIdentity),
                                DbCommand::KadReplace {
                                    expected_revision,
                                    contacts,
                                } => store
                                    .checkpoint_kad_routing_snapshot(*expected_revision, contacts)
                                    .map(DbResponse::KadReplaced),
                                DbCommand::NetworkHints(hints) => hints
                                    .apply(&store, nat_ports_retired)
                                    .map(|()| DbResponse::NetworkHintsSaved),
                                DbCommand::KadPublishCache(work) => {
                                    #[cfg(test)]
                                    {
                                        let gate = worker_kad_publish_cache_gate.lock().unwrap().take();
                                        if let Some((entered, release)) = gate {
                                            let _ = entered.send(());
                                            let _ = release.recv();
                                        }
                                    }
                                    work.apply(&store).map(DbResponse::KadPublishCacheWritten)
                                }
                                _ => unreachable!(),
                            },
                        ));
                        let result = match outcome {
                            Ok(Ok(value)) => Ok(value),
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "network persistence SQL failed");
                                Err(PersistenceError::Storage(
                                    "database operation failed".into(),
                                ))
                            }
                            Err(_) if writing => Err(PersistenceError::CommitUnknown),
                            Err(_) => Err(PersistenceError::Worker),
                        };
                        // WHY: the coordinator can release the request charge
                        // as soon as it receives the response.
                        drop(request.command);
                        let _ = request.response.send(result);
                        continue;
                    }
                    #[cfg(test)]
                    let injected = worker_fault.swap(0, std::sync::atomic::Ordering::SeqCst);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let started = Instant::now();
                        #[cfg(test)]
                        if injected == 3 {
                            panic!("injected pre-commit worker failure");
                        }
                        #[cfg(test)]
                        worker_started_signal.notify_one();
                        let result = match &request.command {
                            DbCommand::Add(friend, fingerprint) => {
                                profile_state::persist_friend(&store, friend, *fingerprint)
                            }
                            DbCommand::Delete(friend) => {
                                store.delete_friend_timed(&friend.user_hash)
                            }
                            DbCommand::RootLoss(_) | DbCommand::RootRead(_) | DbCommand::SearchRead(_) | DbCommand::Settings(_)
                            | DbCommand::SearchUpdate(..)
                            | DbCommand::SearchCreate(_)
                            | DbCommand::SearchRemove(_)
                            | DbCommand::SearchStop(_)
                            | DbCommand::ContentObservations { .. } | DbCommand::LibraryTags(_) | DbCommand::IgnoreRules(_)
                            | DbCommand::Servers(_)
                            | DbCommand::Category(_)
                            | DbCommand::KadLoad
                            | DbCommand::KadIdentity
                            | DbCommand::KadReplace { .. }
                            | DbCommand::KadPublishCache(_) | DbCommand::NetworkHints(_)
                            | DbCommand::KadMerge { .. } => unreachable!(),
                        };
                        #[cfg(test)]
                        if injected != 0 && result.is_ok() {
                            panic!("injected post-commit worker failure");
                        }
                        tracing::debug!(
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "persistence SQL completed"
                        );
                        result
                            .map(|timing| {
                                tracing::debug!(
                                    connection_wait_ms = timing.connection_wait.as_millis() as u64,
                                    execution_commit_ms = timing.execution.as_millis() as u64,
                                    "persistence database timing"
                                );
                            })
                            .map_err(|error| {
                                tracing::warn!(%error, "persistence SQL failed");
                                PersistenceError::Storage("database write failed".into())
                            })
                    }));
                    let result = match result {
                        Ok(Ok(())) => Ok(false),
                        Ok(Err(error)) => Err(error),
                        Err(_) => {
                            // The coordinator is the sole friend writer and has
                            // established absent/add or present/delete before SQL.
                            // Query only this key, never the unbounded friend list.
                            let postcondition = || match &request.command {
                                DbCommand::Add(friend, fingerprint) => {
                                    let matches = store.friend_matches(
                                        &friend.user_hash, &friend.name, friend.address.as_deref(),
                                        friend.port, friend.last_seen.map(|time| time.unix_timestamp()),
                                    )?;
                                    if let (true, Some(fingerprint)) = (matches, fingerprint) {
                                        let mut user_hash = [0; 16];
                                        hex::decode_to_slice(&friend.user_hash, &mut user_hash)?;
                                        store.has_friend_browse_key(&user_hash, fingerprint)
                                    } else {
                                        Ok(matches)
                                    }
                                }
                                DbCommand::Delete(friend) => {
                                    store.has_friend(&friend.user_hash).map(|present| !present)
                                }
                                DbCommand::RootLoss(_) | DbCommand::RootRead(_) | DbCommand::SearchRead(_) | DbCommand::Settings(_)
                            | DbCommand::SearchUpdate(..)
                            | DbCommand::SearchCreate(_)
                            | DbCommand::SearchRemove(_)
                            | DbCommand::SearchStop(_)
                            | DbCommand::ContentObservations { .. } | DbCommand::LibraryTags(_) | DbCommand::IgnoreRules(_)
                            | DbCommand::Servers(_)
                            | DbCommand::Category(_)
                                | DbCommand::KadLoad
                                | DbCommand::KadIdentity
                                | DbCommand::KadReplace { .. }
                                | DbCommand::KadPublishCache(_) | DbCommand::NetworkHints(_)
                                | DbCommand::KadMerge { .. } => {
                                    unreachable!()
                                }
                            };
                            #[cfg(test)]
                            let observed = if injected == 2 {
                                Err(anyhow::anyhow!("injected unavailable read"))
                            } else {
                                postcondition()
                            };
                            #[cfg(not(test))]
                            let observed = postcondition();
                            match observed {
                                Ok(true) => Ok(true),
                                Ok(false) => Err(PersistenceError::Worker),
                                Err(_) => Err(PersistenceError::CommitUnknown),
                            }
                        }
                    }
                    .map(|recovered| {
                        let friend = match request.command {
                            DbCommand::Add(friend, _) | DbCommand::Delete(friend) => friend,
                            DbCommand::RootLoss(_) | DbCommand::RootRead(_) | DbCommand::SearchRead(_) | DbCommand::Settings(_)
                            | DbCommand::SearchUpdate(..)
                            | DbCommand::SearchCreate(_)
                            | DbCommand::SearchRemove(_)
                            | DbCommand::SearchStop(_)
                            | DbCommand::ContentObservations { .. } | DbCommand::LibraryTags(_) | DbCommand::IgnoreRules(_)
                            | DbCommand::Servers(_)
                            | DbCommand::Category(_)
                            | DbCommand::KadLoad
                            | DbCommand::KadIdentity
                            | DbCommand::KadReplace { .. }
                            | DbCommand::KadPublishCache(_) | DbCommand::NetworkHints(_)
                            | DbCommand::KadMerge { .. } => unreachable!(),
                        };
                        DbResponse::Friend(friend, recovered)
                    });
                    let _ = request.response.send(result);
                }
            })
            .map_err(|_| PersistenceError::Worker)?;
        let (sender, mut receiver) = async_mpsc::channel::<Request>(MAX_SLOTS);
        let quota = Arc::new(StdMutex::new(Quota {
            faulted: false,
            slots: 0,
            bytes: 0,
            available: Arc::new(tokio::sync::Notify::new()),
        }));
        let admission = Arc::new(StdMutex::new(Admission {
            sender: Some(sender),
            stopping: false,
            cancel_ingress: tokio_util::sync::CancellationToken::new(),
            quota: Arc::clone(&quota),
        }));
        let coordinator_admission = Arc::downgrade(&admission);
        let coordinator_shutdown = admission
            .lock()
            .map_err(|_| PersistenceError::Worker)?
            .cancel_ingress
            .clone();
        let join = tokio::spawn(async move {
            let mut failures = false;
            let mut publication_failures = false;
            let mut kad_runtime = KadRuntimeSlot::default();
            let mut active_category: Option<ActiveCategory> = None;
            let mut parked_categories = VecDeque::new();
            let mut search_retries = search_transition::Retries::default();
            let mut receiver_closed = false;
            let mut download_work = tokio::task::JoinSet::new();
            loop {
                let mut request = if active_category.is_none() && !parked_categories.is_empty() {
                    parked_categories
                        .pop_front()
                        .expect("nonempty category queue")
                } else if let Some(active) = active_category.as_mut() {
                    tokio::select! {
                        Some(outcome) = download_work.join_next(), if !download_work.is_empty() => {
                            failures |= download::finish(
                                outcome, &state, &coordinator_admission, &quota,
                            ).await?;
                            continue;
                        }
                        outcome = &mut active.completion => {
                            let mut active = active_category.take().expect("active category");
                            active.request.timing.finish(Instant::now());
                            let result = match outcome {
                                Ok(()) => active.result,
                                Err(error) => {
                                    tracing::error!(%error, "category committed but derived publication failed");
                                    publication_failures = true;
                                    Err(PersistenceError::CommittedPublicationFailed)
                                }
                            };
                            let Request { response, permit, released, .. } = active.request;
                            let _ = response.send(result);
                            drop(permit);
                            let _ = released.send(());
                            continue;
                        }
                        next = search_retries.receive(&mut receiver), if !receiver_closed => {
                            match next {
                                Some(request) if matches!(&request.command, Command::Category(_)) => {
                                    parked_categories.push_back(request);
                                    continue;
                                }
                                Some(request) => request,
                                None => { receiver_closed = true; continue; }
                            }
                        }
                    }
                } else if receiver_closed && download_work.is_empty() {
                    break;
                } else {
                    tokio::select! {
                        Some(outcome) = download_work.join_next(), if !download_work.is_empty() => {
                            failures |= download::finish(
                                outcome, &state, &coordinator_admission, &quota,
                            ).await?;
                            continue;
                        }
                        next = search_retries.receive(&mut receiver), if !receiver_closed => {
                            match next {
                                Some(request) => request,
                                None => { receiver_closed = true; continue; }
                            }
                        }
                    }
                };
                request.timing.dispatch(Instant::now());
                let category_command = matches!(&request.command, Command::Category(_));
                tracing::debug!(
                    queue_ms = request.enqueued.elapsed().as_millis() as u64,
                    "persistence request admitted to worker"
                );
                let faulted = quota.lock().map_err(|_| PersistenceError::Worker)?.faulted;
                if !faulted
                    && matches!(&request.command, Command::Downloads(command) if command.is_verification())
                {
                    #[cfg(test)]
                    let gate = Arc::clone(&coordinator_gate);
                    download_work.spawn(async move {
                        let result = download::process(
                            &mut request,
                            #[cfg(test)]
                            &gate,
                        )
                        .await;
                        request.timing.finish(Instant::now());
                        (request, result)
                    });
                    continue;
                }
                let mut category_continuation = None;
                let result = if faulted {
                    Err(PersistenceError::CommitUnknown)
                } else {
                    process(
                        &state,
                        &db_tx,
                        &mut request,
                        &mut kad_runtime,
                        &mut category_continuation,
                        #[cfg(test)]
                        &coordinator_gate,
                    )
                    .await
                };
                if matches!(&result, Ok(Response::RetrySearchTransition)) {
                    request.timing.pause(Instant::now());
                    search_retries.defer(request);
                    continue;
                }
                if category_continuation.is_none() {
                    request.timing.finish(Instant::now());
                }
                let uncertain_commit = match &result {
                    Err(PersistenceError::CommitUnknown) => true,
                    Ok(response) => response.has_uncertain_commit(),
                    _ => false,
                };
                if (uncertain_commit
                    || (category_command
                        && matches!(&result, Err(PersistenceError::CommittedAfterWorkerFailure))))
                    && !faulted
                {
                    fault_profile_admission(&state, &coordinator_admission, &quota).await?;
                }
                // WHY: a completed request failure was already returned and
                // does not mean the worker failed to drain. Preserve worker
                // and uncertain-commit faults.
                publication_failures |=
                    matches!(&result, Err(PersistenceError::CommittedPublicationFailed));
                failures |= uncertain_commit
                    || matches!(
                        &result,
                        Err(PersistenceError::Worker
                            | PersistenceError::CommittedAfterWorkerFailure)
                    );
                if let Some(continuation) = category_continuation {
                    active_category = Some(ActiveCategory {
                        request,
                        result,
                        completion: Box::pin(
                            continuation.run(db_tx.clone(), coordinator_shutdown.clone()),
                        ),
                    });
                    continue;
                }
                let Request {
                    response,
                    handoff,
                    permit,
                    released,
                    ..
                } = request;
                if let Some(handoff) = handoff {
                    // The attach projection has its own resident byte lease;
                    // fence later commands on the handoff, not on the temporary
                    // payload reservation that startup has already consumed.
                    drop(permit);
                    let _ = released.send(());
                    let _ = response.send(result);
                    if handoff.await.is_err()
                        && let Some(runtime) = kad_runtime.attached.take()
                        && let Some(dht) = runtime.dht
                    {
                        dht.seal_persistence().await;
                    }
                } else {
                    let _ = response.send(result);
                    drop(permit);
                    let _ = released.send(());
                }
            }
            drop(db_tx);
            let joined = tokio::task::spawn_blocking(move || worker.join())
                .await
                .is_ok_and(|result| result.is_ok());
            if failures || !joined {
                Err(PersistenceError::Worker)
            } else if publication_failures {
                Err(PersistenceError::CommittedPublicationFailed)
            } else {
                Ok(())
            }
        });
        Ok(Arc::new(Self {
            counters: Arc::default(),
            admission,
            join: Mutex::new(DrainState {
                join: Some(join),
                outcome: None,
            }),
            #[cfg(test)]
            fault,
            #[cfg(test)]
            publication_gate,
            #[cfg(test)]
            worker_started,
            #[cfg(test)]
            category_page_gate,
            #[cfg(test)]
            kad_publish_cache_gate,
            #[cfg(test)]
            final_quota_wait,
        }))
    }

    #[cfg(test)]
    pub(crate) fn hold_kad_publish_cache_worker(
        &self,
    ) -> (oneshot::Receiver<()>, mpsc::Sender<()>) {
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = mpsc::channel();
        let previous = self
            .kad_publish_cache_gate
            .lock()
            .unwrap()
            .replace((entered, release_rx));
        assert!(previous.is_none());
        (entered_rx, release)
    }

    #[cfg(test)]
    async fn add(&self, hash: String, name: String) -> Result<Friend, PersistenceError> {
        self.add_with_browse_key(hash, name, None).await
    }

    pub(crate) async fn add_with_browse_key(
        &self,
        hash: String,
        name: String,
        browse_key_sha256: Option<[u8; 32]>,
    ) -> Result<Friend, PersistenceError> {
        self.submit(Command::Add {
            hash,
            name,
            browse_key_sha256,
        })
        .await?
        .ok_or(PersistenceError::Worker)
    }
    pub(crate) async fn delete(&self, hash: String) -> Result<Option<Friend>, PersistenceError> {
        self.submit(Command::Delete { hash }).await
    }
    async fn submit(&self, command: Command) -> Result<Option<Friend>, PersistenceError> {
        let payload = match &command {
            Command::Add { hash, name, .. } => hash
                .capacity()
                .checked_add(name.capacity())
                .ok_or(PersistenceError::TooLarge)?,
            Command::Delete { hash } => hash.capacity(),
            Command::Settings(_)
            | Command::RootLoss(_)
            | Command::RootRead(_)
            | Command::SearchRead(_)
            | Command::SearchTransition(_)
            | Command::SearchCreate(_)
            | Command::SearchSessions(_)
            | Command::ContentObservations(_)
            | Command::LibraryTags(_)
            | Command::IgnoreRules(_)
            | Command::LibrarySharing(_)
            | Command::Servers(_)
            | Command::LibraryMetadata(_)
            | Command::Category(_)
            | Command::Downloads(_)
            | Command::KadLoad
            | Command::KadIdentity
            | Command::KadAttach(_)
            | Command::KadCheckpoint { .. }
            | Command::KadPublishCache(_)
            | Command::NetworkHints(_)
            | Command::KadImport { .. } => {
                unreachable!()
            }
        };
        let charge = FIXED_CHARGE
            .checked_add(payload.checked_mul(4).ok_or(PersistenceError::TooLarge)?)
            .ok_or(PersistenceError::TooLarge)?;
        match self.submit_reserved(charge, || Ok(command)).await? {
            Response::Friend(friend) => Ok(friend),
            _ => Err(PersistenceError::Worker),
        }
    }

    fn quota_available(&self) -> Result<Arc<tokio::sync::Notify>, PersistenceError> {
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

    async fn submit_reserved(
        &self,
        charge: usize,
        make_command: impl FnOnce() -> Result<Command, PersistenceError>,
    ) -> Result<Response, PersistenceError> {
        self.submit_reserved_inner(charge, false, make_command)
            .await
    }

    async fn submit_reserved_inner(
        &self,
        charge: usize,
        drain_owned: bool,
        make_command: impl FnOnce() -> Result<Command, PersistenceError>,
    ) -> Result<Response, PersistenceError> {
        self.try_submit_reserved(charge, drain_owned, make_command)?
            .finish()
            .await
    }

    fn try_submit_reserved(
        &self,
        charge: usize,
        drain_owned: bool,
        make_command: impl FnOnce() -> Result<Command, PersistenceError>,
    ) -> Result<CommandReceipt, PersistenceError> {
        let (response, receive) = oneshot::channel();
        let (released, release_complete) = oneshot::channel();
        let started = Instant::now();
        let is_attach;
        {
            let admission = self
                .admission
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            let mut quota = admission
                .quota
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            if admission.sender.is_none() {
                return Err(if quota.faulted {
                    PersistenceError::CommitUnknown
                } else {
                    PersistenceError::Closing
                });
            }
            if admission.stopping && !drain_owned {
                return Err(PersistenceError::Closing);
            }
            if charge > MAX_BYTES {
                return Err(PersistenceError::TooLarge);
            }
            if quota.slots >= MAX_SLOTS
                || quota
                    .bytes
                    .checked_add(charge)
                    .is_none_or(|n| n > MAX_BYTES)
            {
                self.counters.busy();
                return Err(PersistenceError::Busy);
            }
            quota.slots += 1;
            quota.bytes += charge;
            let permit = Permit {
                quota: Arc::clone(&admission.quota),
                bytes: charge,
            };
            drop(quota);
            let command = make_command()?;
            is_attach = matches!(&command, Command::KadAttach(_));
            // Sending under the same lock makes close/admission a single boundary.
            let sender = admission.sender.as_ref().expect("checked sender").clone();
            let class = command.class();
            let enqueued = Instant::now();
            let sent = sender.try_send(Request {
                command,
                permit,
                response,
                enqueued,
                timing: diagnostics::Timing::new(class, Arc::clone(&self.counters), enqueued),
                handoff: None,
                released,
            });
            drop(admission);
            if let Err(error) = sent {
                return Err(match error {
                    async_mpsc::error::TrySendError::Full(_) => {
                        self.counters.busy();
                        PersistenceError::Busy
                    }
                    async_mpsc::error::TrySendError::Closed(_) => PersistenceError::Worker,
                });
            }
            class.admit(&self.counters, enqueued.duration_since(started));
        }
        Ok(CommandReceipt {
            response: receive,
            release_complete,
            transfers_attach_permit: is_attach,
        })
    }
    pub(crate) async fn close_and_drain(&self) -> Result<(), PersistenceError> {
        {
            let mut admission = self
                .admission
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            admission.cancel_ingress.cancel();
            admission.sender.take();
        }
        let mut drain = self.join.lock().await;
        if let Some(join) = drain.join.as_mut() {
            let outcome = join.await.unwrap_or(Err(PersistenceError::Worker));
            drain.join.take();
            drain.outcome = Some(outcome);
        }
        drain
            .outcome
            .clone()
            .unwrap_or(Err(PersistenceError::Worker))
    }
}

async fn process(
    state: &Arc<Mutex<CoreState>>,
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
    kad_runtime: &mut KadRuntimeSlot,
    category_continuation: &mut Option<category::CategoryContinuation>,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> Result<Response, PersistenceError> {
    if matches!(&request.command, Command::Servers(_)) {
        return servers::process(
            state,
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::Settings(_)) {
        return settings::process(
            state,
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::RootLoss(_)) {
        return library_roots::process_loss(db, request).await;
    }
    if matches!(&request.command, Command::RootRead(_)) {
        return library_roots::process(db, request).await;
    }
    if matches!(&request.command, Command::SearchRead(_)) {
        return search_read::process(state, db, request).await;
    }
    if matches!(&request.command, Command::SearchTransition(_)) {
        return search_transition::process(
            state,
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::SearchCreate(_)) {
        return search_create::process(
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::SearchSessions(_)) {
        return search_sessions::process(
            state,
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::Downloads(_)) {
        return download::process(
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::LibrarySharing(_)) {
        return library_sharing::process(
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::LibraryMetadata(_)) {
        return library_metadata::process(
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::ContentObservations(_)) {
        return content_observations::process(
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::LibraryTags(_)) {
        return library_tags::process(
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::IgnoreRules(_)) {
        return ignore_rules::process(
            db,
            request,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(&request.command, Command::Category(_)) {
        return category::process(
            state,
            db,
            request,
            category_continuation,
            #[cfg(test)]
            publication_gate,
        )
        .await;
    }
    if matches!(
        &request.command,
        Command::KadAttach(_) | Command::KadCheckpoint { .. } | Command::KadImport { .. }
    ) {
        return kad::process_runtime(db, request, kad_runtime).await;
    }
    if matches!(
        &request.command,
        Command::KadLoad
            | Command::KadIdentity
            | Command::KadPublishCache(_)
            | Command::NetworkHints(_)
    ) {
        let command = match std::mem::replace(&mut request.command, Command::KadLoad) {
            Command::KadLoad => DbCommand::KadLoad,
            Command::KadIdentity => DbCommand::KadIdentity,
            Command::NetworkHints(hints) => DbCommand::NetworkHints(hints),
            Command::KadPublishCache(work) => DbCommand::KadPublishCache(work),
            _ => unreachable!(),
        };
        let (response, receive) = oneshot::channel();
        db.send(DbRequest { command, response })
            .map_err(|_| PersistenceError::Worker)?;
        return match receive
            .await
            .map_err(|_| PersistenceError::CommitUnknown)??
        {
            DbResponse::KadLoaded(snapshot) => {
                let bytes = snapshot
                    .contacts
                    .capacity()
                    .checked_mul(std::mem::size_of::<KadRoutingContact>())
                    .ok_or(PersistenceError::TooLarge)?;
                let lease = request.permit.transfer_bytes(bytes)?;
                Ok(Response::KadLoaded(LeasedKadSnapshot {
                    snapshot,
                    _lease: lease,
                }))
            }
            DbResponse::KadIdentity(id) => Ok(Response::KadIdentity(id)),
            DbResponse::NetworkHintsSaved => Ok(Response::Checkpointed),
            DbResponse::KadPublishCacheWritten(cursor) => {
                Ok(Response::KadPublishCacheWritten(cursor))
            }
            DbResponse::KadReplaced(_) => Err(PersistenceError::Worker),
            DbResponse::KadMerged(_) => Err(PersistenceError::Worker),
            DbResponse::Settings(_)
            | DbResponse::RootLoss
            | DbResponse::RootRead(_)
            | DbResponse::SearchRead(_)
            | DbResponse::SearchUpdated(_)
            | DbResponse::SearchCreated(_)
            | DbResponse::SearchMutated(_)
            | DbResponse::ContentObserved(_)
            | DbResponse::Friend(..)
            | DbResponse::Servers(..)
            | DbResponse::Category(..)
            | DbResponse::LibraryTags(..)
            | DbResponse::IgnoreRules(..) => Err(PersistenceError::Worker),
        };
    }
    let prepared = {
        let state = state.lock().await;
        match &request.command {
            Command::Add {
                hash,
                name,
                browse_key_sha256,
            } => {
                if let Some(existing) = state.friends.get(hash) {
                    request.permit.extend(friend_charge(existing)?)?;
                    if browse_key_sha256.is_none() {
                        return Ok(Response::Friend(Some(existing.clone())));
                    }
                    DbCommand::Add(existing.clone(), *browse_key_sha256)
                } else {
                    DbCommand::Add(
                        Friend {
                            user_hash: hash.clone(),
                            name: name.clone(),
                            last_seen: None,
                            address: None,
                            port: 0,
                        },
                        *browse_key_sha256,
                    )
                }
            }
            Command::Delete { hash } => {
                let Some(existing) = state.friends.get(hash) else {
                    return Ok(Response::Friend(None));
                };
                request.permit.extend(friend_charge(existing)?)?;
                DbCommand::Delete(existing.clone())
            }
            Command::Settings(_)
            | Command::RootLoss(_)
            | Command::RootRead(_)
            | Command::SearchRead(_)
            | Command::SearchTransition(_)
            | Command::SearchCreate(_)
            | Command::SearchSessions(_)
            | Command::ContentObservations(_)
            | Command::LibraryTags(_)
            | Command::IgnoreRules(_)
            | Command::LibrarySharing(_)
            | Command::Servers(_)
            | Command::LibraryMetadata(_)
            | Command::Category(_)
            | Command::Downloads(_)
            | Command::KadLoad
            | Command::KadIdentity
            | Command::KadAttach(_)
            | Command::KadCheckpoint { .. }
            | Command::KadPublishCache(_)
            | Command::NetworkHints(_)
            | Command::KadImport { .. } => {
                unreachable!()
            }
        }
    };
    let deleting = matches!(prepared, DbCommand::Delete(_));
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: prepared,
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let outcome = receive
        .await
        .map_err(|_| PersistenceError::CommitUnknown)??;
    let DbResponse::Friend(friend, recovered) = outcome else {
        return Err(PersistenceError::Worker);
    };
    request.timing.publish();
    #[cfg(test)]
    let gate = publication_gate.lock().unwrap().clone();
    #[cfg(test)]
    if let Some(gate) = gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    let publication = Instant::now();
    let mut state = state.lock().await;
    if deleting {
        state.friends.remove(&friend.user_hash);
    } else {
        state
            .friends
            .insert(friend.user_hash.clone(), friend.clone());
    }
    tracing::debug!(
        publication_ms = publication.elapsed().as_millis() as u64,
        "persistence publication completed"
    );
    if recovered {
        Err(PersistenceError::CommittedAfterWorkerFailure)
    } else {
        Ok(Response::Friend(Some(friend)))
    }
}

fn friend_charge(friend: &Friend) -> Result<usize, PersistenceError> {
    friend
        .user_hash
        .capacity()
        .checked_add(friend.name.capacity())
        .and_then(|n| n.checked_add(friend.address.as_ref().map_or(0, String::capacity)))
        .and_then(|n| n.checked_mul(4))
        .ok_or(PersistenceError::Busy)
}
