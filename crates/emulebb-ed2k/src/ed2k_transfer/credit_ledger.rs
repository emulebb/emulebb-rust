//! In-memory parking of peer-credit and file upload-accounting deltas.
//!
//! The upload hot path used to commit TWO SQLite transactions per served
//! 180 K fragment (`add_peer_credit_delta` + `add_file_all_time_uploaded`),
//! and the download flush one more per accepted block â€” each commit a WAL
//! fsync under `synchronous = FULL`, all through the global connection mutex
//! REST reads also use. eMule keeps these counters in memory (`CClientCredits`
//! / `CKnownFile`) and persists clients.met / known.met on coarse timers and
//! shutdown, never per fragment, so batching here is parity-faithful.
//!
//! Deltas are parked in [`ParkedCreditLedger`] and flushed to SQLite in ONE
//! transaction when an add finds the flush interval elapsed (fire-and-forget
//! on the blocking pool), and synchronously at upload-session release. Reads
//! that feed queue scoring go through the read-through accessors below, so
//! scores always see persisted + parked totals and never lag the parking.
//!
//! The `credit_flush_gate` serializes every drain-and-commit with the credit
//! writes that must observe a settled ledger: the secure-ident verify wipe
//! (parked pre-bind credit must be committed BEFORE the wipe so it is wiped
//! with the rest, eMule `CClientCredits::Verified` anti-theft) and the
//! absolute totals seed. Without the gate an in-flight background flush could
//! re-commit pre-wipe deltas after the wipe.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    MetadataFileUploadDelta, MetadataPeerCreditDelta, MetadataStore, has_usable_peer_user_hash,
};
use parking_lot::Mutex;

use super::Ed2kTransferRuntime;

/// How long parked deltas may age before an add spawns a background flush.
/// The crash-loss window for these best-effort counters â€” eMule's own loss
/// window is its clients.met/known.met save timer, measured in minutes.
const PARKED_CREDIT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

/// A credit attribution from one transfer connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PeerCreditIdentity {
    pub(crate) user_hash: [u8; 16],
    pub(crate) verified: bool,
}

/// Separate verified and legacy deltas for the same peer until SQLite applies
/// the persistent key binding in its credit transaction.
type ParkedPeerDeltas = HashMap<PeerCreditIdentity, (u64, u64)>;
/// Parked file demand, byte and accepted-session deltas keyed by lowercase hex hash.
type ParkedFileDeltas = HashMap<String, ParkedFileCounters>;

#[derive(Debug, Clone, Copy, Default)]
struct ParkedFileCounters {
    uploaded_bytes: u64,
    accepted_sessions: u64,
    upload_requests: u64,
    last_requested_at_s: Option<i64>,
    last_uploaded_at_s: Option<i64>,
}

#[derive(Debug)]
pub(super) struct ParkedCreditLedger {
    /// Peer user hash -> (uploaded delta, downloaded delta) not yet in SQLite.
    peers: ParkedPeerDeltas,
    /// File hash -> upload-accounting deltas not yet in SQLite.
    files: ParkedFileDeltas,
    pub(super) file_statistics: HashMap<[u8; 16], super::file_accounting::Ed2kFileUploadStatistics>,
    pub(super) statistics_dirty: HashSet<[u8; 16]>,
    last_flush_started: Instant,
    background_flush_pending: bool,
}

impl ParkedCreditLedger {
    pub(super) fn new() -> Self {
        Self {
            peers: HashMap::new(),
            files: HashMap::new(),
            file_statistics: HashMap::new(),
            statistics_dirty: HashSet::new(),
            last_flush_started: Instant::now(),
            background_flush_pending: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.files.is_empty()
    }

    /// Move every parked delta out for a flush, resetting the interval clock.
    fn drain(&mut self) -> (ParkedPeerDeltas, ParkedFileDeltas) {
        self.last_flush_started = Instant::now();
        // Publication must recompute durable + parked after this drain settles,
        // including restoration on failure. The flush gate excludes publishers.
        for hash in self.files.keys() {
            if let Ok(hash) = hash.parse::<Ed2kHash>() {
                self.statistics_dirty.insert(hash.0);
            }
        }
        (
            std::mem::take(&mut self.peers),
            std::mem::take(&mut self.files),
        )
    }

    pub(super) fn file_capture(
        &self,
        hash: [u8; 16],
    ) -> emulebb_metadata::MetadataFileUploadCapture {
        let session = self.file_statistics.get(&hash).copied().unwrap_or_default();
        let pending = self
            .files
            .get(&hex::encode(hash))
            .copied()
            .unwrap_or_default();
        emulebb_metadata::MetadataFileUploadCapture {
            file_hash: hash,
            session_uploaded_bytes: session.session_uploaded_bytes,
            session_upload_requests: session.session_upload_requests,
            session_accepted_uploads: session.session_accepted_uploads,
            pending: emulebb_metadata::MetadataFileUploadTotals {
                uploaded_bytes: pending.uploaded_bytes,
                upload_requests: pending.upload_requests,
                accepted_sessions: pending.accepted_sessions,
                last_requested_at_s: pending.last_requested_at_s,
                last_uploaded_at_s: pending.last_uploaded_at_s,
            },
        }
    }

    /// Merge a failed flush's deltas back so they are retried, never lost.
    fn restore(&mut self, peers: ParkedPeerDeltas, files: ParkedFileDeltas) {
        for (user_hash, (uploaded, downloaded)) in peers {
            let slot = self.peers.entry(user_hash).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(uploaded);
            slot.1 = slot.1.saturating_add(downloaded);
        }
        for (file_hash, delta) in files {
            let slot = self.files.entry(file_hash).or_default();
            slot.uploaded_bytes = slot.uploaded_bytes.saturating_add(delta.uploaded_bytes);
            slot.accepted_sessions = slot
                .accepted_sessions
                .saturating_add(delta.accepted_sessions);
            slot.upload_requests = slot.upload_requests.saturating_add(delta.upload_requests);
            slot.last_requested_at_s = slot.last_requested_at_s.max(delta.last_requested_at_s);
            slot.last_uploaded_at_s = slot.last_uploaded_at_s.max(delta.last_uploaded_at_s);
        }
    }
}

/// Drain the ledger and commit everything in one transaction, restoring the
/// drained deltas on failure. Runs on the blocking pool; the flush gate is
/// held across drain+commit so credit writes that need a settled ledger
/// (secure-ident wipe, absolute seed) can serialize against it.
fn flush_parked_credit_blocking(runtime_parts: &ParkedCreditFlushParts) -> anyhow::Result<()> {
    let _gate = runtime_parts.flush_gate.lock();
    let (peers, files) = {
        let mut ledger = runtime_parts.ledger.lock();
        if ledger.is_empty() {
            return Ok(());
        }
        ledger.drain()
    };
    let peer_rows = peer_delta_rows(&peers);
    let file_rows: Vec<MetadataFileUploadDelta> = files
        .iter()
        .map(|(file_hash, delta)| MetadataFileUploadDelta {
            file_hash: file_hash.clone(),
            uploaded_bytes: delta.uploaded_bytes,
            accepted_sessions: delta.accepted_sessions,
            upload_requests: delta.upload_requests,
            last_requested_at_s: delta.last_requested_at_s,
            last_uploaded_at_s: delta.last_uploaded_at_s,
        })
        .collect();
    if let Err(error) = runtime_parts
        .metadata
        .apply_credit_deltas(&peer_rows, &file_rows)
    {
        runtime_parts.ledger.lock().restore(peers, files);
        return Err(error);
    }
    Ok(())
}

fn peer_delta_rows(peers: &ParkedPeerDeltas) -> Vec<MetadataPeerCreditDelta> {
    peers
        .iter()
        .map(
            |(identity, &(uploaded_bytes, downloaded_bytes))| MetadataPeerCreditDelta {
                user_hash: hex::encode(identity.user_hash),
                uploaded_bytes,
                downloaded_bytes,
                verified: identity.verified,
            },
        )
        .collect()
}

/// The runtime pieces a flush needs, cloneable into blocking-pool tasks.
#[derive(Clone)]
pub(super) struct ParkedCreditFlushParts {
    pub(super) ledger: std::sync::Arc<Mutex<ParkedCreditLedger>>,
    pub(super) flush_gate: std::sync::Arc<Mutex<()>>,
    pub(super) metadata: MetadataStore,
}

/// One scheduled or executing background checkpoint. Dropping queued work or
/// unwinding releases admission without holding a mutex across SQLite work.
struct BackgroundCreditFlush(ParkedCreditFlushParts);

impl BackgroundCreditFlush {
    fn reserve(parts: ParkedCreditFlushParts) -> Option<Self> {
        {
            let mut ledger = parts.ledger.lock();
            if ledger.background_flush_pending {
                return None;
            }
            ledger.background_flush_pending = true;
        }
        Some(Self(parts))
    }
}

impl Drop for BackgroundCreditFlush {
    fn drop(&mut self) {
        self.0.ledger.lock().background_flush_pending = false;
    }
}

/// Capture under the ledger lock; scheduling happens after releasing it.
fn park_file_upload_request(
    ledger: &Mutex<ParkedCreditLedger>,
    hash: &Ed2kHash,
    at_s: i64,
    snapshot: Option<emulebb_metadata::MetadataFileUploadSnapshot>,
) -> Option<bool> {
    let key = hash.to_string();
    let flush_due = {
        let mut ledger = ledger.lock();
        if let Some(snapshot) = snapshot {
            if snapshot.known_client || ledger.file_statistics.contains_key(&hash.0) {
                ledger
                    .file_statistics
                    .entry(hash.0)
                    .or_default()
                    .observe(snapshot.totals);
            }
        } else if !ledger.file_statistics.contains_key(&hash.0) && !ledger.files.contains_key(&key)
        {
            return None;
        }
        if let Some(stats) = ledger.file_statistics.get_mut(&hash.0) {
            stats.session_upload_requests = stats.session_upload_requests.saturating_add(1);
            stats.lifetime.upload_requests = stats.lifetime.upload_requests.saturating_add(1);
            stats.lifetime.last_requested_at_s = stats.lifetime.last_requested_at_s.max(Some(at_s));
        }
        ledger.statistics_dirty.insert(hash.0);
        let slot = ledger.files.entry(key).or_default();
        slot.upload_requests = slot.upload_requests.saturating_add(1);
        slot.last_requested_at_s = slot.last_requested_at_s.max(Some(at_s));
        ledger.last_flush_started.elapsed() >= PARKED_CREDIT_FLUSH_INTERVAL
    };
    Some(flush_due)
}

/// Admit at most one scheduled or executing background checkpoint.
fn spawn_parked_credit_flush(parts: ParkedCreditFlushParts) {
    // WHY: the interval is observed by multiple producers before a queued
    // flush drains anything. Reserve once so bursts cannot fill the blocking
    // pool with tasks waiting for the same flush gate.
    let Some(reservation) = BackgroundCreditFlush::reserve(parts) else {
        return;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || {
            let reservation = reservation;
            if let Err(error) = flush_parked_credit_blocking(&reservation.0) {
                tracing::warn!("failed to flush parked credit deltas, re-parking: {error:#}");
            }
        });
    } else {
        if let Err(error) = flush_parked_credit_blocking(&reservation.0) {
            tracing::warn!("failed to flush parked credit deltas, re-parking: {error:#}");
        }
    }
}

impl ParkedCreditFlushParts {
    /// The retained caller owns lookup and capture together, including after
    /// receipt cancellation. Unknown hashes still allocate no counter record.
    pub(super) fn classify_and_capture_file_request(
        &self,
        hash: &Ed2kHash,
        at_s: i64,
    ) -> anyhow::Result<bool> {
        let snapshot = self.metadata.file_upload_snapshot(&hash.to_string())?;
        let Some(flush_due) = park_file_upload_request(&self.ledger, hash, at_s, snapshot) else {
            return Ok(false);
        };
        if flush_due {
            spawn_parked_credit_flush(self.clone());
        }
        Ok(true)
    }
}

impl Ed2kTransferRuntime {
    pub(super) fn parked_credit_flush_parts(&self) -> ParkedCreditFlushParts {
        ParkedCreditFlushParts {
            ledger: std::sync::Arc::clone(&self.parked_credit),
            flush_gate: std::sync::Arc::clone(&self.credit_flush_gate),
            metadata: self.metadata.clone(),
        }
    }

    /// Park a peer-credit delta; spawns a background flush when the interval
    /// elapsed. Replaces the per-fragment/per-block SQLite commit.
    pub(crate) fn add_peer_credit_delta(
        &self,
        identity: PeerCreditIdentity,
        uploaded_delta: u64,
        downloaded_delta: u64,
    ) -> anyhow::Result<()> {
        if !has_usable_peer_user_hash(&identity.user_hash)
            || (uploaded_delta == 0 && downloaded_delta == 0)
        {
            return Ok(());
        }
        let flush_due = {
            let mut ledger = self.parked_credit.lock();
            let slot = ledger.peers.entry(identity).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(uploaded_delta);
            slot.1 = slot.1.saturating_add(downloaded_delta);
            ledger.last_flush_started.elapsed() >= PARKED_CREDIT_FLUSH_INTERVAL
        };
        if flush_due {
            self.spawn_parked_credit_flush();
        }
        Ok(())
    }

    /// Capture registered demand without cloning the runtime's capabilities.
    pub(super) fn park_file_upload_request(
        &self,
        hash: &Ed2kHash,
        at_s: i64,
        snapshot: Option<emulebb_metadata::MetadataFileUploadSnapshot>,
    ) -> bool {
        let Some(flush_due) = park_file_upload_request(&self.parked_credit, hash, at_s, snapshot)
        else {
            return false;
        };
        if flush_due {
            self.spawn_parked_credit_flush();
        }
        true
    }

    /// Capture sent bytes in the process owner and its pending lifetime batch.
    pub(crate) fn add_file_all_time_uploaded(
        &self,
        file_hash: &Ed2kHash,
        delta: u64,
    ) -> anyhow::Result<()> {
        if delta == 0 {
            return Ok(());
        }
        let flush_due = {
            let mut ledger = self.parked_credit.lock();
            let slot = ledger.files.entry(file_hash.to_string()).or_default();
            slot.uploaded_bytes = slot.uploaded_bytes.saturating_add(delta);
            let at = super::upload::unix_time_s();
            slot.last_uploaded_at_s = slot.last_uploaded_at_s.max(Some(at));
            ledger
                .file_statistics
                .entry(file_hash.0)
                .or_default()
                .note_bytes(delta, at);
            ledger.statistics_dirty.insert(file_hash.0);
            ledger.last_flush_started.elapsed() >= PARKED_CREDIT_FLUSH_INTERVAL
        };
        self.try_publish_file_accounting(file_hash);
        if flush_due {
            self.spawn_parked_credit_flush();
        }
        Ok(())
    }

    /// Park a single accepted-stint event with the existing file-byte batch.
    pub(super) fn park_file_upload_accept(&self, file_hash: &Ed2kHash) {
        let flush_due = {
            let mut ledger = self.parked_credit.lock();
            let slot = ledger.files.entry(file_hash.to_string()).or_default();
            slot.accepted_sessions = slot.accepted_sessions.saturating_add(1);
            ledger
                .file_statistics
                .entry(file_hash.0)
                .or_default()
                .note_accept();
            ledger.statistics_dirty.insert(file_hash.0);
            ledger.last_flush_started.elapsed() >= PARKED_CREDIT_FLUSH_INTERVAL
        };
        if flush_due {
            self.spawn_parked_credit_flush();
        }
    }

    /// Read-through: parked (not yet flushed) deltas for one peer.
    pub(super) fn parked_peer_credit_delta(
        &self,
        user_hash: [u8; 16],
        allow_unverified: bool,
    ) -> (u64, u64) {
        let ledger = self.parked_credit.lock();
        let verified = ledger
            .peers
            .get(&PeerCreditIdentity {
                user_hash,
                verified: true,
            })
            .copied()
            .unwrap_or_default();
        if allow_unverified {
            let unverified = ledger
                .peers
                .get(&PeerCreditIdentity {
                    user_hash,
                    verified: false,
                })
                .copied()
                .unwrap_or_default();
            (
                verified.0.saturating_add(unverified.0),
                verified.1.saturating_add(unverified.1),
            )
        } else {
            verified
        }
    }

    /// Read-through: parked (not yet flushed) uploaded bytes for one file.
    pub(super) fn parked_file_all_time_uploaded(&self, file_hash: &Ed2kHash) -> u64 {
        self.parked_credit
            .lock()
            .files
            .get(&file_hash.to_string())
            .map_or(0, |delta| delta.uploaded_bytes)
    }

    /// Commit any parked pre-bind deltas for this peer and discard them from
    /// the ledger, under the flush gate, so a following credit wipe or
    /// absolute seed observes a settled row (no background flush can re-add
    /// them afterwards). Runs synchronous SQL like the caller it serves.
    pub(super) fn settle_parked_peer_credit(&self, user_hash: [u8; 16]) -> anyhow::Result<()> {
        let _gate = self.credit_flush_gate.lock();
        let parked: ParkedPeerDeltas = {
            let mut ledger = self.parked_credit.lock();
            [true, false]
                .into_iter()
                .filter_map(|verified| {
                    let identity = PeerCreditIdentity {
                        user_hash,
                        verified,
                    };
                    ledger
                        .peers
                        .remove(&identity)
                        .map(|delta| (identity, delta))
                })
                .collect()
        };
        if let Err(error) = self
            .metadata
            .apply_credit_deltas(&peer_delta_rows(&parked), &[])
        {
            // WHY: a failed settlement must retain its deltas, merging any
            // additions parked while SQL ran instead of overwriting them.
            self.parked_credit.lock().restore(parked, HashMap::new());
            return Err(error);
        }
        Ok(())
    }

    /// Drop parked deltas for one peer WITHOUT committing them â€” for the
    /// absolute totals seed, which would otherwise double-count them on the
    /// next flush.
    pub(super) fn discard_parked_peer_credit(&self, user_hash: [u8; 16]) {
        let _gate = self.credit_flush_gate.lock();
        let mut ledger = self.parked_credit.lock();
        for verified in [true, false] {
            ledger.peers.remove(&PeerCreditIdentity {
                user_hash,
                verified,
            });
        }
    }

    /// Schedule the existing ledger's single-flight checkpoint.
    fn spawn_parked_credit_flush(&self) {
        spawn_parked_credit_flush(self.parked_credit_flush_parts());
    }

    /// Flush every parked delta and wait for the commit â€” upload-session
    /// release and tests use this so the tail is durable, mirroring the
    /// catalog counter's release-time flush.
    pub(crate) async fn flush_parked_credit(&self) {
        if let Err(error) = self.checkpoint_upload_accounting().await {
            tracing::warn!("parked credit flush failed: {error:#}");
        }
    }

    /// Commit captured upload/credit facts after producers stop. Required
    /// shutdown callers receive an error; failed deltas stay owned for retry.
    pub async fn checkpoint_upload_accounting(&self) -> anyhow::Result<()> {
        let parts = self.parked_credit_flush_parts();
        tokio::task::spawn_blocking(move || flush_parked_credit_blocking(&parts)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::unique_test_dir;

    #[tokio::test]
    async fn parked_credit_retains_separate_identity_proof_until_flush() {
        let root = unique_test_dir("ed2k-credit-pinned-attribution");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let bound = [0x31; 16];
        let unbound = [0x32; 16];
        let key = [0x41; 32];
        runtime.bind_verified_secure_ident(bound, &key).unwrap();
        drop(runtime);
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        for user_hash in [bound, unbound] {
            runtime
                .add_peer_credit_delta(
                    PeerCreditIdentity {
                        user_hash,
                        verified: false,
                    },
                    40,
                    80,
                )
                .unwrap();
        }
        runtime
            .add_peer_credit_delta(
                PeerCreditIdentity {
                    user_hash: bound,
                    verified: true,
                },
                3,
                7,
            )
            .unwrap();
        assert_eq!(runtime.parked_peer_credit_delta(bound, false), (3, 7));
        runtime.checkpoint_upload_accounting().await.unwrap();
        let bound = runtime.peer_credit_by_hash(bound).unwrap().unwrap();
        let legacy = runtime.peer_credit_by_hash(unbound).unwrap().unwrap();
        assert_eq!((bound.uploaded_bytes, bound.downloaded_bytes), (3, 7));
        assert_eq!((legacy.uploaded_bytes, legacy.downloaded_bytes), (40, 80));
    }

    #[test]
    fn background_checkpoint_admission_is_single_flight_and_released_on_drop() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-credit-flush-reservation"))
                .unwrap();
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: [0x43; 16],
                    verified: true,
                },
                1,
                2,
            )
            .unwrap();
        let first = BackgroundCreditFlush::reserve(runtime.parked_credit_flush_parts()).unwrap();
        for _ in 0..100 {
            assert!(BackgroundCreditFlush::reserve(runtime.parked_credit_flush_parts()).is_none());
        }
        drop(first);
        let next = BackgroundCreditFlush::reserve(runtime.parked_credit_flush_parts()).unwrap();
        flush_parked_credit_blocking(&next.0).unwrap();
        drop(next);
        assert_eq!(runtime.parked_peer_credit_delta([0x43; 16], true), (0, 0));
        assert!(BackgroundCreditFlush::reserve(runtime.parked_credit_flush_parts()).is_some());
    }

    #[test]
    fn failed_peer_settlement_preserves_credit_until_exactly_once_retry_and_reopen() {
        let root = unique_test_dir("ed2k-credit-settlement-failure");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let user = [0x7Cu8; 16];
        runtime.record_peer_credit_totals(user, 100, 200).unwrap();
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                1000,
                2000,
            )
            .unwrap();
        let database = rusqlite::Connection::open(root.join("metadata.sqlite")).unwrap();
        let stored_row = || {
            database
                .query_row(
                    "SELECT uploaded_bytes, downloaded_bytes, first_seen_at_s, last_seen_at_s
                     FROM peer_credits WHERE user_hash = ?1",
                    [user.as_slice()],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .unwrap()
        };
        let before = stored_row();
        database
            .execute_batch(
                "CREATE TRIGGER synthetic_peer_settlement_failure BEFORE INSERT ON peer_credits
             BEGIN SELECT RAISE(ABORT, 'synthetic peer settlement failure'); END;",
            )
            .unwrap();

        let error = runtime.settle_parked_peer_credit(user).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(_, Some(message)))
                if message == "synthetic peer settlement failure"
        ));
        assert_eq!(
            stored_row(),
            before,
            "failed SQL leaves the durable row unchanged"
        );
        assert_eq!(runtime.parked_peer_credit_delta(user, true), (1000, 2000));
        let visible = runtime.peer_credit_by_hash(user).unwrap().unwrap();
        assert_eq!(
            (visible.uploaded_bytes, visible.downloaded_bytes),
            (1100, 2200)
        );

        // A later add must survive alongside the failed settlement's deltas.
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                7,
                11,
            )
            .unwrap();
        database
            .execute_batch("DROP TRIGGER synthetic_peer_settlement_failure")
            .unwrap();
        runtime.settle_parked_peer_credit(user).unwrap();
        assert_eq!(runtime.parked_peer_credit_delta(user, true), (0, 0));
        assert_eq!((stored_row().0, stored_row().1), (1107, 2211));
        runtime.settle_parked_peer_credit(user).unwrap();
        assert_eq!((stored_row().0, stored_row().1), (1107, 2211));
        drop(database);
        drop(runtime);

        let reopened = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let stored = reopened.peer_credit_by_hash(user).unwrap().unwrap();
        assert_eq!(
            (stored.uploaded_bytes, stored.downloaded_bytes),
            (1107, 2211)
        );
        assert_eq!(reopened.parked_peer_credit_delta(user, true), (0, 0));
    }

    #[test]
    fn failed_settlement_restore_merges_additions_parked_during_sql_with_saturation() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-credit-settlement-merge"))
                .unwrap();
        let user = [0x8Du8; 16];
        let other = [0x9Eu8; 16];
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                u64::MAX - 3,
                20,
            )
            .unwrap();
        // Model the controlled interleaving while settlement owns the flush
        // gate: SQL has the removed bucket, and producers can still park adds.
        let _gate = runtime.credit_flush_gate.lock();
        let identity = PeerCreditIdentity {
            user_hash: user,
            verified: true,
        };
        let removed = runtime
            .parked_credit
            .lock()
            .peers
            .remove(&identity)
            .unwrap();
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                10,
                30,
            )
            .unwrap();
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: other,
                    verified: true,
                },
                7,
                11,
            )
            .unwrap();
        runtime
            .parked_credit
            .lock()
            .restore(HashMap::from([(identity, removed)]), HashMap::new());
        assert_eq!(runtime.parked_peer_credit_delta(user, true), (u64::MAX, 50));
        assert_eq!(runtime.parked_peer_credit_delta(other, true), (7, 11));
    }

    #[tokio::test]
    async fn parked_credit_is_read_through_and_flushes_durably() {
        let root = unique_test_dir("ed2k-credit-ledger");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let user = [0x5Au8; 16];
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                1000,
                2000,
            )
            .unwrap();

        // Parked but not yet committed: the raw SQL row does not exist, while
        // the read-through accessor already sees the accrued deltas.
        assert_eq!(
            runtime
                .metadata
                .peer_credit_by_hash(&hex::encode(user))
                .unwrap(),
            None,
            "parked deltas must not commit per add"
        );
        let credit = runtime.peer_credit_by_hash(user).unwrap().unwrap();
        assert_eq!(
            (credit.uploaded_bytes, credit.downloaded_bytes),
            (1000, 2000)
        );

        // The explicit flush commits everything in one transaction.
        runtime.flush_parked_credit().await;
        let stored = runtime
            .metadata
            .peer_credit_by_hash(&hex::encode(user))
            .unwrap()
            .unwrap();
        assert_eq!(
            (stored.uploaded_bytes, stored.downloaded_bytes),
            (1000, 2000)
        );
        // The ledger is drained: read-through equals the stored row.
        let credit = runtime.peer_credit_by_hash(user).unwrap().unwrap();
        assert_eq!(
            (credit.uploaded_bytes, credit.downloaded_bytes),
            (1000, 2000)
        );
    }

    #[tokio::test]
    async fn secure_ident_wipe_covers_parked_prebind_credit() {
        // Anti-theft (eMule CClientCredits::Verified): credit accrued before
        // the first key bind is wiped. Parked-but-unflushed deltas must be
        // settled into the row BEFORE the wipe so they are wiped too, never
        // resurrected by a later ledger flush.
        let root = unique_test_dir("ed2k-credit-ledger-wipe");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let user = [0x6Bu8; 16];
        runtime
            .add_peer_credit_delta(
                crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash: user,
                    verified: true,
                },
                4000,
                8000,
            )
            .unwrap();

        let outcome = runtime
            .bind_verified_secure_ident(user, &[9u8; 80])
            .unwrap();
        assert!(matches!(
            outcome,
            crate::ed2k_transfer::upload::Ed2kSecureIdentBindOutcome::BoundFirstKey { .. }
        ));
        runtime.flush_parked_credit().await;
        let stored = runtime
            .metadata
            .peer_credit_by_hash(&hex::encode(user))
            .unwrap()
            .unwrap();
        assert_eq!(
            (stored.uploaded_bytes, stored.downloaded_bytes),
            (1, 1),
            "no parked delta may survive the wipe"
        );
    }
}
