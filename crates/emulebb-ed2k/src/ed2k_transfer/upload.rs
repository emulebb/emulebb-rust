//! Runtime-facing upload queue methods.

use std::{
    str::FromStr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    MetadataPeerCredit, MetadataStore, MetadataUploadWaitObservation, has_usable_peer_user_hash,
};

use crate::config::Ed2kUploadQueueRuntimeConfig;

use super::{
    Ed2kTransferRuntime, Ed2kUploadPeerIdentity, Ed2kUploadQueueCapacitySnapshot,
    Ed2kUploadQueueSnapshotEntry, Ed2kUploadRangeAdmission, Ed2kUploadSessionHandle,
    Ed2kUploadSessionStatus, Ed2kUploadThrottleReservation, Ed2kUploadWorkGuard,
    upload_queue::{
        DEFAULT_CREDIT_SCORE_PERMILLE, Ed2kUploadQueueState, credit_score_permille,
        upload_priority_score,
    },
    upload_queue_config_from_policy, upload_queue_policy_from_config,
};

const UPLOAD_WAIT_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
pub(super) struct UploadWaitCheckpointWriter {
    last_attempt: Option<Instant>,
    last_written: Option<Vec<MetadataUploadWaitObservation>>,
}

impl UploadWaitCheckpointWriter {
    fn replace(
        &mut self,
        metadata: &MetadataStore,
        rows: Vec<MetadataUploadWaitObservation>,
    ) -> anyhow::Result<()> {
        if self.last_written.as_ref() != Some(&rows) {
            metadata.replace_upload_wait_observations(&rows)?;
            self.last_written = Some(rows);
        }
        Ok(())
    }
}

/// Exact TCP upload request and the pinned key verified on that transport.
#[derive(Clone)]
pub(crate) struct Ed2kUploadTcpAsk {
    pub(crate) requested_at: Instant,
    pub(crate) requested_at_s: i64,
    pub(crate) verified_public_key: Option<Vec<u8>>,
    /// Late proof may only reattach the waiting row observed on this request.
    pub(crate) expected_wait: Option<uuid::Uuid>,
}

impl Ed2kUploadTcpAsk {
    pub(crate) fn new(verified_public_key: Option<Vec<u8>>) -> Self {
        Self {
            requested_at: Instant::now(),
            requested_at_s: unix_time_s(),
            verified_public_key,
            expected_wait: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ed2kSecureIdentBindOutcome {
    BoundFirstKey { pinned_public_key: Vec<u8> },
    MatchedPinnedKey { pinned_public_key: Vec<u8> },
    RejectedKeyMismatch { pinned_public_key: Vec<u8> },
}

impl Ed2kSecureIdentBindOutcome {
    pub(crate) fn accepted(&self) -> bool {
        !matches!(self, Self::RejectedKeyMismatch { .. })
    }

    pub(crate) fn pinned_public_key(&self) -> &[u8] {
        match self {
            Self::BoundFirstKey {
                pinned_public_key, ..
            }
            | Self::MatchedPinnedKey { pinned_public_key }
            | Self::RejectedKeyMismatch { pinned_public_key } => pinned_public_key,
        }
    }
}

impl Ed2kTransferRuntime {
    pub(crate) async fn attach_upload_listener(&self, cancel: tokio_util::sync::CancellationToken) {
        self.upload_queue.lock().await.attach_listener(cancel);
    }

    pub(crate) async fn detach_cancelled_upload_listener(&self) {
        self.upload_queue.lock().await.detach_cancelled_listener();
    }

    /// Apply inbound uploader queue policy to the live runtime.
    pub async fn apply_upload_queue_policy(&self, policy: &Ed2kUploadQueueRuntimeConfig) {
        self.configure_upload_queue(upload_queue_config_from_policy(policy))
            .await;
    }

    /// Return the currently active inbound uploader queue policy.
    pub async fn upload_queue_policy_snapshot(&self) -> Ed2kUploadQueueRuntimeConfig {
        upload_queue_policy_from_config(self.upload_queue.lock().await.config())
    }

    pub(crate) async fn known_callback_identity(
        &self,
        endpoint: std::net::SocketAddr,
    ) -> Option<([u8; 16], u8)> {
        self.upload_queue
            .lock()
            .await
            .callback_identity(endpoint, Instant::now())
    }

    /// Return the current rate-aware upload slot capacity state.
    pub async fn upload_queue_capacity_snapshot(&self) -> Ed2kUploadQueueCapacitySnapshot {
        self.upload_queue
            .lock()
            .await
            .capacity_snapshot(Instant::now())
    }

    /// Keep the synchronous reader independent of queue contention. Publish
    /// under the same guard so concurrent policy writes cannot reorder.
    pub(crate) async fn configure_upload_queue(&self, config: super::Ed2kUploadQueueConfig) {
        let mut queue = self.upload_queue.lock().await;
        queue.configure(config);
        self.served_buddy_policy.lock().upload_bytes_per_sec =
            queue.config().upload_limit_bytes_per_sec;
    }

    /// Admit or refresh one inbound uploader session and return the queue-visible state.
    pub(crate) async fn begin_upload_session(
        &self,
        peer: Ed2kUploadPeerIdentity,
        file_hash: &Ed2kHash,
    ) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
        self.begin_upload_session_at(peer, file_hash, Instant::now())
            .await
    }

    /// Admit another file request on an already-established transport without
    /// making it look like a hash-colliding reconnect. The queue uses one
    /// connection id for the lifetime of a TCP session, even when that peer
    /// switches its requested upload file.
    pub(crate) async fn begin_upload_session_on_connection(
        &self,
        peer: Ed2kUploadPeerIdentity,
        file_hash: &Ed2kHash,
        connection_id: u64,
    ) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
        self.begin_upload_session_with_connection_at(
            peer,
            file_hash,
            connection_id,
            Instant::now(),
            None,
        )
        .await
    }

    /// Inspect a refused ask without touching the row, its age or its owner.
    pub(crate) async fn detached_upload_wait(
        &self,
        user_hash: [u8; 16],
        file: &Ed2kHash,
        requested_at: Instant,
    ) -> Option<uuid::Uuid> {
        self.upload_queue
            .lock()
            .await
            .detached_wait(user_hash, file, requested_at)
    }

    /// Admit an exact upload ask with its transport's authentication evidence.
    pub(crate) async fn begin_tcp_upload_session(
        &self,
        peer: Ed2kUploadPeerIdentity,
        file_hash: &Ed2kHash,
        connection_id: Option<u64>,
        ask: Ed2kUploadTcpAsk,
    ) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
        let connection_id = connection_id.unwrap_or_else(|| {
            self.next_upload_connection_id
                .fetch_add(1, Ordering::Relaxed)
        });
        self.begin_upload_session_with_connection_at(
            peer,
            file_hash,
            connection_id,
            Instant::now(),
            Some(ask),
        )
        .await
    }

    /// Records a peer (re)starting an upload session for a file, returning the
    /// repeat count when the same `(peer, file)` restarted within the churn window
    /// (MFC repeat_file_request parity). `peer_key` is the peer user-hash hex when
    /// known, else its IP -- matching the master PeerBehaviorKey fallback. Bounded
    /// and window-pruned so it cannot grow without bound.
    pub(crate) fn record_upload_file_churn(&self, peer_key: &str, file_hash: &str) -> Option<u32> {
        const MAX_ENTRIES: usize = 4096;
        let window = std::time::Duration::from_secs(super::diag_bad_peer::REPEAT_FILE_WINDOW_SECS);
        let now = Instant::now();
        let mut ledger = self.upload_file_churn.lock().unwrap();
        ledger.retain(|_, (_, first)| now.duration_since(*first) < window);
        let key = (peer_key.to_string(), file_hash.to_string());
        if !ledger.contains_key(&key) && ledger.len() >= MAX_ENTRIES {
            return None;
        }
        let entry = ledger.entry(key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        (entry.0 > 1).then_some(entry.0)
    }

    pub(crate) async fn begin_upload_session_at(
        &self,
        peer: Ed2kUploadPeerIdentity,
        file_hash: &Ed2kHash,
        now: Instant,
    ) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
        let connection_id = self
            .next_upload_connection_id
            .fetch_add(1, Ordering::Relaxed);
        self.begin_upload_session_with_connection_at(peer, file_hash, connection_id, now, None)
            .await
    }

    async fn begin_upload_session_with_connection_at(
        &self,
        peer: Ed2kUploadPeerIdentity,
        file_hash: &Ed2kHash,
        connection_id: u64,
        now: Instant,
        tcp_ask: Option<Ed2kUploadTcpAsk>,
    ) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
        let credit_score_permille = self.peer_credit_score_permille(&peer);
        // MFC repeat_file_request parity: surface a peer that keeps (re)starting an
        // upload session for the same file (same-file churn, e.g. dropping and
        // reconnecting). Observe-only; the session proceeds regardless.
        {
            let peer_key = match peer.user_hash {
                Some(hash) => hex::encode(hash),
                None => peer.ip.to_string(),
            };
            let file_hex = file_hash.to_string();
            if let Some(repeat) = self.record_upload_file_churn(&peer_key, &file_hex) {
                super::diag_bad_peer::repeat_file_request(
                    &format!("{}:{}", peer.ip, peer.tcp_port),
                    peer.user_hash,
                    &file_hex,
                    repeat,
                );
            }
        }
        let peer_ip = peer.ip;
        let mut handle = Ed2kUploadSessionHandle::new(peer, file_hash.to_string(), connection_id);
        let all_time_upload_ratio_permille = self.file_all_time_upload_ratio_permille(file_hash);
        let file_size = self.shared_file_size(file_hash).await;
        // Resolve an auto-upload-priority file's dynamic tier from its live queue
        // depth (oracle GetQueuedCount, KnownFile.cpp:1382-1387). Read the count
        // in a short lock, released before the blocking manifest read.
        let queued_count = self
            .upload_queue
            .lock()
            .await
            .upload_client_count_for_file(&file_hash.to_string());
        let file_priority_score = self.file_priority_score(file_hash, queued_count).await;
        let status = {
            let mut queue = self.upload_queue.lock().await;
            let live_same_ip_connections = self.live_peer_connections_from(peer_ip);
            let status = queue.begin_session_with_live_connections(
                handle.key().clone(),
                connection_id,
                now,
                file_priority_score,
                credit_score_permille,
                all_time_upload_ratio_permille,
                file_size,
                live_same_ip_connections,
                tcp_ask,
            );
            queue.bind_session_handle(&mut handle);
            status
        };
        (handle, status)
    }

    /// Refresh mutable scheduling facts learned after initial admission without
    /// resetting the peer's wait start or slot phase.
    pub(crate) async fn refresh_upload_session_peer(
        &self,
        handle: &mut Ed2kUploadSessionHandle,
        peer: Ed2kUploadPeerIdentity,
    ) -> Ed2kUploadSessionStatus {
        self.refresh_upload_session(handle, peer, None).await
    }

    /// Refresh only the live binding for the exact TCP upload ask on this handle.
    pub(crate) async fn refresh_tcp_upload_session_peer(
        &self,
        handle: &mut Ed2kUploadSessionHandle,
        peer: Ed2kUploadPeerIdentity,
        ask: Ed2kUploadTcpAsk,
    ) -> Ed2kUploadSessionStatus {
        self.refresh_upload_session(handle, peer, Some(ask)).await
    }

    async fn refresh_upload_session(
        &self,
        handle: &mut Ed2kUploadSessionHandle,
        peer: Ed2kUploadPeerIdentity,
        tcp_ask: Option<Ed2kUploadTcpAsk>,
    ) -> Ed2kUploadSessionStatus {
        let Ok(file_hash) = Ed2kHash::from_str(handle.file_hash_hex()) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        let queued_count = self
            .upload_queue
            .lock()
            .await
            .upload_client_count_for_file(handle.file_hash_hex());
        let file_priority_score = self.file_priority_score(&file_hash, queued_count).await;
        let credit_score_permille = self.peer_credit_score_permille(&peer);
        let all_time_upload_ratio_permille = self.file_all_time_upload_ratio_permille(&file_hash);
        let file_size = self.shared_file_size(&file_hash).await;
        self.upload_queue.lock().await.refresh_session_peer(
            handle,
            peer,
            Instant::now(),
            file_priority_score,
            credit_score_permille,
            all_time_upload_ratio_permille,
            file_size,
            tcp_ask,
        )
    }

    pub(crate) async fn begin_upload_work(
        &self,
        handle: &Ed2kUploadSessionHandle,
    ) -> Option<Ed2kUploadWorkGuard> {
        self.upload_queue
            .lock()
            .await
            .begin_upload_work(handle, Instant::now())
    }

    pub(crate) async fn visit_shared_file_sources(
        &self,
        file_hash: &Ed2kHash,
        visit: impl FnMut(&Ed2kUploadPeerIdentity, Option<&[bool]>) -> bool,
    ) {
        self.upload_queue.lock().await.visit_shared_file_sources(
            &file_hash.to_string(),
            Instant::now(),
            visit,
        );
    }

    /// Read the already selected complete files under the caller's catalog
    /// guard. Never wait on the upload queue or issue a peer query for a tag.
    pub fn keyword_complete_sources(
        &self,
        catalog: &super::IndexedSharedCatalog,
        files: &[(&str, u64)],
    ) -> anyhow::Result<Vec<u32>> {
        anyhow::ensure!(
            files.len() <= 200,
            "keyword source sample exceeds packet limit"
        );
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let Ok(queue) = self.upload_queue.try_lock() else {
            return Ok(vec![1; files.len()]);
        };
        Ok(queue.keyword_complete_sources(catalog, files, Instant::now()))
    }

    pub(crate) async fn observe_tcp_requester_file_state(
        &self,
        handle: &Ed2kUploadSessionHandle,
        part_status: Option<&[bool]>,
        complete_source_count: u16,
        observation: Option<(Instant, super::ShareMembershipRevision)>,
    ) {
        self.upload_queue
            .lock()
            .await
            .observe_tcp_requester_file_state(
                handle,
                part_status,
                complete_source_count,
                observation,
            );
    }

    /// Purge upload-queue waiters whose requested file is no longer shared
    /// (master `FindBestClientInQueue` waiting-list walk, UploadQueue.cpp:223
    /// `!GetFileByID(client->GetUploadFileID())`). Driven from the upload
    /// maintenance tick. A file is still shared when a servable catalog entry
    /// exists for its hash (`is_servable`, the same gate the reask/serve path
    /// consults); a bare compatibility hint is not servable and never keeps a
    /// waiter alive. Returns the number of purged waiters.
    pub(crate) async fn purge_unshared_upload_waiters(&self) -> usize {
        let shared_file_hashes = self.servable_shared_file_hashes().await;
        self.upload_queue
            .lock()
            .await
            .purge_waiters_for_unshared_files(&shared_file_hashes)
    }

    pub(crate) async fn maintain_upload_queue(&self) {
        let shared_file_hashes = self.servable_shared_file_hashes().await;
        let now = Instant::now();
        let mut queue = self.upload_queue.lock().await;
        queue.maintain(&shared_file_hashes, now);
        self.schedule_upload_wait_checkpoint(&mut queue, now);
    }

    fn schedule_upload_wait_checkpoint(&self, queue: &mut Ed2kUploadQueueState, now: Instant) {
        let Ok(mut writer) = Arc::clone(&self.upload_wait_checkpoint_writer).try_lock_owned()
        else {
            return;
        };
        if writer.last_attempt.is_some_and(|previous| {
            now.saturating_duration_since(previous) < UPLOAD_WAIT_CHECKPOINT_INTERVAL
        }) {
            return;
        }
        let Some(rows) = queue.upload_wait_observations(now, unix_time_s(), false) else {
            return;
        };
        writer.last_attempt = Some(now);
        let metadata = self.metadata.clone();
        // The worker owns the gate through commit even if the listener retires.
        tokio::task::spawn_blocking(move || {
            if let Err(error) = writer.replace(&metadata, rows) {
                tracing::warn!(%error, "upload wait checkpoint failed");
            }
        });
    }

    /// Seal and save the profile's final waiting snapshot before network shutdown.
    pub async fn finish_upload_wait_checkpoint(&self) -> anyhow::Result<()> {
        let mut writer = Arc::clone(&self.upload_wait_checkpoint_writer)
            .lock_owned()
            .await;
        let rows = self.upload_queue.lock().await.upload_wait_observations(
            Instant::now(),
            unix_time_s(),
            true,
        );
        if let Some(rows) = rows {
            let metadata = self.metadata.clone();
            tokio::task::spawn_blocking(move || writer.replace(&metadata, rows)).await??;
        }
        Ok(())
    }

    pub(super) async fn servable_shared_file_hashes(
        &self,
    ) -> std::sync::Arc<std::collections::HashSet<String>> {
        loop {
            let generation = self
                .shared_catalog_generation
                .load(std::sync::atomic::Ordering::Acquire);
            if let Some(hashes) = {
                let cache = self.servable_shared_hash_cache.lock().unwrap();
                (cache.generation == generation)
                    .then(|| cache.hashes.as_ref().map(std::sync::Arc::clone))
                    .flatten()
            } {
                return hashes;
            }

            let hashes = {
                let catalog = self.shared_catalog.read().await;
                catalog
                    .iter()
                    .filter(|entry| entry.is_servable())
                    .map(|entry| entry.file_hash.to_ascii_lowercase())
                    .collect::<std::collections::HashSet<_>>()
            };
            let current_generation = self
                .shared_catalog_generation
                .load(std::sync::atomic::Ordering::Acquire);
            if current_generation != generation {
                continue;
            }
            let hashes = std::sync::Arc::new(hashes);
            let mut cache = self.servable_shared_hash_cache.lock().unwrap();
            if cache.generation == current_generation
                && let Some(cached) = cache.hashes.as_ref()
            {
                return std::sync::Arc::clone(cached);
            }
            cache.generation = current_generation;
            cache.hashes = Some(std::sync::Arc::clone(&hashes));
            return hashes;
        }
    }

    /// Poll the current queue-visible state for one upload session.
    pub(crate) async fn poll_upload_session(
        &self,
        handle: &Ed2kUploadSessionHandle,
        refresh_activity: bool,
    ) -> Ed2kUploadSessionStatus {
        self.poll_upload_session_at(handle, refresh_activity, Instant::now())
            .await
    }

    pub(crate) async fn poll_upload_session_at(
        &self,
        handle: &Ed2kUploadSessionHandle,
        refresh_activity: bool,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.upload_queue
            .lock()
            .await
            .poll_session(handle, now, refresh_activity)
    }

    /// Mark a part request as activity and return whether the peer may receive data.
    pub(crate) async fn note_upload_request_parts(
        &self,
        handle: &Ed2kUploadSessionHandle,
    ) -> Ed2kUploadSessionStatus {
        self.upload_queue
            .lock()
            .await
            .note_request_parts(handle, Instant::now())
    }

    /// RUST-PAR-021 GAP4: a cooled queued peer that sends a valid OP_REQUESTPARTS
    /// block request clears its retry/slow/no-request upload cooldown once per
    /// window (oracle ClearUploadRetryCooldown via AddReqBlock). Returns whether a
    /// cooldown was cleared.
    pub(crate) async fn note_queued_upload_block_request(
        &self,
        peer: &Ed2kUploadPeerIdentity,
    ) -> bool {
        self.upload_queue
            .lock()
            .await
            .note_queued_block_request(peer, Instant::now())
    }

    pub(crate) async fn note_upload_range_request(
        &self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
    ) -> (Ed2kUploadSessionStatus, Ed2kUploadRangeAdmission) {
        self.note_upload_range_request_at(handle, start, end, Instant::now())
            .await
    }

    pub(crate) async fn note_upload_range_request_at(
        &self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
        now: Instant,
    ) -> (Ed2kUploadSessionStatus, Ed2kUploadRangeAdmission) {
        self.upload_queue
            .lock()
            .await
            .note_requested_range(handle, start, end, now)
    }

    pub(crate) async fn note_upload_range_served(
        &self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
    ) -> Ed2kUploadSessionStatus {
        self.note_upload_range_served_at(handle, start, end, Instant::now())
            .await
    }

    pub(crate) async fn note_upload_range_served_at(
        &self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.upload_queue
            .lock()
            .await
            .note_served_range(handle, start, end, now)
    }

    /// Record one inbound OP_REQUESTPARTS demand signal for a shared file.
    pub(crate) async fn note_file_upload_request(&self, file_hash: &Ed2kHash) {
        let now = unix_time_s();
        if self.park_file_upload_request(file_hash, now, None) {
            self.try_publish_file_accounting(file_hash);
            self.notify_shared_publish_demand_changed();
            return;
        }
        // WHY: cold lookup and capture belong to one retained command. Dropping
        // the peer's receipt must not abandon a known hash's observed demand.
        if let Err(error) = self.capture_cold_upload_demand(*file_hash, now).await {
            tracing::warn!("failed to capture cold upload demand: {error:#}");
        }
    }

    /// Record the first admitted payload request in an upload stint. Queue
    /// grants and later request packets do not increment accepted sessions.
    pub(crate) async fn note_file_upload_accept(
        &self,
        file_hash: &Ed2kHash,
        work: &Ed2kUploadWorkGuard,
    ) {
        if !work.claim_payload_acceptance() {
            return;
        }
        self.park_file_upload_accept(file_hash);
        self.try_publish_file_accounting(file_hash);
        self.notify_shared_publish_demand_changed();
    }

    pub(crate) async fn note_upload_payload_sent(
        &self,
        handle: &Ed2kUploadSessionHandle,
        byte_count: u64,
    ) -> Ed2kUploadSessionStatus {
        self.note_upload_payload_sent_at(handle, byte_count, Instant::now())
            .await
    }

    pub(crate) async fn note_upload_payload_sent_at(
        &self,
        handle: &Ed2kUploadSessionHandle,
        byte_count: u64,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.note_session_uploaded_bytes(byte_count);
        self.upload_queue
            .lock()
            .await
            .note_uploaded_bytes(handle, byte_count, now)
    }

    pub(crate) async fn next_upload_send_at(&self) -> Option<Instant> {
        self.upload_queue.lock().await.next_upload_send_at()
    }

    pub(crate) async fn reserve_upload_payload_budget(
        &self,
        byte_count: u64,
    ) -> Ed2kUploadThrottleReservation {
        self.reserve_upload_payload_budget_at(byte_count, Instant::now())
            .await
    }

    pub(crate) async fn reserve_upload_payload_budget_at(
        &self,
        byte_count: u64,
        now: Instant,
    ) -> Ed2kUploadThrottleReservation {
        self.upload_queue
            .lock()
            .await
            .reserve_upload_payload(byte_count, now)
    }

    pub(crate) async fn upload_payload_send_chunk_len(&self, packet_len: usize) -> usize {
        self.upload_queue
            .lock()
            .await
            .upload_payload_send_chunk_len(packet_len)
    }

    /// Release one upload session after disconnect or explicit cancel: an
    /// active slot is freed, while a WAITING entry survives with its wait-start
    /// time (master keeps US_ONUPLOADQUEUE clients on disconnect,
    /// BaseClient.cpp:1229) and ages out on the waiting timeout.
    pub(crate) async fn release_upload_session(&self, handle: &Ed2kUploadSessionHandle) {
        self.upload_queue
            .lock()
            .await
            .release_session(handle, Instant::now());
        self.flush_released_upload(handle).await;
    }

    pub(crate) async fn retire_local_upload_session(&self, handle: &Ed2kUploadSessionHandle) {
        self.upload_queue
            .lock()
            .await
            .retire_local_session(handle, Instant::now());
        self.flush_released_upload(handle).await;
    }

    async fn flush_released_upload(&self, handle: &Ed2kUploadSessionHandle) {
        // Drain any demand-upload bytes a contended per-fragment `try_write` left
        // parked for this file (RUST-PAR-025 Note-1). Session release is off the
        // hot path, so this final flush may block briefly on the catalog write lock
        // to guarantee the tail is credited rather than orphaned.
        if let Ok(file_hash) = handle.file_hash_hex().parse::<Ed2kHash>() {
            self.publish_file_accounting(&file_hash).await;
        }
        // Same rationale for the parked credit/all-time counters: session
        // release is off the hot path, so commit the tail durably here rather
        // than leaving it to the next interval flush.
        self.flush_parked_credit().await;
    }

    /// Seed the upload churn cooldown for a promoted waiter whose outbound
    /// promote-connect could not be established (RUST-PAR-020 U-GAP3: the fork's
    /// failed-admission / no-socket removal, UploadQueue.cpp:330-339,841-856).
    /// Called from the promote-connect driver's failure path.
    pub(crate) async fn note_failed_upload_promotion(
        &self,
        peer: &Ed2kUploadPeerIdentity,
        handle: &Ed2kUploadSessionHandle,
    ) {
        let mut queue = self.upload_queue.lock().await;
        // A grant cancelled while connect was pending is not a failed dial.
        // Check under the retirement lock before charging an IP-wide cooldown.
        if !handle.is_cancelled() {
            queue.note_failed_promotion(peer, Instant::now());
        }
    }

    /// Drain the granted-but-disconnected waiter promotions that need an
    /// outbound connect + OP_ACCEPTUPLOADREQ (master `AddUpNextClient`,
    /// UploadQueue.cpp:327-361). Each grant is rebound to a fresh connection id
    /// owned by the promote-connect driver.
    pub(crate) async fn take_pending_upload_promotions(
        &self,
    ) -> Vec<super::Ed2kUploadPendingPromotion> {
        self.take_pending_upload_promotions_with_timeout(std::time::Duration::from_secs(30))
            .await
    }

    pub(crate) async fn take_pending_upload_promotions_with_timeout(
        &self,
        connect_timeout: std::time::Duration,
    ) -> Vec<super::Ed2kUploadPendingPromotion> {
        self.upload_queue.lock().await.take_pending_promotions(
            Instant::now(),
            connect_timeout,
            || {
                self.next_upload_connection_id
                    .fetch_add(1, Ordering::Relaxed)
            },
        )
    }

    pub(crate) async fn begin_upload_callback_dispatch(
        &self,
        permit: &super::Ed2kUploadCallbackPermit,
        route: super::Ed2kUploadCallbackRoute,
    ) -> bool {
        self.upload_queue
            .lock()
            .await
            .begin_callback_dispatch(permit, route, Instant::now())
    }

    pub(crate) async fn cancel_upload_callback_known_not_sent(
        &self,
        permit: &super::Ed2kUploadCallbackPermit,
    ) -> bool {
        self.upload_queue
            .lock()
            .await
            .cancel_callback_known_not_sent(permit, Instant::now())
    }

    pub(crate) async fn claim_upload_callback_promotion(
        &self,
        peer: Ed2kUploadPeerIdentity,
    ) -> super::Ed2kUploadCallbackClaim {
        let connection_id = self
            .next_upload_connection_id
            .fetch_add(1, Ordering::Relaxed);
        let mut queue = self.upload_queue.lock().await;
        let live_same_ip_connections = self.live_peer_connections_from(peer.ip);
        queue.claim_callback_promotion(
            peer,
            Instant::now(),
            connection_id,
            live_same_ip_connections,
        )
    }

    /// Resolve the row and phase, apply the operator decision and retire any
    /// affected upload ownership without dropping the queue guard between steps.
    pub async fn change_upload_ban(
        &self,
        id: &str,
        waiting: bool,
        scope: crate::ban_store::BanScope,
        ban: bool,
    ) -> anyhow::Result<Option<crate::ban_store::BanOutcome>> {
        self.upload_queue
            .lock()
            .await
            .change_upload_ban(id, waiting, scope, ban, Instant::now())
    }

    pub async fn change_source_ban(
        &self,
        ip: Option<std::net::Ipv4Addr>,
        peer: Option<[u8; 16]>,
        scope: crate::ban_store::BanScope,
        ban: bool,
    ) -> anyhow::Result<crate::ban_store::BanOutcome> {
        use crate::ban_store::{BanKeys, BanOrigin};
        self.upload_queue
            .lock()
            .await
            .change_ban(
                Some(BanKeys::new(ip, peer)),
                BanOrigin::DownloadSource,
                None,
                scope,
                ban,
                Instant::now(),
            )?
            .ok_or_else(|| anyhow::anyhow!("missing download source identity"))
    }

    pub async fn revoke_client_ban(&self, id: uuid::Uuid) -> Option<crate::ban_store::BanKey> {
        let mut queue = self.upload_queue.lock().await;
        let key = self.ban_store.revoke(id)?;
        queue.promote_after_unban(Instant::now());
        let scope = match key {
            crate::ban_store::BanKey::Ipv4(_) => "ipv4",
            crate::ban_store::BanKey::Peer(_) => "peer",
        };
        tracing::info!(scope, "revoked a client ban");
        Some(key)
    }

    /// Release one queue-visible upload client selected from REST management state.
    pub async fn release_upload_client(&self, client_id: &str, waiting_queue: bool) -> bool {
        self.upload_queue
            .lock()
            .await
            .release_client(client_id, waiting_queue, Instant::now())
    }

    /// Return a management snapshot of active and waiting inbound upload sessions.
    pub async fn upload_queue_snapshot(&self) -> Vec<Ed2kUploadQueueSnapshotEntry> {
        self.upload_queue.lock().await.snapshot(Instant::now())
    }

    /// Scalar candidates for the existing background hostname lookup owner.
    /// Avoid constructing upload rows or file captions for address enrichment.
    pub async fn upload_peer_ipv4_addresses(&self) -> Vec<std::net::Ipv4Addr> {
        self.upload_queue.lock().await.peer_ipv4_addresses()
    }

    /// Select one bounded waiting page without copying peer part maps. A cursor
    /// whose entry is no longer waiting requires a refresh from the first page.
    pub async fn upload_queue_page(
        &self,
        after: Option<uuid::Uuid>,
        limit: usize,
        count_total: bool,
    ) -> anyhow::Result<super::RetainedRead<super::Ed2kUploadQueuePage>> {
        self.local_mutations
            .retain_upload_read(1024 * 1024, || async {
                let queue = self.upload_queue.lock().await;
                Ok(queue.waiting_page(after, limit, count_total, Instant::now())?)
            })
            .await
    }

    /// Active management pages share the waiting-page budget and retained
    /// backing, but use stable lifetime IDs rather than mutable scheduler rank.
    pub async fn active_upload_page(
        &self,
        after: Option<uuid::Uuid>,
        limit: usize,
        count_total: bool,
    ) -> anyhow::Result<super::RetainedRead<super::Ed2kUploadQueuePage>> {
        self.local_mutations
            .retain_upload_read(1024 * 1024, || async {
                let queue = self.upload_queue.lock().await;
                Ok(queue.active_page(after, limit, count_total, Instant::now())?)
            })
            .await
    }

    /// Return one management entry without materializing the full upload queue.
    pub async fn upload_client_snapshot(
        &self,
        client_id: &str,
        waiting_queue: bool,
    ) -> anyhow::Result<Option<super::RetainedRead<Ed2kUploadQueueSnapshotEntry>>> {
        let result = self
            .local_mutations
            .retain_read(1024 * 1024, || async {
                Ok(self.upload_queue.lock().await.client_snapshot(
                    client_id,
                    waiting_queue,
                    Instant::now(),
                )?)
            })
            .await?;
        if result.is_none() {
            return Ok(None);
        }
        result
            .try_project(
                512 * 1024,
                |entry| Ok(entry.expect("selected upload entry")),
            )
            .map(Some)
    }

    /// Controls need only fixed scalar identity, not file captions or read bodies.
    pub async fn upload_client_identity(
        &self,
        client_id: &str,
    ) -> Option<super::Ed2kUploadClientIdentity> {
        self.upload_queue
            .lock()
            .await
            .client_identity(client_id, Instant::now())
    }

    pub(crate) fn record_peer_credit_totals(
        &self,
        user_hash: [u8; 16],
        uploaded_bytes: u64,
        downloaded_bytes: u64,
    ) -> anyhow::Result<()> {
        // Absolute seed: parked deltas would be double-counted on their next
        // flush after the totals below overwrite the row, so drop them.
        self.discard_parked_peer_credit(user_hash);
        self.metadata.upsert_peer_credit(&MetadataPeerCredit {
            user_hash: hex::encode(user_hash),
            uploaded_bytes,
            downloaded_bytes,
        })
    }

    /// Persisted + parked credit totals for one peer (read-through over the
    /// parked ledger, so accrued-but-unflushed bytes are always visible).
    #[cfg(test)]
    pub(crate) fn peer_credit_by_hash(
        &self,
        user_hash: [u8; 16],
    ) -> anyhow::Result<Option<MetadataPeerCredit>> {
        let stored = self.metadata.peer_credit_by_hash(&hex::encode(user_hash))?;
        let (parked_uploaded, parked_downloaded) = self.parked_peer_credit_delta(
            user_hash,
            self.pinned_secure_ident_public_key(user_hash)?.is_none(),
        );
        if stored.is_none() && parked_uploaded == 0 && parked_downloaded == 0 {
            return Ok(None);
        }
        let stored = stored.unwrap_or(MetadataPeerCredit {
            user_hash: hex::encode(user_hash),
            uploaded_bytes: 0,
            downloaded_bytes: 0,
        });
        Ok(Some(MetadataPeerCredit {
            user_hash: stored.user_hash,
            uploaded_bytes: stored.uploaded_bytes.saturating_add(parked_uploaded),
            downloaded_bytes: stored.downloaded_bytes.saturating_add(parked_downloaded),
        }))
    }

    /// Prune peer credit rows last seen more than 150 days ago (eMule
    /// `CClientCreditsList::LoadList` credit aging). Returns the number pruned.
    pub fn prune_aged_peer_credits(&self) -> anyhow::Result<usize> {
        self.metadata.prune_aged_peers()
    }

    pub(crate) fn pinned_secure_ident_public_key(
        &self,
        user_hash: [u8; 16],
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.metadata.peer_secure_ident_public_key(user_hash)
    }

    /// Pin the first verified secure-ident key and classify later binds without
    /// permitting a different key to replace persisted identity or credits.
    pub(crate) fn bind_verified_secure_ident(
        &self,
        user_hash: [u8; 16],
        public_key: &[u8],
    ) -> anyhow::Result<Ed2kSecureIdentBindOutcome> {
        anyhow::ensure!(
            has_usable_peer_user_hash(&user_hash),
            "SecureIdent binding requires a usable peer user hash"
        );
        if let Some(pinned_public_key) = self.pinned_secure_ident_public_key(user_hash)?
            && pinned_public_key != public_key
        {
            return Ok(Ed2kSecureIdentBindOutcome::RejectedKeyMismatch { pinned_public_key });
        }

        // Commit parked pre-bind deltas FIRST (under the flush gate) so a first
        // verified bind can wipe unsecured credit without a later background
        // flush resurrecting it.
        self.settle_parked_peer_credit(user_hash)?;
        let (first_bind, _, pinned_public_key) = self
            .metadata
            .pin_verified_secure_ident(user_hash, public_key)?;
        if first_bind {
            return Ok(Ed2kSecureIdentBindOutcome::BoundFirstKey { pinned_public_key });
        }
        if pinned_public_key == public_key {
            Ok(Ed2kSecureIdentBindOutcome::MatchedPinnedKey { pinned_public_key })
        } else {
            Ok(Ed2kSecureIdentBindOutcome::RejectedKeyMismatch { pinned_public_key })
        }
    }

    /// The requested file's size, feeding the queue's per-session transfer cap
    /// (oracle `ResolveSessionTransferLimitBytes` reads
    /// `CKnownFile::GetFileSize`, UploadQueue.cpp:137-149). 0 (unknown file)
    /// disables the byte cap, like the oracle's NULL-file early return.
    async fn shared_file_size(&self, file_hash: &Ed2kHash) -> u64 {
        self.shared_catalog
            .read()
            .await
            .entry_by_hash(file_hash)
            .map_or(0, |entry| entry.file_size)
    }

    async fn file_priority_score(&self, file_hash: &Ed2kHash, queued_count: u64) -> i128 {
        self.shared_catalog
            .read()
            .await
            .entry_by_hash(file_hash)
            .map_or_else(
                || upload_priority_score("normal", false, queued_count),
                |entry| {
                    upload_priority_score(
                        &entry.upload_priority,
                        entry.auto_upload_priority,
                        queued_count,
                    )
                },
            )
    }

    /// The requested file's all-time upload ratio in permille (eMule
    /// `CKnownFile::GetAllTimeUploadRatio`), feeding the upload-queue low-ratio
    /// score bonus. Returns the master neutral sentinel
    /// `LOW_RATIO_BONUS_DISABLED_RATIO_PERMILLE` (at/above the threshold, so the
    /// bonus is off) for an unknown file: eMule's `GetScoreBreakdown` only reaches
    /// the bonus for a known requested file (`pRequestedFile != NULL`).
    fn file_all_time_upload_ratio_permille(&self, file_hash: &Ed2kHash) -> i128 {
        match self
            .metadata
            .file_all_time_upload_totals(&file_hash.to_string())
        {
            Ok(Some((uploaded, size))) => {
                // Read-through over the parked ledger so unflushed served
                // bytes weight the ratio immediately, like eMule's in-memory
                // CKnownFile statistic.
                let uploaded =
                    uploaded.saturating_add(self.parked_file_all_time_uploaded(file_hash));
                if size > 0 {
                    i128::from(uploaded) * 1000 / i128::from(size)
                } else {
                    0
                }
            }
            _ => super::upload_queue::LOW_RATIO_BONUS_DISABLED_RATIO_PERMILLE,
        }
    }

    /// Project the latest owned counters without waiting on a catalog reader.
    pub(super) fn try_publish_file_accounting(&self, hash: &Ed2kHash) {
        if let Ok(mut catalog) = self.shared_catalog.try_write() {
            catalog.sync_accounting(hash);
        }
    }

    /// Release and explicit refresh paths wait for one scalar projection. The
    /// accounting owner retains newer totals even when a serving row is absent.
    async fn publish_file_accounting(&self, hash: &Ed2kHash) {
        self.shared_catalog.write().await.sync_accounting(hash);
    }

    fn peer_credit_score_permille(&self, peer: &Ed2kUploadPeerIdentity) -> i128 {
        // Only verified identities earn queue credit. Capture their ratio
        // regardless of policy so the queue can reweight existing waiters live.
        if !peer.ident_verified {
            return DEFAULT_CREDIT_SCORE_PERMILLE;
        }
        let Some(user_hash) = peer.user_hash else {
            return DEFAULT_CREDIT_SCORE_PERMILLE;
        };
        // Read-through over the parked ledger so accrued-but-unflushed bytes
        // weight the score immediately, like eMule's in-memory CClientCredits.
        let stored = self
            .metadata
            .peer_credit_by_hash(&hex::encode(user_hash))
            .ok()
            .flatten();
        let (parked_uploaded, parked_downloaded) = self.parked_peer_credit_delta(user_hash, false);
        if stored.is_none() && parked_uploaded == 0 && parked_downloaded == 0 {
            return DEFAULT_CREDIT_SCORE_PERMILLE;
        }
        let (stored_uploaded, stored_downloaded) = stored
            .map(|credit| (credit.uploaded_bytes, credit.downloaded_bytes))
            .unwrap_or((0, 0));
        credit_score_permille(
            stored_uploaded.saturating_add(parked_uploaded),
            stored_downloaded.saturating_add(parked_downloaded),
            peer.ident_verified,
        )
    }
}

pub(super) fn unix_time_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}
