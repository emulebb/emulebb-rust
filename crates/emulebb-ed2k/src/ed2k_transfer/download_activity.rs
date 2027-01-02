use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{Ed2kTransferRuntime, PeerCreditIdentity};
use emulebb_metadata::{DownloadRouteSource, JobToken};

#[cfg(test)]
mod availability;

const DOWNLOAD_ACTIVITY_STALE_AFTER: Duration = Duration::from_secs(30);

/// Borrowed diagnostic scalars. A source page never needs to clone a peer's
/// complete part bitmap merely to display its count or current rate.
pub struct Ed2kLiveSourceStats<'a> {
    pub download_speed_bytes_per_sec: u64,
    pub transferring: bool,
    pub available_parts: u32,
    pub queue_rank: Option<u32>,
    pub client_software: Option<&'a str>,
}
/// Retain source protocol knowledge through the stock per-source reask cadence.
/// Activity/rate views still expire after 30 seconds, but part availability must
/// survive long enough to build the next 29-minute UDP reask accurately.
const DOWNLOAD_SOURCE_PROTOCOL_STALE_AFTER: Duration = Duration::from_secs(40 * 60);
/// A source counts as actively transferring when it delivered payload within
/// this window. Shorter than the live-source window so "transferring" reflects
/// genuinely active peers, not merely recently-seen ones.
const SOURCE_TRANSFERRING_AFTER: Duration = Duration::from_secs(10);
/// Sliding-window span for the reported data rate (master
/// `CUpDownClient::CalculateDownloadRate`, which divides the summed history by
/// the elapsed time of the oldest retained sample). ~10s keeps the rate tracking
/// current throughput rather than the whole-transfer average.
const DATARATE_WINDOW: Duration = Duration::from_secs(10);

/// A short ring of recent `(timestamp, bytes)` payload samples used to compute a
/// sliding-window data rate (eMule `m_AverageDDR_hist`). Samples older than
/// [`DATARATE_WINDOW`] are pruned; the rate is summed bytes over the span from
/// the oldest retained sample, so it reflects current throughput.
#[derive(Debug, Clone, Default)]
struct DatarateWindow {
    samples: VecDeque<(Instant, u64)>,
}

impl DatarateWindow {
    fn record(&mut self, now: Instant, byte_count: u64) {
        self.samples.push_back((now, byte_count));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(ts, _)) = self.samples.front() {
            if now.saturating_duration_since(ts) > DATARATE_WINDOW {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Bytes/sec over the window: summed bytes / span since the oldest retained
    /// sample (eMule divides the summed history by `now - head.timestamp`). The
    /// divisor is floored at 1ms so a burst whose samples collapse onto one
    /// instant still reports a rate rather than zero. Returns 0 with no samples.
    fn rate_bytes_per_sec(&self, now: Instant) -> u64 {
        let Some(&(oldest_ts, _)) = self.samples.front() else {
            return 0;
        };
        let span_ms = now.saturating_duration_since(oldest_ts).as_millis().max(1);
        let total: u128 = self
            .samples
            .iter()
            .map(|&(_, bytes)| u128::from(bytes))
            .sum();
        u64::try_from((total * 1_000) / span_ms).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone)]
pub(super) struct Ed2kDownloadActivity {
    last_seen_at: Instant,
    window: DatarateWindow,
    /// Total payload bytes received this session for the file (live, per-block).
    /// Lets the REST transfer surface in-flight progress before whole 9.28 MB
    /// parts verify (the persisted manifest only counts verified parts).
    session_bytes: u64,
}

/// Live per-source download state for one peer of one file. In-memory only.
#[derive(Debug, Clone)]
pub(super) struct Ed2kSourceActivity {
    user_hash: Option<[u8; 16]>,
    connect_options: Option<u8>,
    last_seen_at: Instant,
    last_payload_at: Option<Instant>,
    window: DatarateWindow,
    /// Per-part availability advertised by the peer (OP_FILESTATUS). `None`
    /// until a status frame is seen.
    part_bitmap: Option<Arc<[bool]>>,
    part_bitmap_at: Option<Instant>,
    /// Our queue position at this peer (OP_QUEUERANK / OP_QUEUERANKING). `None`
    /// until the peer sends a ranking.
    queue_rank: Option<u32>,
    /// Peer software string from the HELLO CT_EMULE_VERSION tag (e.g.
    /// `eMule v0.60.0`). `None` until the peer's hello is seen.
    client_software: Option<String>,
}

fn kad_owner_hash(owner: DownloadRouteSource) -> Option<[u8; 16]> {
    match owner {
        DownloadRouteSource::KadLowId(hash) => Some(hash),
        _ => None,
    }
}

impl Ed2kSourceActivity {
    fn new(now: Instant, owner: DownloadRouteSource) -> Self {
        Self {
            user_hash: kad_owner_hash(owner),
            connect_options: None,
            last_seen_at: now,
            last_payload_at: None,
            window: DatarateWindow::default(),
            part_bitmap: None,
            part_bitmap_at: None,
            queue_rank: None,
            client_software: None,
        }
    }
}

/// The accepted port is available for correlating packet diagnostics only.
/// Use the admission owner for all protocol state, including prefix flushes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DownloadActivityPeer {
    owner: DownloadRouteSource,
    dialed_listener: bool,
    #[cfg(feature = "packet-diagnostics")]
    socket: SocketAddr,
}

impl DownloadActivityPeer {
    pub(crate) fn outbound(peer: SocketAddr) -> Self {
        Self {
            dialed_listener: true,
            ..Self::new(peer.into(), peer)
        }
    }

    fn verified_listener(
        self,
        identity: Option<PeerCreditIdentity>,
        hello: Option<[u8; 16]>,
        connect_options: Option<u8>,
    ) -> Option<emulebb_metadata::MetadataDownloadPeerDelta> {
        let DownloadRouteSource::Endpoint(SocketAddr::V4(endpoint)) = self.owner else {
            return None;
        };
        let identity = identity?;
        if !self.dialed_listener
            || !identity.verified
            || endpoint.port() == 0
            || hello.filter(emulebb_metadata::has_usable_peer_user_hash) != Some(identity.user_hash)
        {
            return None;
        }
        Some(
            emulebb_metadata::MetadataDownloadPeerDelta::VerifiedDirect {
                endpoint,
                user_hash: identity.user_hash,
                connect_options,
            },
        )
    }

    pub(crate) fn new(owner: DownloadRouteSource, _socket: SocketAddr) -> Self {
        Self {
            owner,
            dialed_listener: false,
            #[cfg(feature = "packet-diagnostics")]
            socket: _socket,
        }
    }
}

impl From<SocketAddr> for DownloadActivityPeer {
    fn from(address: SocketAddr) -> Self {
        Self::new(address.into(), address)
    }
}

/// Distinct complete and partial copies established by protocol status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ed2kObservedSourceCounts {
    pub complete_sources: u32,
    pub partial_sources: u32,
}

/// Snapshot of one live source, keyed independently of its transport.
#[derive(Debug, Clone)]
pub struct Ed2kLiveSource {
    pub owner: DownloadRouteSource,
    pub user_hash: Option<[u8; 16]>,
    pub connect_options: Option<u8>,
    /// Exact per-part availability advertised by this source.
    pub part_bitmap: Option<Vec<bool>>,
    pub download_speed_bytes_per_sec: u64,
    pub transferring: bool,
    pub available_parts: u32,
    pub queue_rank: Option<u32>,
    pub client_software: Option<String>,
}

impl Ed2kTransferRuntime {
    /// Only an authenticated outbound peer that contributed to a verified part
    /// proves its listener. A callback's remote port can be ephemeral.
    pub(crate) async fn note_verified_direct_part(
        &self,
        token: JobToken,
        source: DownloadActivityPeer,
        identity: Option<PeerCreditIdentity>,
        hello: Option<[u8; 16]>,
        connect_options: Option<u8>,
    ) {
        let Some(delta) = source.verified_listener(identity, hello, connect_options) else {
            return;
        };
        // A retired job or a failed hint write cannot undo a committed part.
        if let Err(error) = self.apply_peer_delta(token, delta).await {
            tracing::debug!(job_id = %token.job_id, %error, "could not remember verified direct route");
        }
    }

    pub(crate) fn note_download_payload_bytes(&self, token: JobToken, byte_count: u64) {
        self.note_download_payload_bytes_at(token, byte_count, Instant::now());
    }

    pub(crate) fn note_download_payload_bytes_at(
        &self,
        token: JobToken,
        byte_count: u64,
        now: Instant,
    ) {
        let Some(_session) = self.active_job_session(token) else {
            return;
        };
        if byte_count == 0 {
            return;
        }
        // Session-wide received-payload counter (oracle theStats.sessionReceivedBytes).
        self.session_downloaded_bytes
            .fetch_add(byte_count, std::sync::atomic::Ordering::Relaxed);
        let Ok(mut activity) = self.download_activity.lock() else {
            return;
        };
        let entry = activity
            .entry(token)
            .or_insert_with(|| Ed2kDownloadActivity {
                last_seen_at: now,
                window: DatarateWindow::default(),
                session_bytes: 0,
            });
        entry.last_seen_at = now;
        entry.window.record(now, byte_count);
        entry.session_bytes = entry.session_bytes.saturating_add(byte_count);
    }

    /// Total download payload bytes received this session for a file (live,
    /// per-block; resets on restart). Surfaced in the REST transfer so in-flight
    /// progress is visible even before whole parts verify.
    pub fn downloaded_session_bytes(&self, token: JobToken) -> u64 {
        self.download_payload_observation(token).0
    }

    pub(super) fn download_payload_observation(&self, token: JobToken) -> (u64, Option<Instant>) {
        self.download_activity
            .lock()
            .ok()
            .and_then(|activity| {
                activity
                    .get(&token)
                    .map(|entry| (entry.session_bytes, Some(entry.last_seen_at)))
            })
            .unwrap_or((0, None))
    }

    /// Record live payload from a specific peer for the per-source registry.
    /// Called alongside `note_download_payload_bytes` from the download runtime.
    pub(crate) fn note_download_source_bytes(
        &self,
        token: JobToken,
        peer: impl Into<DownloadActivityPeer>,
        user_hash: Option<[u8; 16]>,
        connect_options: Option<u8>,
        byte_count: u64,
    ) {
        self.note_download_source_bytes_at(
            token,
            peer,
            user_hash,
            connect_options,
            byte_count,
            Instant::now(),
        );
    }

    pub(crate) fn note_download_source_bytes_at(
        &self,
        token: JobToken,
        peer: impl Into<DownloadActivityPeer>,
        user_hash: Option<[u8; 16]>,
        connect_options: Option<u8>,
        byte_count: u64,
        now: Instant,
    ) {
        let peer = peer.into();
        let user_hash = user_hash.filter(|hash| *hash != [0; 16]);
        let Some(_session) = self.active_job_session(token) else {
            return;
        };
        // Both completed requests and salvaged prefixes have passed payload
        // admission here. Queue/rank updates have a zero count.
        if byte_count > 0
            && let DownloadRouteSource::Endpoint(SocketAddr::V4(endpoint)) = peer.owner
        {
            self.empty_grants.lock().productive(token.job_id, endpoint);
        }
        let Ok(mut sources) = self.download_sources.lock() else {
            return;
        };
        let peers = sources.entry(token).or_default();
        // Opportunistically evict stale peers so a long-running transfer's inner
        // map stays bounded to the live set rather than growing with every
        // endpoint ever observed (entries were previously only freed on transfer
        // removal). The peer we are about to touch uses the freshest `now`, so it
        // is never a candidate for eviction here.
        evict_stale_sources(peers, now);
        let entry = peers
            .entry(peer.owner)
            .or_insert_with(|| Ed2kSourceActivity::new(now, peer.owner));
        if let Some(user_hash) = user_hash {
            if entry.user_hash != Some(user_hash) {
                entry.part_bitmap = None;
                entry.part_bitmap_at = None;
                entry.connect_options = None;
            }
            entry.user_hash = Some(user_hash);
        }
        if connect_options.is_some() {
            entry.connect_options = connect_options;
        }
        entry.last_seen_at = now;
        if byte_count > 0 {
            entry.last_payload_at = Some(now);
            entry.window.record(now, byte_count);
        }
        #[cfg(feature = "packet-diagnostics")]
        let software = entry.client_software.clone();
        drop(sources);
        #[cfg(feature = "packet-diagnostics")]
        if byte_count > 0 {
            // WHY: a discovered source or packet receive does not prove usable
            // cross-client transfer; record bytes only after the block path
            // accepted them, keyed to the same peer and file as its HELLO tag.
            crate::diag_event::emit(
                "sched",
                "download_payload_accepted",
                "info",
                serde_json::json!({ "jobId": token.job_id.to_string(), "generation": token.generation, "peer": peer.socket.to_string() }),
                serde_json::json!({ "bytes": byte_count, "clientSoftware": software }),
            );
        }
    }

    /// Record the peer's advertised per-part availability (OP_FILESTATUS).
    /// Returns whether the live-source registry accepted the update.
    #[cfg(test)]
    pub(crate) fn note_download_source_part_bitmap(
        &self,
        token: JobToken,
        peer: SocketAddr,
        user_hash: Option<[u8; 16]>,
        connect_options: Option<u8>,
        bitmap: Vec<bool>,
    ) -> bool {
        self.note_download_source_part_bitmap_at(
            token,
            peer,
            user_hash,
            connect_options,
            bitmap,
            Instant::now(),
        )
    }

    pub(crate) fn note_download_source_part_bitmap_at(
        &self,
        token: JobToken,
        peer: impl Into<DownloadRouteSource>,
        user_hash: Option<[u8; 16]>,
        connect_options: Option<u8>,
        bitmap: Vec<bool>,
        now: Instant,
    ) -> bool {
        self.record_download_source_status(
            token,
            peer.into(),
            (user_hash, connect_options),
            bitmap,
            now,
            None,
        )
    }

    /// A detached source reporting newly useful parts can wake its existing
    /// selected owner while that owner is between network rounds.
    pub(crate) fn note_download_source_reask_bitmap(
        &self,
        token: JobToken,
        peer: DownloadRouteSource,
        bitmap: Vec<bool>,
        received_at: Instant,
        our_parts: Option<&[bool]>,
    ) -> bool {
        self.record_download_source_status(
            token,
            peer,
            (kad_owner_hash(peer), None),
            bitmap,
            received_at,
            our_parts,
        )
    }

    pub async fn wait_for_useful_download_parts(&self, token: JobToken) {
        let wake = self.active_job_session(token).and_then(|sessions| {
            sessions
                .get(&token.job_id)
                .map(|session| session.new_useful_parts.clone())
        });
        match wake {
            Some(wake) => wake.notified().await,
            None => std::future::pending::<()>().await,
        }
    }

    fn record_download_source_status(
        &self,
        token: JobToken,
        peer: DownloadRouteSource,
        identity: (Option<[u8; 16]>, Option<u8>),
        bitmap: Vec<bool>,
        now: Instant,
        our_parts: Option<&[bool]>,
    ) -> bool {
        let bitmap: Arc<[bool]> = bitmap.into();
        let (user_hash, connect_options) = identity;
        let user_hash = user_hash.filter(|hash| *hash != [0; 16]);
        let Some(sessions) = self.active_job_session(token) else {
            return false;
        };
        #[cfg(test)]
        let waiting = Instant::now();
        let Ok(mut sources) = self.download_sources.lock() else {
            return false;
        };
        #[cfg(test)]
        let _probe = availability::Probe::entered(waiting, 0);
        let peers = sources.entry(token).or_default();
        evict_stale_sources(peers, now);
        let entry = peers
            .entry(peer)
            .or_insert_with(|| Ed2kSourceActivity::new(now, peer));
        if entry.part_bitmap_at.is_some_and(|received| now < received) {
            return false;
        }
        // The bitmap belongs to this observation, including when it is anonymous.
        let same_peer = entry.user_hash == user_hash;
        entry.user_hash = user_hash;
        if !same_peer || connect_options.is_some() {
            entry.connect_options = connect_options;
        }
        entry.last_seen_at = entry.last_seen_at.max(now);
        let previous = entry
            .part_bitmap_at
            .filter(|received| same_peer && !is_activity_stale(*received, now))
            .and(entry.part_bitmap.as_deref());
        let newly_useful = our_parts.is_some_and(|ours| {
            ours.len() == bitmap.len()
                && ours
                    .iter()
                    .zip(bitmap.iter())
                    .enumerate()
                    .any(|(index, (have, offered))| {
                        !*have
                            && *offered
                            && previous.and_then(|bits| bits.get(index)) != Some(&true)
                    })
        });
        entry.part_bitmap = Some(bitmap);
        entry.part_bitmap_at = Some(now);
        if newly_useful && let Some(session) = sessions.get(&token.job_id) {
            session.new_useful_parts.notify_one();
        }
        true
    }

    /// Count sources whose retained protocol status advertises every file part.
    /// This deliberately outlives the 30-second activity view: stock includes
    /// queued, TCP-detached sources in the complete-source count carried by the
    /// next client-UDP reask.
    pub(crate) fn known_complete_source_count(&self, token: JobToken, total_parts: usize) -> u16 {
        self.known_complete_source_count_at(token, total_parts, Instant::now())
    }

    pub(crate) fn known_complete_source_count_at(
        &self,
        token: JobToken,
        total_parts: usize,
        now: Instant,
    ) -> u16 {
        if total_parts == 0 {
            return 0;
        }
        let Ok(sources) = self.download_sources.lock() else {
            return 0;
        };
        let Some(peers) = sources.get(&token) else {
            return 0;
        };
        peers
            .values()
            .filter(|peer| !is_protocol_stale(peer.last_seen_at, now))
            .filter(|peer| {
                peer.part_bitmap.as_ref().is_some_and(|bitmap| {
                    bitmap.len() == total_parts && bitmap.iter().all(|present| *present)
                })
            })
            .count()
            .min(usize::from(u16::MAX)) as u16
    }

    /// Record our queue position at a peer (OP_QUEUERANK / OP_QUEUERANKING) so the
    /// REST source list can show it. The session entry usually already exists from
    /// a payload/status frame; create a minimal one if the ranking arrives first.
    /// Returns whether the live-source registry accepted the update.
    pub(crate) fn note_download_source_queue_rank(
        &self,
        token: JobToken,
        peer: impl Into<DownloadRouteSource>,
        rank: u32,
    ) -> bool {
        let Some(_session) = self.active_job_session(token) else {
            return false;
        };
        let now = Instant::now();
        let Ok(mut sources) = self.download_sources.lock() else {
            return false;
        };
        let peers = sources.entry(token).or_default();
        evict_stale_sources(peers, now);
        let owner = peer.into();
        let entry = peers
            .entry(owner)
            .or_insert_with(|| Ed2kSourceActivity::new(now, owner));
        entry.last_seen_at = now;
        entry.queue_rank = Some(rank);
        true
    }

    /// Record the peer's software string (from the HELLO CT_EMULE_VERSION tag) so
    /// the REST source list can show which client each source runs.
    pub(crate) fn note_download_source_software(
        &self,
        token: JobToken,
        peer: impl Into<DownloadActivityPeer>,
        software: String,
    ) {
        let peer = peer.into();
        let Some(_session) = self.active_job_session(token) else {
            return;
        };
        let now = Instant::now();
        let Ok(mut sources) = self.download_sources.lock() else {
            return;
        };
        let peers = sources.entry(token).or_default();
        evict_stale_sources(peers, now);
        let entry = peers
            .entry(peer.owner)
            .or_insert_with(|| Ed2kSourceActivity::new(now, peer.owner));
        entry.last_seen_at = now;
        #[cfg(feature = "packet-diagnostics")]
        let diagnostic_software = software.clone();
        entry.client_software = Some(software);
        drop(sources);
        #[cfg(feature = "packet-diagnostics")]
        crate::diag_event::emit(
            "sched",
            "download_source_software",
            "info",
            serde_json::json!({ "jobId": token.job_id.to_string(), "generation": token.generation, "peer": peer.socket.to_string() }),
            serde_json::json!({ "clientSoftware": diagnostic_software }),
        );
    }

    /// Drop the live-source registry for a file (e.g. on transfer removal).
    pub(crate) fn clear_download_sources(&self, token: JobToken) {
        if let Ok(mut sources) = self.download_sources.lock() {
            sources.remove(&token);
        }
    }

    /// Borrow protocol evidence while constructing one bounded outgoing list.
    /// The visitor performs no I/O, awaits or reentry and returns false to stop.
    pub(crate) fn visit_live_source_protocol(
        &self,
        token: JobToken,
        mut visit: impl FnMut(SocketAddr, Option<[u8; 16]>, Option<u8>, Option<&[bool]>) -> bool,
    ) {
        let Ok(sources) = self.download_sources.lock() else {
            return;
        };
        let Some(peers) = sources.get(&token) else {
            return;
        };
        let now = Instant::now();
        for (&owner, peer) in peers {
            // Serving SX must never turn a callback's transient socket or
            // reported TCP number into a direct source for other clients.
            let DownloadRouteSource::Endpoint(endpoint) = owner else {
                continue;
            };
            if is_activity_stale(peer.last_seen_at, now) {
                continue;
            }
            if !visit(
                endpoint,
                peer.user_hash,
                peer.connect_options,
                peer.part_bitmap.as_deref(),
            ) {
                break;
            }
        }
    }

    /// Live sources currently known for a file, pruned of stale entries.
    pub fn live_download_sources(&self, token: JobToken) -> Vec<Ed2kLiveSource> {
        self.live_download_sources_at(token, Instant::now())
    }

    /// Count recent owners without copying their software or availability maps.
    pub fn live_download_source_count(&self, token: JobToken) -> u32 {
        let Ok(sources) = self.download_sources.lock() else {
            return 0;
        };
        let now = Instant::now();
        sources.get(&token).map_or(0, |peers| {
            peers
                .values()
                .filter(|peer| !is_activity_stale(peer.last_seen_at, now))
                .count() as u32
        })
    }

    /// Inspect one exact execution and owner without allocating a diagnostic
    /// snapshot. The caller admits any text it copies inside the callback.
    pub fn with_live_download_source_stats<R>(
        &self,
        token: JobToken,
        owner: DownloadRouteSource,
        read: impl FnOnce(Option<Ed2kLiveSourceStats<'_>>) -> R,
    ) -> R {
        let Ok(sources) = self.download_sources.lock() else {
            return read(None);
        };
        let now = Instant::now();
        let peer = sources
            .get(&token)
            .and_then(|peers| peers.get(&owner))
            .filter(|peer| !is_activity_stale(peer.last_seen_at, now));
        read(peer.map(|peer| Ed2kLiveSourceStats {
            download_speed_bytes_per_sec: source_speed_bytes_per_sec(peer, now),
            transferring: is_transferring(peer, now),
            available_parts: peer.part_bitmap.as_ref().map_or(0, |bitmap| {
                bitmap.iter().filter(|present| **present).count() as u32
            }),
            queue_rank: peer.queue_rank,
            client_software: peer.client_software.as_deref(),
        }))
    }

    pub(crate) fn live_download_sources_at(
        &self,
        token: JobToken,
        now: Instant,
    ) -> Vec<Ed2kLiveSource> {
        let Ok(sources) = self.download_sources.lock() else {
            return Vec::new();
        };
        let Some(peers) = sources.get(&token) else {
            return Vec::new();
        };
        peers
            .iter()
            .filter(|(_, peer)| !is_activity_stale(peer.last_seen_at, now))
            .map(|(&owner, peer)| Ed2kLiveSource {
                owner,
                user_hash: peer.user_hash,
                connect_options: peer.connect_options,
                part_bitmap: peer.part_bitmap.as_deref().map(<[bool]>::to_vec),
                download_speed_bytes_per_sec: source_speed_bytes_per_sec(peer, now),
                transferring: is_transferring(peer, now),
                available_parts: peer
                    .part_bitmap
                    .as_ref()
                    .map(|bitmap| bitmap.iter().filter(|present| **present).count() as u32)
                    .unwrap_or(0),
                queue_rank: peer.queue_rank,
                client_software: peer.client_software.clone(),
            })
            .collect()
    }

    /// Only a full, recently delivering direct peer can cover every
    /// still-needed part. Historical rates or disconnected peers cannot.
    pub fn has_saturated_download_backup(
        &self,
        token: JobToken,
        size: u64,
        current: SocketAddr,
        identity: [u8; 16],
    ) -> bool {
        {
            let coordinator = self.download_coordinator.lock();
            let limit = coordinator.config().max_connections;
            if limit == 0 || coordinator.active_connections() < limit {
                return false;
            }
        }
        let expected = size.div_ceil(super::ED2K_PART_SIZE);
        let now = Instant::now();
        let backup = {
            let Ok(sources) = self.download_sources.try_lock() else {
                return false;
            };
            let Some(peers) = sources.get(&token) else {
                return false;
            };
            peers.iter().take(32).find_map(|(&owner, peer)| {
                let DownloadRouteSource::Endpoint(endpoint) = owner else {
                    return None;
                };
                (endpoint != current
                    && peer.user_hash.is_some_and(|hash| {
                        hash != identity && emulebb_metadata::has_usable_peer_user_hash(&hash)
                    })
                    && source_speed_bytes_per_sec(peer, now) > 0
                    && peer
                        .part_bitmap_at
                        .is_some_and(|at| !is_activity_stale(at, now))
                    && peer.part_bitmap.as_ref().is_some_and(|bits| {
                        !bits.is_empty()
                            && bits.len() as u64 == expected
                            && bits.iter().all(|bit| *bit)
                    }))
                .then_some(owner)
            })
        };
        backup.is_some_and(|owner| {
            self.download_connection_route(token, owner)
                == super::DownloadConnectionRoute::DirectTcp
        })
    }

    pub(crate) fn queued_source_bitmap(
        &self,
        token: JobToken,
        address: SocketAddr,
        hash: [u8; 16],
    ) -> Option<std::sync::Arc<[bool]>> {
        let sources = self.download_sources.lock().ok()?;
        let source = sources.get(&token)?.get(&address.into())?;
        if source.user_hash != Some(hash)
            || is_protocol_stale(source.part_bitmap_at?, Instant::now())
        {
            return None;
        }
        Some(source.part_bitmap.as_deref()?.into())
    }

    /// Count distinct live reporters rather than treating every discovered
    /// address as a working source. A queued peer (including a full queue),
    /// recent payload or an established download route is valid for SX2.
    pub(super) fn source_exchange_counts(
        &self,
        token: JobToken,
        endpoint: SocketAddr,
        hash: Option<[u8; 16]>,
        total_hint: usize,
        now: Instant,
    ) -> super::SourceExchangeCounts {
        use super::{DownloadConnectionRoute, SourceExchangeCounts};
        let mut counts = SourceExchangeCounts {
            total: total_hint,
            ..Default::default()
        };
        let Ok(sources) = self.download_sources.lock() else {
            return counts;
        };
        let Some(peers) = sources.get(&token) else {
            return counts;
        };
        let mut valid = std::collections::HashSet::new();
        let mut latest = None;
        let hash = hash.filter(|hash| *hash != [0; 16]);
        let mut seen = 0usize;
        for (&owner, peer) in peers
            .iter()
            .filter(|(_, peer)| !is_protocol_stale(peer.last_seen_at, now))
        {
            seen += 1;
            let known = peer.user_hash.filter(|hash| *hash != [0; 16]);
            if peer.queue_rank.is_some()
                || peer
                    .last_payload_at
                    .is_some_and(|last| !is_activity_stale(last, now))
                || self.download_connection_route(token, owner) != DownloadConnectionRoute::Idle
            {
                valid.insert((known, known.is_none().then_some(owner)));
            }
            let matches = match (hash, known) {
                (Some(want), Some(observed)) => want == observed,
                _ => owner == DownloadRouteSource::Endpoint(endpoint),
            };
            if matches
                && let Some(received) = peer.part_bitmap_at
                && !is_protocol_stale(received, now)
                && latest.is_none_or(|last| received > last)
                && let Some(parts) = peer.part_bitmap.as_ref()
            {
                latest = Some(received);
                counts.complete = !parts.is_empty() && parts.iter().all(|part| *part);
            }
        }
        counts.total = counts.total.max(seen);
        counts.valid = valid.len();
        counts
    }

    pub fn observed_download_source_counts(
        &self,
        token: JobToken,
        total_parts: usize,
    ) -> Option<Ed2kObservedSourceCounts> {
        self.observed_download_source_counts_at(token, total_parts, Instant::now())
    }

    pub(super) fn observed_download_source_counts_at(
        &self,
        token: JobToken,
        total_parts: usize,
        now: Instant,
    ) -> Option<Ed2kObservedSourceCounts> {
        if total_parts == 0 {
            return None;
        }
        let sources = self.download_sources.lock().ok()?;
        let peers = sources.get(&token)?;
        let mut identities = HashMap::new();
        for (&owner, peer) in peers {
            let (Some(bitmap), Some(received)) = (&peer.part_bitmap, peer.part_bitmap_at) else {
                continue;
            };
            if bitmap.len() != total_parts || is_protocol_stale(received, now) {
                continue;
            }
            let identity = (peer.user_hash, peer.user_hash.is_none().then_some(owner));
            let latest = identities
                .entry(identity)
                .or_insert((received, owner, bitmap));
            if (received, owner) > (latest.0, latest.1) {
                *latest = (received, owner, bitmap);
            }
        }
        if identities.is_empty() {
            return None;
        }
        let mut counts = Ed2kObservedSourceCounts {
            complete_sources: 0,
            partial_sources: 0,
        };
        for (_, _, bitmap) in identities.into_values() {
            if bitmap.iter().all(|part| *part) {
                counts.complete_sources += 1;
            } else if bitmap.iter().any(|part| *part) {
                counts.partial_sources += 1;
            }
        }
        Some(counts)
    }

    /// Number of sources actively transferring payload for a file.
    pub fn transferring_source_count(&self, token: JobToken) -> u32 {
        self.transferring_source_count_at(token, Instant::now())
    }

    pub(crate) fn transferring_source_count_at(&self, token: JobToken, now: Instant) -> u32 {
        let Ok(sources) = self.download_sources.lock() else {
            return 0;
        };
        let Some(peers) = sources.get(&token) else {
            return 0;
        };
        peers
            .values()
            .filter(|peer| is_transferring(peer, now))
            .count() as u32
    }

    /// Per-part count of live reporters. Endpoints sharing a known HELLO
    /// identity contribute at most once per part; unknown identities stay
    /// separate so they cannot manufacture a single-source rarity advantage.
    pub fn available_sources_per_part(&self, token: JobToken, part_total: u32) -> Vec<u32> {
        self.available_sources_per_part_at(token, part_total, Instant::now())
    }

    pub(crate) fn available_sources_per_part_at(
        &self,
        token: JobToken,
        part_total: u32,
        now: Instant,
    ) -> Vec<u32> {
        self.source_frequencies_with_budget(token, part_total, now, None)
            .expect("unrestricted source frequency read")
    }

    pub(super) fn source_frequencies_with_budget(
        &self,
        token: JobToken,
        part_total: u32,
        now: Instant,
        budget: Option<usize>,
    ) -> Option<Vec<u32>> {
        let base = (part_total as usize)
            .saturating_mul(std::mem::size_of::<u32>())
            .saturating_add((part_total as usize).div_ceil(8));
        if budget.is_some_and(|limit| base > limit) {
            return None;
        }
        let mut counts = vec![0u32; part_total as usize];
        #[cfg(test)]
        let waiting = Instant::now();
        let Ok(sources) = self.download_sources.lock() else {
            return budget.is_none().then_some(counts);
        };
        #[cfg(test)]
        let mut probe =
            availability::Probe::entered(waiting, counts.capacity() * std::mem::size_of::<u32>());
        let Some(peers) = sources.get(&token) else {
            return Some(counts);
        };
        if let Some(limit) = budget {
            let live = peers
                .values()
                .filter(|peer| {
                    peer.part_bitmap_at
                        .is_some_and(|received| !is_activity_stale(received, now))
                })
                .count();
            // A filtered collect may reserve up to twice its final pointer count.
            let refs = live.saturating_mul(2 * std::mem::size_of::<&Ed2kSourceActivity>());
            if base.saturating_add(refs) > limit {
                return None;
            }
        }
        // WHY: sorting borrowed references and reusing one part bitset avoids
        // allocating a complete bitmap for every identity or scanning peers
        // quadratically while suppressing duplicate endpoint votes.
        let mut live = peers
            .values()
            .filter(|peer| {
                peer.part_bitmap_at
                    .is_some_and(|received| !is_activity_stale(received, now))
            })
            .collect::<Vec<_>>();
        live.sort_unstable_by_key(|peer| peer.user_hash);
        let mut seen = vec![0u8; counts.len().div_ceil(8)];
        #[cfg(test)]
        probe.scratch(
            live.capacity() * std::mem::size_of::<&Ed2kSourceActivity>(),
            seen.capacity(),
        );
        let mut previous = None;
        for peer in live {
            if peer.user_hash.is_none() || peer.user_hash != previous {
                seen.fill(0);
            }
            previous = peer.user_hash;
            let bitmap = peer.part_bitmap.as_ref().expect("filtered part status");
            for (index, present) in bitmap.iter().take(counts.len()).enumerate() {
                let mask = 1 << (index % 8);
                if *present && seen[index / 8] & mask == 0 {
                    counts[index] = counts[index].saturating_add(1);
                    seen[index / 8] |= mask;
                }
            }
        }
        Some(counts)
    }

    /// Number of parts available from at least one live source.
    pub fn available_part_count(&self, token: JobToken, part_total: u32) -> u32 {
        self.available_part_count_at(token, part_total, Instant::now())
    }

    // WHY: a summary asks whether any live endpoint has a part. Duplicate
    // identities cannot change a union. Scheduling still needs distinct votes.
    fn available_part_count_at(&self, token: JobToken, part_total: u32, now: Instant) -> u32 {
        const MAX_PARTS: u64 = emulebb_metadata::ED2K_MAX_FILE_SIZE.div_ceil(super::ED2K_PART_SIZE);
        let parts = u64::from(part_total).min(MAX_PARTS) as usize;
        if parts == 0 {
            return 0;
        }
        // The immutable maps usually outlive this short read. Snapshot only
        // references while holding the cross-job lock. Above the bound, fold
        // excess reports in place so an unusual peer count cannot drop votes.
        const MAX_MAPS: usize = 1024;
        let mut covered = vec![0u8; parts];
        let mut prefix = 0;
        let mut merge = |map: &[bool]| {
            if let Some(rest) = map.get(prefix..) {
                for (flag, &present) in covered[prefix..].iter_mut().zip(rest) {
                    *flag |= u8::from(present);
                }
                while prefix < parts && covered[prefix] != 0 {
                    prefix += 1;
                }
            }
            prefix == parts
        };
        let maps = {
            #[cfg(test)]
            let waiting = Instant::now();
            let Ok(sources) = self.download_sources.lock() else {
                return 0;
            };
            #[cfg(test)]
            let mut probe = availability::Probe::entered(waiting, parts);
            let Some(peers) = sources.get(&token) else {
                return 0;
            };
            let mut maps = Vec::with_capacity(peers.len().min(MAX_MAPS));
            #[cfg(test)]
            probe.scratch(maps.capacity() * std::mem::size_of::<Arc<[bool]>>(), 0);
            for peer in peers.values() {
                let (Some(received), Some(map)) = (peer.part_bitmap_at, &peer.part_bitmap) else {
                    continue;
                };
                if is_activity_stale(received, now) {
                    continue;
                }
                if maps.len() < MAX_MAPS {
                    maps.push(Arc::clone(map));
                } else if merge(map) {
                    return parts as u32;
                }
            }
            maps
        };
        for map in maps {
            if merge(&map) {
                return parts as u32;
            }
        }
        covered.into_iter().map(u32::from).sum()
    }

    pub fn download_speed_bytes_per_sec(&self, token: JobToken) -> u64 {
        self.download_speed_bytes_per_sec_at(token, Instant::now())
    }

    /// Aggregate live download rate across every active file (oracle
    /// `CDownloadQueue::GetDatarate`). Sums the per-file rates so the REST stats
    /// `downloadSpeedKiBps` reflects the whole download queue, not one transfer.
    pub fn aggregate_download_speed_bytes_per_sec(&self) -> u64 {
        self.aggregate_download_speed_bytes_per_sec_at(Instant::now())
    }

    pub(crate) fn aggregate_download_speed_bytes_per_sec_at(&self, now: Instant) -> u64 {
        let Ok(activity) = self.download_activity.lock() else {
            return 0;
        };
        activity
            .iter()
            .filter(|(_, entry)| {
                now.saturating_duration_since(entry.last_seen_at) <= DOWNLOAD_ACTIVITY_STALE_AFTER
            })
            .map(|(_, entry)| entry.window.rate_bytes_per_sec(now))
            .fold(0u64, |acc, rate| acc.saturating_add(rate))
    }

    /// Total payload bytes received since the runtime started
    /// (`sessionDownloadedBytes`, oracle `theStats.sessionReceivedBytes`).
    pub fn session_downloaded_bytes(&self) -> u64 {
        self.session_downloaded_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Total payload bytes sent since the runtime started
    /// (`sessionUploadedBytes`, oracle `theStats.sessionSentBytes`).
    pub fn session_uploaded_bytes(&self) -> u64 {
        self.session_uploaded_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record session-wide sent-payload bytes (oracle `theStats.sessionSentBytes`).
    pub(crate) fn note_session_uploaded_bytes(&self, byte_count: u64) {
        if byte_count == 0 {
            return;
        }
        self.session_uploaded_bytes
            .fetch_add(byte_count, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn download_speed_bytes_per_sec_at(&self, token: JobToken, now: Instant) -> u64 {
        let Ok(activity) = self.download_activity.lock() else {
            return 0;
        };
        let Some(entry) = activity.get(&token) else {
            return 0;
        };
        if now.saturating_duration_since(entry.last_seen_at) > DOWNLOAD_ACTIVITY_STALE_AFTER {
            return 0;
        }
        entry.window.rate_bytes_per_sec(now)
    }
}

fn is_activity_stale(last_seen_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_seen_at) > DOWNLOAD_ACTIVITY_STALE_AFTER
}

fn is_protocol_stale(last_seen_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_seen_at) > DOWNLOAD_SOURCE_PROTOCOL_STALE_AFTER
}

/// Drop per-source entries beyond the protocol-knowledge window. Activity views
/// independently hide entries after 30 seconds, while this longer bound keeps
/// file status available for the next stock-cadence UDP reask.
fn evict_stale_sources(peers: &mut HashMap<DownloadRouteSource, Ed2kSourceActivity>, now: Instant) {
    peers.retain(|_, peer| !is_protocol_stale(peer.last_seen_at, now));
}

fn is_transferring(peer: &Ed2kSourceActivity, now: Instant) -> bool {
    peer.last_payload_at
        .is_some_and(|at| now.saturating_duration_since(at) <= SOURCE_TRANSFERRING_AFTER)
}

fn source_speed_bytes_per_sec(peer: &Ed2kSourceActivity, now: Instant) -> u64 {
    if !is_transferring(peer, now) {
        return 0;
    }
    peer.window.rate_bytes_per_sec(now)
}
