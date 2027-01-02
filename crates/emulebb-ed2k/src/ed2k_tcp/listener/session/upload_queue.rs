use std::net::SocketAddr;

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::{
    ed2k_tcp::{
        ED2K_CONNECTION_IDLE_TIMEOUT, ED2K_UPLOAD_QUEUE_POLL_INTERVAL,
        ED2K_WAITING_CONNECTION_IDLE_TIMEOUT, Ed2kTransport,
    },
    ed2k_transfer::{
        Ed2kTransferRuntime, Ed2kUploadPeerIdentity, Ed2kUploadRangeAdmission,
        Ed2kUploadSessionHandle, Ed2kUploadSessionStatus, Ed2kUploadTcpAsk, Ed2kUploadWorkGuard,
        Ed2kVerifiedRangeReader, diag_sched,
    },
};

use super::super::super::codec::{
    encode_accept_upload_req, encode_out_of_part_reqs, encode_queue_ranking,
};
use super::shared_file::RequesterFileState;

pub(in crate::ed2k_tcp) enum ListenerQueuePoll {
    Continue,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ed2k_tcp) enum ListenerQueueDecision {
    Granted,
    Waiting,
    Stale,
}

#[derive(Debug, PartialEq, Eq)]
enum PendingWait {
    Attached(u64),
    Detached(uuid::Uuid),
}

struct PendingTcpUploadAsk {
    file_hash: Ed2kHash,
    user_hash: [u8; 16],
    owner: PendingWait,
    requested_at: std::time::Instant,
    requested_at_s: i64,
}

pub(in crate::ed2k_tcp) struct ListenerUploadQueue {
    session: Option<Ed2kUploadSessionHandle>,
    file_hash: Option<Ed2kHash>,
    pending_tcp_ask: Option<PendingTcpUploadAsk>,
    pub(in crate::ed2k_tcp) requester_file_state: Option<RequesterFileState>,
    granted_sent: bool,
    // Sticky: this peer was granted a slot at some point in this connection (never
    // cleared while `granted_sent` toggles per grant/demote). Distinguishes a
    // was-granted peer from a never-granted one for the close-reason funnel, since
    // `granted_sent` is now reset on a demote-back-to-queue.
    ever_granted: bool,
    // Stable peer identity for the `sched` diag_event_v2 emits, captured from the
    // advertised upload peer identity (so slot events align with the upload-queue
    // session key, not the ephemeral socket source port).
    diag_peer: Option<String>,
    diag_peer_hash: Option<[u8; 16]>,
    // Whether the peer bound to the current session was BANNED at admission
    // (mirrors the queue session key's `banned` flag). A banned client's slot
    // recycle must NOT get the OP_OUTOFPARTREQS courtesy packet (oracle
    // bRequeue=false, CheckForTimeOver, UploadQueue.cpp:2320-2321; requeue guard
    // in Process, UploadQueue.cpp:883-884).
    peer_banned: bool,
    // Whether the peer speaks the eMule extended protocol (mule hello with
    // CT_EMULEVERSION, or OP_EMULEINFO). OP_QUEUERANKING is ONLY sent to such
    // peers: the oracle's SendRankingInfo early-returns for everyone else
    // (`!ExtProtocolAvailable()`, UploadClient.cpp:962-963) and this oracle
    // never sends the legacy edonkey OP_QUEUERANK, so a plain-eDonkey waiter
    // hears nothing. Refreshed on every ask because OP_EMULEINFO may upgrade
    // the peer to eMule after admission.
    peer_ext_protocol: bool,
    verified_reader: Option<(Ed2kHash, Ed2kVerifiedRangeReader)>,
    // Per-connection ledger of requested upload blocks (fileHash, start, end,
    // count, first-seen) for MFC repeat_block_request parity. Bounded and pruned
    // to the observation window; a peer requests few distinct blocks at a time.
    block_request_ledger: Vec<([u8; 16], u64, u64, u32, std::time::Instant)>,
    // Most-specific pending close reason for the `upload_slot_closed` funnel diag,
    // set at the cancel/end/recycle/reject decision points; a plain disconnect
    // leaves it `None` and reports `peer_disconnected`. Pointer-sized, no alloc.
    close_reason: Option<&'static str>,
}

impl ListenerUploadQueue {
    pub(in crate::ed2k_tcp) const fn new() -> Self {
        Self {
            session: None,
            file_hash: None,
            pending_tcp_ask: None,
            requester_file_state: None,
            granted_sent: false,
            ever_granted: false,
            diag_peer: None,
            diag_peer_hash: None,
            peer_banned: false,
            peer_ext_protocol: false,
            verified_reader: None,
            block_request_ledger: Vec::new(),
            close_reason: None,
        }
    }

    pub(in crate::ed2k_tcp) const fn has_active_grant(&self) -> bool {
        self.granted_sent && self.session.is_some()
    }

    pub(in crate::ed2k_tcp) const fn is_attached(&self) -> bool {
        self.session.is_some()
    }

    pub(in crate::ed2k_tcp) async fn sync_requester_file_state(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        new_session: bool,
    ) {
        if let (Some(handle), Some(state)) = (&self.session, &mut self.requester_file_state)
            && self.file_hash == Some(state.file_hash)
            && (new_session || state.pending_observation)
        {
            transfer_runtime
                .observe_tcp_requester_file_state(
                    handle,
                    state.part_status.as_deref(),
                    state.complete_source_count,
                    state.observation.clone(),
                )
                .await;
            state.pending_observation = false;
        }
    }

    /// Record the most-specific reason for the next slot release, for the
    /// `upload_slot_closed` funnel diagnostic. Cheap `&'static str` assignment;
    /// the emit it feeds is compile-gated behind `packet-diagnostics`.
    pub(in crate::ed2k_tcp) fn note_close_reason(&mut self, reason: &'static str) {
        self.close_reason = Some(reason);
    }

    /// Records one requested upload block and returns the repeat count when this
    /// exact `(file, block range)` was already requested on this connection within
    /// the `REPEAT_BLOCK_WINDOW_SECS` window (MFC repeat_block_request parity). The
    /// block is still served; this only surfaces the behavior for diagnostics. The
    /// ledger is pruned to the window and capped so a peer requesting many distinct
    /// blocks cannot grow it without bound.
    pub(in crate::ed2k_tcp) fn note_block_request(
        &mut self,
        file_hash: &Ed2kHash,
        start: u64,
        end: u64,
    ) -> Option<u32> {
        use crate::ed2k_transfer::diag_bad_peer::REPEAT_BLOCK_WINDOW_SECS;
        const MAX_LEDGER_ENTRIES: usize = 512;
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(REPEAT_BLOCK_WINDOW_SECS);
        self.block_request_ledger
            .retain(|(_, _, _, _, first)| now.duration_since(*first) < window);
        let hash = file_hash.0;
        if let Some(entry) = self
            .block_request_ledger
            .iter_mut()
            .find(|(h, s, e, _, _)| *h == hash && *s == start && *e == end)
        {
            entry.3 = entry.3.saturating_add(1);
            return Some(entry.3);
        }
        if self.block_request_ledger.len() >= MAX_LEDGER_ENTRIES {
            self.block_request_ledger.remove(0);
        }
        self.block_request_ledger.push((hash, start, end, 1, now));
        None
    }

    /// Capture the advertised peer identity for the `sched` diag emits, the
    /// banned-recycle packet suppression and the rank-packet family gate.
    fn record_diag_peer(&mut self, peer_identity: &Ed2kUploadPeerIdentity) {
        self.diag_peer = Some(diag_sched::peer_label(
            peer_identity.ip,
            peer_identity.tcp_port,
        ));
        self.diag_peer_hash = peer_identity.user_hash;
        self.peer_banned = peer_identity.banned;
        self.peer_ext_protocol = peer_identity.is_emule_client;
    }

    pub(in crate::ed2k_tcp) async fn refresh_peer_state(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer_identity: &Ed2kUploadPeerIdentity,
    ) -> Option<Ed2kUploadSessionStatus> {
        let handle = self.session.as_mut()?;
        let status = transfer_runtime
            .refresh_upload_session_peer(handle, peer_identity.clone())
            .await;
        self.finish_peer_refresh(peer_identity, status);
        Some(status)
    }

    fn finish_peer_refresh(
        &mut self,
        peer_identity: &Ed2kUploadPeerIdentity,
        status: Ed2kUploadSessionStatus,
    ) {
        self.record_diag_peer(peer_identity);
        if !matches!(status, Ed2kUploadSessionStatus::Waiting { .. })
            || self
                .pending_tcp_ask
                .as_ref()
                .is_some_and(|pending| Some(pending.user_hash) != peer_identity.user_hash)
        {
            self.pending_tcp_ask = None;
        }
        if matches!(
            status,
            Ed2kUploadSessionStatus::Rejected | Ed2kUploadSessionStatus::Stale
        ) {
            self.session = None;
            self.file_hash = None;
            self.verified_reader = None;
        }
    }

    /// END can refer to either transfer on a duplex socket. A detached ask
    /// has no slot to release, but it must stop waiting for a signature.
    pub(in crate::ed2k_tcp) fn observe_end_of_download(&mut self, ended: Option<Ed2kHash>) -> bool {
        if self
            .pending_tcp_ask
            .as_ref()
            .is_some_and(|pending| Some(pending.file_hash) == ended)
        {
            self.clear_pending_tcp_ask();
        }
        self.slot_file_hash() == ended
    }

    pub(in crate::ed2k_tcp) fn clear_pending_tcp_ask(&mut self) {
        self.pending_tcp_ask = None;
    }

    /// Only an ask held by this transport can use the first verified verdict.
    /// A live waiter already received its rank. A detached waiter has received
    /// nothing and needs one reply if the same row is still available.
    pub(in crate::ed2k_tcp) async fn complete_pending_tcp_ask(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        mut peer_identity: Ed2kUploadPeerIdentity,
        verified_peer: Option<([u8; 16], &[u8])>,
        identity_changed: bool,
    ) -> Option<Vec<u8>> {
        if let Some((user_hash, public_key)) = verified_peer
            && let Some(pending) = self.pending_tcp_ask.take()
            && peer_identity.user_hash == Some(pending.user_hash)
            && user_hash == pending.user_hash
        {
            peer_identity.ident_verified = true;
            let mut ask = Ed2kUploadTcpAsk {
                requested_at: pending.requested_at,
                requested_at_s: pending.requested_at_s,
                verified_public_key: Some(public_key.to_vec()),
                expected_wait: None,
            };
            match pending.owner {
                PendingWait::Attached(connection) => {
                    if let Some(handle) = self.session.as_mut()
                        && connection == handle.connection_id()
                        && self.file_hash == Some(pending.file_hash)
                    {
                        let status = transfer_runtime
                            .refresh_tcp_upload_session_peer(handle, peer_identity.clone(), ask)
                            .await;
                        self.finish_peer_refresh(&peer_identity, status);
                        return None;
                    }
                }
                PendingWait::Detached(id) if self.session.is_none() && self.file_hash.is_none() => {
                    ask.expected_wait = Some(id);
                    let status = self
                        .admit_tcp_ask(transfer_runtime, peer_identity, &pending.file_hash, ask)
                        .await;
                    return match status {
                        Ed2kUploadSessionStatus::Waiting { rank } => self.rank_packet(rank),
                        _ => None,
                    };
                }
                PendingWait::Detached(_) => {}
            }
        }
        if identity_changed {
            self.refresh_peer_state(transfer_runtime, &peer_identity)
                .await;
        }
        None
    }

    /// Whether a slot demotion/recycle owes the peer the OP_OUTOFPARTREQS
    /// courtesy packet: only a peer that actually saw OP_ACCEPTUPLOADREQ, and
    /// never a BANNED one (oracle bRequeue=false for `IsBanned()`,
    /// UploadQueue.cpp:2320-2321 -> the Process requeue guard skips
    /// SendOutOfPartReqsAndAddToWaitingQueue, UploadQueue.cpp:883-884; the
    /// banned client's queue entry is dropped, not re-added).
    const fn should_send_out_of_part_reqs(&self) -> bool {
        self.granted_sent && !self.peer_banned
    }

    /// Emit `upload_slot_opened` once per grant transition (peer + file known).
    fn emit_slot_opened(&self) {
        if let (Some(peer), Some(file_hash)) = (self.diag_peer.as_deref(), self.file_hash.as_ref())
        {
            diag_sched::upload_slot_opened(peer, self.diag_peer_hash, &file_hash.to_string());
        }
    }

    /// Emit `queue_rank` for a genuine waiting rank sent on the wire.
    fn emit_queue_rank(&self, rank: u16) {
        if let (Some(peer), Some(file_hash)) = (self.diag_peer.as_deref(), self.file_hash.as_ref())
        {
            diag_sched::queue_rank(peer, self.diag_peer_hash, &file_hash.to_string(), rank);
        }
    }

    /// Emit `upload_slot_closed` (with its funnel `reason`) when a peer that is
    /// currently holding an active upload slot is released. Only an active-slot exit
    /// emits here, mirroring MFC (where `upload_slot_closed` fires from
    /// `RemoveFromUploadQueue`, i.e. active-list exits only): a peer already demoted
    /// back to the queue got its `slot_recycled` close at the recycle in the runtime
    /// queue, and a pure waiter's exit emits no close. The emission is compile-gated
    /// behind `packet-diagnostics`.
    fn emit_slot_closed(&self, reason: &str) {
        if !self.granted_sent {
            return;
        }
        if let (Some(peer), Some(file_hash)) = (self.diag_peer.as_deref(), self.file_hash.as_ref())
        {
            diag_sched::upload_slot_closed(
                peer,
                self.diag_peer_hash,
                &file_hash.to_string(),
                reason,
            );
        }
    }

    pub(in crate::ed2k_tcp) fn read_timeout(&self) -> std::time::Duration {
        if self.session.is_some() {
            ED2K_UPLOAD_QUEUE_POLL_INTERVAL
        } else {
            ED2K_CONNECTION_IDLE_TIMEOUT
        }
    }

    pub(in crate::ed2k_tcp) async fn begin_work(
        &self,
        transfer_runtime: &Ed2kTransferRuntime,
    ) -> Option<Ed2kUploadWorkGuard> {
        transfer_runtime
            .begin_upload_work(self.session.as_ref()?)
            .await
    }

    pub(in crate::ed2k_tcp) async fn poll_on_timeout(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
        peer_idle_for: std::time::Duration,
    ) -> Result<ListenerQueuePoll> {
        let Some(upload_session_handle) = self.session.as_ref() else {
            return Ok(ListenerQueuePoll::Close);
        };
        match transfer_runtime
            .poll_upload_session(upload_session_handle, false)
            .await
        {
            Ed2kUploadSessionStatus::Granted => {
                self.send_accept_if_needed(transport, peer_addr).await?;
                Ok(ListenerQueuePoll::Continue)
            }
            Ed2kUploadSessionStatus::Waiting { rank } => {
                // A slot we had granted was demoted back to the waiting queue (idle
                // recycle or session-cap rotation): tell the downloader to go OnQueue
                // with OP_OUTOFPARTREQS once, mirroring MFC
                // SendOutOfPartReqsAndAddToWaitingQueue, then keep the connection
                // rather than closing and shedding the peer. A BANNED peer gets no
                // packet (oracle bRequeue=false). `granted_sent` is cleared so a later
                // re-grant re-sends OP_ACCEPTUPLOADREQ; `ever_granted` stays set for
                // the funnel.
                if self.granted_sent {
                    if self.should_send_out_of_part_reqs() {
                        let packet = encode_out_of_part_reqs();
                        transport
                            .write_all_diagnostic(
                                "listener",
                                peer_addr,
                                "out_of_part_reqs",
                                &packet,
                            )
                            .await?;
                        if let (Some(peer), Some(file_hash)) =
                            (self.diag_peer.as_deref(), self.file_hash.as_ref())
                        {
                            diag_sched::out_of_part_reqs(
                                peer,
                                self.diag_peer_hash,
                                &file_hash.to_string(),
                            );
                        }
                        // REG-2: the recycle demote sends OP_QUEUERANKING right after
                        // OP_OUTOFPARTREQS (master SendOutOfPartReqsAndAddToWaitingQueue
                        // -> AddClientToQueue(this, true) -> SendRankingInfo(),
                        // UploadQueue.cpp:883-885,1980-1986). `rank_packet` gates it on
                        // the eMule extended protocol exactly like every other rank send
                        // (round-17 339764d): a plain-eDonkey waiter's SendRankingInfo
                        // early-returns (`!ExtProtocolAvailable()`), so it gets the
                        // OUTOFPARTREQS but no rank. A banned peer reaches neither send:
                        // `should_send_out_of_part_reqs` already excludes it (oracle
                        // bRequeue=false).
                        if let Some(rank_packet) = self.rank_packet(rank) {
                            transport
                                .write_all_diagnostic(
                                    "listener",
                                    peer_addr,
                                    "queue_ranking",
                                    &rank_packet,
                                )
                                .await?;
                        }
                    }
                    self.granted_sent = false;
                }
                // No further unsolicited rank refresh: outside the demote transition
                // above, the oracle sends OP_QUEUERANK / OP_QUEUERANKING only in
                // response to a re-ask (SendRankingInfo call sites,
                // UploadQueue.cpp:1866,1963,1986), never on a plain timer for a peer
                // that was already waiting. An idle waiting connection is closed like
                // the oracle's socket timeout (CClientReqSocket::CheckTimeOut); the
                // queue entry survives the close and is dialed back on a slot grant.
                if peer_idle_for >= ED2K_WAITING_CONNECTION_IDLE_TIMEOUT {
                    self.note_close_reason("waiting_socket_idle");
                    return Ok(ListenerQueuePoll::Close);
                }
                Ok(ListenerQueuePoll::Continue)
            }
            status @ (Ed2kUploadSessionStatus::Stale | Ed2kUploadSessionStatus::Rejected) => {
                // A genuinely-gone session (a demoted waiter past waiting_timeout, or
                // a lost connection). `ever_granted` — not `granted_sent`, which is
                // cleared on demote — is the was-granted vs never-granted distinction.
                self.close_reason = Some(if self.ever_granted {
                    "slot_recycled"
                } else {
                    "rejected_never_granted"
                });
                // WHY: if this peer was actively granted an upload slot and the queue
                // is now recycling it (Stale), tell the downloader to go back to
                // OnQueue with OP_OUTOFPARTREQS before the socket closes -- mirroring
                // MFC CUpDownClient::SendOutOfPartReqsAndAddToWaitingQueue. Without it
                // the downloader is dropped silently and reconnects immediately (churn)
                // instead of re-queueing with the stock out-of-part-reqs cooldown. A
                // never-granted (Rejected) peer gets nothing, matching the master --
                // and so does a BANNED peer, whose recycle is dropped without the
                // packet (oracle bRequeue=false, UploadQueue.cpp:2320-2321).
                if matches!(status, Ed2kUploadSessionStatus::Stale)
                    && self.should_send_out_of_part_reqs()
                {
                    let packet = encode_out_of_part_reqs();
                    let _ = transport
                        .write_all_diagnostic("listener", peer_addr, "out_of_part_reqs", &packet)
                        .await;
                    if let (Some(peer), Some(file_hash)) =
                        (self.diag_peer.as_deref(), self.file_hash.as_ref())
                    {
                        diag_sched::out_of_part_reqs(
                            peer,
                            self.diag_peer_hash,
                            &file_hash.to_string(),
                        );
                    }
                }
                Ok(ListenerQueuePoll::Close)
            }
        }
    }

    /// Answer one OP_STARTUPLOADREQ for a served file. Returns the packet to
    /// put on the wire, or `None` where the oracle is silent: a rejected
    /// admission (AddClientToQueue early returns, UploadQueue.cpp:1854,
    /// 1905-1915, 1939-1941 — no packet) and a waiting rank toward a
    /// non-eMule peer (SendRankingInfo `!ExtProtocolAvailable()` early return,
    /// UploadClient.cpp:962-963).
    pub(in crate::ed2k_tcp) async fn start_upload_reply(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        mut peer_identity: Ed2kUploadPeerIdentity,
        requested: &Ed2kHash,
        verified_peer: Option<([u8; 16], &[u8])>,
    ) -> Option<Vec<u8>> {
        self.pending_tcp_ask = None;
        let verified_key = verified_peer
            .filter(|(hash, _)| peer_identity.user_hash == Some(*hash))
            .map(|(_, key)| key.to_vec());
        if verified_key.is_some() {
            peer_identity.ident_verified = true;
        }
        let ask = Ed2kUploadTcpAsk::new(verified_key);
        let requested_at = ask.requested_at;
        let requested_at_s = ask.requested_at_s;
        let unverified_hash = if ask.verified_public_key.is_none() {
            peer_identity.user_hash.filter(|hash| *hash != [0; 16])
        } else {
            None
        };
        // OP_EMULEINFO may upgrade the peer to eMule after admission; refresh
        // the rank-packet family gate on every ask.
        self.peer_ext_protocol = peer_identity.is_emule_client;
        let status = if self.file_hash == Some(*requested)
            && let Some(handle) = self.session.as_mut()
        {
            let status = transfer_runtime
                .refresh_tcp_upload_session_peer(handle, peer_identity.clone(), ask.clone())
                .await;
            self.finish_peer_refresh(&peer_identity, status);
            status
        } else {
            Ed2kUploadSessionStatus::Stale
        };
        let status = if status == Ed2kUploadSessionStatus::Stale {
            self.admit_tcp_ask(transfer_runtime, peer_identity.clone(), requested, ask)
                .await
        } else {
            status
        };
        match status {
            Ed2kUploadSessionStatus::Granted => {
                self.mark_granted_sent();
                Some(encode_accept_upload_req())
            }
            Ed2kUploadSessionStatus::Waiting { rank } => {
                if let (Some(user_hash), Some(handle)) = (unverified_hash, self.session.as_ref()) {
                    self.pending_tcp_ask = Some(PendingTcpUploadAsk {
                        file_hash: *requested,
                        user_hash,
                        owner: PendingWait::Attached(handle.connection_id()),
                        requested_at,
                        requested_at_s,
                    });
                }
                self.mark_waiting();
                self.rank_packet(rank)
            }
            // Admission refused (master AddClientToQueue returned without
            // queuing): the oracle sends NOTHING on this TCP path
            // (UploadQueue.cpp:1854, 1905-1915, 1939-1941), so stay silent and
            // only record the rejection locally.
            Ed2kUploadSessionStatus::Rejected => {
                self.mark_waiting();
                if self.session.is_none()
                    && self.file_hash.is_none()
                    && let Some(user_hash) = unverified_hash
                    && let Some(id) = transfer_runtime
                        .detached_upload_wait(user_hash, requested, requested_at)
                        .await
                {
                    self.pending_tcp_ask = Some(PendingTcpUploadAsk {
                        file_hash: *requested,
                        user_hash,
                        owner: PendingWait::Detached(id),
                        requested_at,
                        requested_at_s,
                    });
                    return None;
                }
                // Keyed on the REQUESTED file: a rejected candidate never
                // updates `self.file_hash` (no session is retained for it).
                if let Some(peer) = self.diag_peer.as_deref() {
                    diag_sched::upload_admission_rejected(
                        peer,
                        self.diag_peer_hash,
                        &requested.to_string(),
                    );
                }
                None
            }
            // begin_session never reports Stale; a raced poll stays silent
            // like the oracle's untracked-client refusal.
            Ed2kUploadSessionStatus::Stale => {
                self.mark_waiting();
                None
            }
        }
    }

    /// Run one fresh queue admission for this connection (oracle
    /// `AddClientToQueue`). A rejected candidate was never enqueued, so no
    /// dangling session handle is retained for it.
    async fn admit_tcp_ask(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer_identity: Ed2kUploadPeerIdentity,
        requested: &Ed2kHash,
        ask: Ed2kUploadTcpAsk,
    ) -> Ed2kUploadSessionStatus {
        self.record_diag_peer(&peer_identity);
        let connection_id = self
            .session
            .as_ref()
            .map(Ed2kUploadSessionHandle::connection_id);
        let (session_handle, status) = transfer_runtime
            .begin_tcp_upload_session(peer_identity, requested, connection_id, ask)
            .await;
        if status != Ed2kUploadSessionStatus::Rejected {
            self.session = Some(session_handle);
            self.file_hash = Some(*requested);
            self.verified_reader = None;
            self.sync_requester_file_state(transfer_runtime, true).await;
        }
        status
    }

    /// Family-gated waiting-rank packet: OP_QUEUERANKING (emule prot) for an
    /// eMule extended-protocol peer, NOTHING for a plain-eDonkey peer — the
    /// oracle's SendRankingInfo early-returns for `!ExtProtocolAvailable()`
    /// (UploadClient.cpp:962-963) and never sends the legacy edonkey
    /// OP_QUEUERANK variant.
    fn rank_packet(&self, rank: u16) -> Option<Vec<u8>> {
        if self.peer_ext_protocol {
            self.emit_queue_rank(rank);
            Some(encode_queue_ranking(rank))
        } else {
            if let (Some(peer), Some(file_hash)) =
                (self.diag_peer.as_deref(), self.file_hash.as_ref())
            {
                diag_sched::queue_rank_suppressed(
                    peer,
                    self.diag_peer_hash,
                    &file_hash.to_string(),
                    rank,
                );
            }
            None
        }
    }

    /// Attach an already-atomic upload grant to this connection and push
    /// OP_ACCEPTUPLOADREQ (oracle `ConnectionEstablished`,
    /// BaseClient.cpp:1634-1641). This covers both a HighID promote-dial and an
    /// inbound LowID callback claim. Returns `false` when the grant went stale
    /// before attachment; the caller closes the connection.
    pub(in crate::ed2k_tcp) async fn attach_granted_session(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer_identity: &Ed2kUploadPeerIdentity,
        mut handle: Ed2kUploadSessionHandle,
        file_hash: Ed2kHash,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
    ) -> Result<bool> {
        if transfer_runtime.poll_upload_session(&handle, true).await
            != Ed2kUploadSessionStatus::Granted
        {
            return Ok(false);
        }
        if transfer_runtime
            .refresh_upload_session_peer(&mut handle, peer_identity.clone())
            .await
            != Ed2kUploadSessionStatus::Granted
        {
            return Ok(false);
        }
        self.record_diag_peer(peer_identity);
        self.session = Some(handle);
        self.file_hash = Some(file_hash);
        self.verified_reader = None;
        self.sync_requester_file_state(transfer_runtime, false)
            .await;
        self.send_accept_if_needed(transport, peer_addr).await?;
        Ok(true)
    }

    pub(in crate::ed2k_tcp) async fn ensure_session_for_parts(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer_identity: Ed2kUploadPeerIdentity,
        requested: &Ed2kHash,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
    ) -> Result<ListenerQueueDecision> {
        // OP_EMULEINFO may upgrade the peer to eMule after admission; refresh
        // the rank-packet family gate on every ask.
        self.peer_ext_protocol = peer_identity.is_emule_client;
        if self.file_hash.as_ref() == Some(requested) {
            // WHY: queued peers remember the requested file before they own a slot; a later
            // OP_REQUESTPARTS must re-check the global queue state instead of bypassing limits.
            let status = self
                .refresh_peer_state(transfer_runtime, &peer_identity)
                .await
                .unwrap_or(Ed2kUploadSessionStatus::Stale);
            return self.send_status(transport, peer_addr, status).await;
        }
        self.record_diag_peer(&peer_identity);
        let admission = match self.session.as_ref() {
            Some(handle) => {
                transfer_runtime
                    .begin_upload_session_on_connection(
                        peer_identity,
                        requested,
                        handle.connection_id(),
                    )
                    .await
            }
            None => {
                transfer_runtime
                    .begin_upload_session(peer_identity, requested)
                    .await
            }
        };
        let (session_handle, status) = admission;
        // A rejected candidate was never enqueued; do not retain a dangling
        // session handle for it.
        if status != Ed2kUploadSessionStatus::Rejected {
            self.session = Some(session_handle);
            self.file_hash = Some(*requested);
            self.granted_sent = false;
            self.verified_reader = None;
            self.sync_requester_file_state(transfer_runtime, true).await;
        }
        self.send_status(transport, peer_addr, status).await
    }

    pub(in crate::ed2k_tcp) async fn take_verified_reader(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        requested: &Ed2kHash,
    ) -> Result<
        Option<(
            crate::ed2k_transfer::Ed2kSharedEntry,
            Ed2kVerifiedRangeReader,
        )>,
    > {
        let cached = self
            .verified_reader
            .take()
            .filter(|(hash, _)| hash == requested)
            .map(|(_, reader)| reader);
        transfer_runtime
            .admit_upload_reader(requested, cached)
            .await
    }

    pub(in crate::ed2k_tcp) fn store_verified_reader(
        &mut self,
        requested: &Ed2kHash,
        reader: Ed2kVerifiedRangeReader,
    ) {
        if self.file_hash.as_ref() == Some(requested) && self.session.is_some() {
            self.verified_reader = Some((*requested, reader));
        }
    }

    pub(in crate::ed2k_tcp) async fn note_request_parts(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
    ) -> Result<ListenerQueueDecision> {
        let Some(upload_session_handle) = self.session.as_ref() else {
            return Ok(ListenerQueueDecision::Waiting);
        };
        let status = transfer_runtime
            .note_upload_request_parts(upload_session_handle)
            .await;
        self.send_status(transport, peer_addr, status).await
    }

    /// RUST-PAR-021 GAP4: forward a valid queued block request from a WAITING peer
    /// so its retry/slow/no-request upload cooldown is cleared once per window
    /// (oracle AddReqBlock -> ClearUploadRetryCooldown, UploadClient.cpp:613-627).
    /// Returns whether a cooldown was cleared.
    pub(in crate::ed2k_tcp) async fn note_queued_block_request(
        &self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer: &Ed2kUploadPeerIdentity,
    ) -> bool {
        transfer_runtime
            .note_queued_upload_block_request(peer)
            .await
    }

    pub(in crate::ed2k_tcp) async fn note_range_request(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        start: u64,
        end: u64,
    ) -> (ListenerQueueDecision, Ed2kUploadRangeAdmission) {
        let Some(upload_session_handle) = self.session.as_ref() else {
            return (
                ListenerQueueDecision::Waiting,
                Ed2kUploadRangeAdmission::Accepted,
            );
        };
        let (status, admission) = transfer_runtime
            .note_upload_range_request(upload_session_handle, start, end)
            .await;
        (Self::decision_from_status(status), admission)
    }

    pub(in crate::ed2k_tcp) async fn note_range_served(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        start: u64,
        end: u64,
    ) -> ListenerQueueDecision {
        let Some(upload_session_handle) = self.session.as_ref() else {
            return ListenerQueueDecision::Waiting;
        };
        let status = transfer_runtime
            .note_upload_range_served(upload_session_handle, start, end)
            .await;
        Self::decision_from_status(status)
    }

    pub(in crate::ed2k_tcp) async fn note_payload_sent(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        byte_count: u64,
    ) -> ListenerQueueDecision {
        let Some(upload_session_handle) = self.session.as_ref() else {
            return ListenerQueueDecision::Stale;
        };
        Self::decision_from_status(
            transfer_runtime
                .note_upload_payload_sent(upload_session_handle, byte_count)
                .await,
        )
    }

    /// The file this connection currently holds an upload slot/waiting entry
    /// for, if any. Unlike the session's `requested_file_hash` (overwritten by
    /// every file-touching handler), this tracks the file the granted slot is
    /// keyed on, so `OP_END_OF_DOWNLOAD` releases only when the peer signals end
    /// for the file it actually holds.
    pub(in crate::ed2k_tcp) const fn slot_file_hash(&self) -> Option<Ed2kHash> {
        if self.session.is_some() {
            self.file_hash
        } else {
            None
        }
    }

    pub(in crate::ed2k_tcp) async fn release(&mut self, transfer_runtime: &Ed2kTransferRuntime) {
        self.end_session(transfer_runtime, false).await;
    }

    pub(in crate::ed2k_tcp) async fn retire_locally(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
    ) {
        self.end_session(transfer_runtime, true).await;
    }

    async fn end_session(&mut self, transfer_runtime: &Ed2kTransferRuntime, local: bool) {
        if let Some(upload_session_handle) = self.session.as_ref() {
            let reason = if local {
                transfer_runtime
                    .retire_local_upload_session(upload_session_handle)
                    .await;
                "local_retirement"
            } else {
                transfer_runtime
                    .release_upload_session(upload_session_handle)
                    .await;
                self.close_reason.unwrap_or("peer_disconnected")
            };
            self.emit_slot_closed(reason);
        }
        self.session = None;
        self.file_hash = None;
        self.pending_tcp_ask = None;
        self.granted_sent = false;
        self.close_reason = None;
        self.diag_peer = None;
        self.diag_peer_hash = None;
        self.peer_banned = false;
        self.peer_ext_protocol = false;
        self.verified_reader = None;
    }

    async fn send_status(
        &mut self,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
        status: Ed2kUploadSessionStatus,
    ) -> Result<ListenerQueueDecision> {
        match status {
            Ed2kUploadSessionStatus::Granted => {
                self.send_accept_if_needed(transport, peer_addr).await?;
                Ok(ListenerQueueDecision::Granted)
            }
            Ed2kUploadSessionStatus::Waiting { rank } => {
                self.send_queue_rank(transport, peer_addr, rank).await?;
                Ok(ListenerQueueDecision::Waiting)
            }
            Ed2kUploadSessionStatus::Stale | Ed2kUploadSessionStatus::Rejected => {
                Ok(ListenerQueueDecision::Stale)
            }
        }
    }

    const fn decision_from_status(status: Ed2kUploadSessionStatus) -> ListenerQueueDecision {
        match status {
            Ed2kUploadSessionStatus::Granted => ListenerQueueDecision::Granted,
            Ed2kUploadSessionStatus::Waiting { .. } => ListenerQueueDecision::Waiting,
            Ed2kUploadSessionStatus::Stale | Ed2kUploadSessionStatus::Rejected => {
                ListenerQueueDecision::Stale
            }
        }
    }

    async fn send_accept_if_needed(
        &mut self,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        if self.granted_sent {
            return Ok(());
        }
        let reply = encode_accept_upload_req();
        transport
            .write_all_diagnostic("listener", peer_addr, "accept_upload", &reply)
            .await
            .with_context(|| format!("failed to send OP_ACCEPTUPLOADREQ to {peer_addr}"))?;
        self.mark_granted_sent();
        Ok(())
    }

    /// Send one queue rank in reply to a re-ask; rank is NEVER pushed on a
    /// timer (oracle SendRankingInfo fires only from the re-ask paths,
    /// UploadQueue.cpp:1866,1963,1986) and ONLY to an eMule extended-protocol
    /// peer (`!ExtProtocolAvailable()` early return, UploadClient.cpp:962-963;
    /// a plain-eDonkey waiter hears nothing).
    async fn send_queue_rank(
        &mut self,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
        rank: u16,
    ) -> Result<()> {
        self.granted_sent = false;
        let Some(reply) = self.rank_packet(rank) else {
            return Ok(());
        };
        transport
            .write_all_diagnostic("listener", peer_addr, "queue_ranking", &reply)
            .await
            .with_context(|| format!("failed to send OP_QUEUERANKING to {peer_addr}"))?;
        Ok(())
    }

    fn mark_granted_sent(&mut self) {
        self.pending_tcp_ask = None;
        let newly_granted = !self.granted_sent;
        self.granted_sent = true;
        self.ever_granted = true;
        if newly_granted {
            self.emit_slot_opened();
        }
    }

    fn mark_waiting(&mut self) {
        self.granted_sent = false;
    }
}

#[cfg(test)]
mod tests;
