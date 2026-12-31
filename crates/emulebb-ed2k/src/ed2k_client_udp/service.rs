//! Reask service — the integration-logic layer that ties the per-file
//! [`ReaskSourceSet`]s together with a global `(ip,udp_port)` routing index
//! (mirroring eMule's `GetDownloadClientByIP_UDP`: inbound replies correlate by
//! exact endpoint or a unique source at that IPv4 address, since
//! `OP_REASKACK`/`OP_QUEUEFULL`/`OP_FILENOTFOUND` carry no
//! file hash). `docs/design/udp-source-reask.md` §4.2-§4.5.
//!
//! Deliberately **sync and I/O-free**: it parses inbound datagrams and emits the
//! datagrams to send, but the core download runtime performs all socket I/O (via
//! `RpcManager::send_raw_datagram`) and answers inbound reasks (where the
//! upload-queue state lives). This keeps the whole reask decision surface
//! unit-testable without a runtime; the gated core wiring stays thin.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use emulebb_kad_proto::Ed2kHash;

use super::codec::ReaskAckPartStatus;
use super::dispatch::{InboundReaskMessage, InboundReaskParseError, decode_client_udp_frame};
use super::outbound::ReaskSend;
use super::registry::REASK_REPLY_TIMEOUT;
use super::source_set::ReaskSourceSet;
#[cfg(feature = "packet-diagnostics")]
use super::state::ReaskDiagnosticIdentity;
use super::state::{ReaskAction, ReaskReply, ReaskSource};
use crate::reachability::ExternalReachability;

/// What the caller must do after [`ReaskService::handle_inbound_with_control`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReaskInboundOutcome {
    /// The runtime combines the reply with `lease_id` before notifying Core.
    /// A rank renews a direct waiter's deadline. Only an unleased discovery
    /// can request an early TCP retry for a low rank. No UDP reply is owed.
    RoutedReply {
        job_token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        endpoint: (Ipv4Addr, u16),
        /// The source's TCP endpoint — the key core leased it under
        /// ([`ReaskSource::lease_endpoint`]); any `SourceReleased` the caller
        /// emits for this reply must carry this, not the UDP `endpoint`.
        lease_endpoint: (Ipv4Addr, u16),
        lease_id: Option<u64>,
        /// A Kad reply uses the source's hash for activity. Its lease key
        /// is for scheduling only and must never enter an SX response.
        low_id: bool,
        /// The source hash captured before applying the reply. `DropSource`
        /// removes the source from the reask set, so core cannot recover this
        /// identity afterward. Together with `lease_endpoint`, this lets core
        /// resolve the exact candidate instead of guessing by IP.
        source_user_hash: Option<[u8; 16]>,
        /// Present only for `OP_REASKACK`; distinguishes legacy ACKs, complete
        /// sources, and version-4 availability bitmaps without erasing the wire
        /// representation before the runtime applies it.
        ack_part_status: Option<ReaskAckPartStatus>,
        /// Our part-status snapshot from the exact request this reply consumed.
        /// The runtime compares the ACK against this, not mutable current state.
        request_part_status: Option<Vec<bool>>,
        #[cfg(feature = "packet-diagnostics")]
        diagnostic_identity: ReaskDiagnosticIdentity,
        #[cfg(feature = "packet-diagnostics")]
        request_pending_after: bool,
        #[cfg(feature = "packet-diagnostics")]
        remote_queue_full_after: bool,
        #[cfg(feature = "packet-diagnostics")]
        udp_total_after: u32,
        #[cfg(feature = "packet-diagnostics")]
        udp_failed_after: u32,
        #[cfg(feature = "packet-diagnostics")]
        next_reask_scheduled: bool,
        #[cfg(feature = "packet-diagnostics")]
        source_retained_after: bool,
        action: ReaskAction,
    },
    /// An inbound `OP_REASKFILEPING` from a peer queued on us — the caller answers
    /// it via `answer_inbound_reask` + an outbound builder (it holds the
    /// upload-queue state this service intentionally does not).
    AnswerNeeded { body: Vec<u8>, from: SocketAddr },
    /// An inbound `OP_REASKCALLBACKUDP` — a downloader that cannot reach a
    /// firewalled source over client UDP asked us (as the source's Kad buddy) to
    /// relay its reask. The caller verifies the leading buddy-id against the
    /// inbound buddy it serves and relays an `OP_REASKCALLBACKTCP` down the held
    /// buddy socket (mirrors `ClientUDPSocket.cpp` `OP_REASKCALLBACKUDP`). `from`
    /// is the requester's UDP endpoint, written into the relayed frame so the
    /// firewalled source answers it over UDP.
    BuddyRelay {
        callback: super::codec::ReaskCallbackUdp,
        from: SocketAddr,
    },
    /// An inbound `OP_DIRECTCALLBACKREQ` — a peer that cannot reach us over TCP
    /// (we are the firewalled LowID side that advertised direct UDP callback) asks
    /// us to connect out to it. The caller verifies it is actually the firewalled
    /// side it advertised and TCP-connects out to `(from.ip, req.tcp_port)`,
    /// mirroring `ClientUDPSocket.cpp` `OP_DIRECTCALLBACKREQ` ->
    /// `TryToConnectOrDelete`. `from` is the requester's UDP source IP (the TCP
    /// port to connect to is in `req`).
    DirectCallbackReq {
        req: super::codec::DirectCallbackReq,
        from: SocketAddr,
    },
    /// Valid UDP half of `OP_PORTTEST`; the runtime wakes the associated TCP
    /// test connection through [`crate::PortTestRegistry`].
    PortTest { from: SocketAddr },
    /// The datagram was not actionable. The reason remains available to packet
    /// diagnostics instead of collapsing every terminal path into `accepted`.
    Ignored(ReaskIgnoredReason),
}

/// Stable terminal reason for a non-actionable inbound client-UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReaskIgnoredReason {
    NonIpv4,
    CallbackControlReply,
    Parse(InboundReaskParseError),
    UnregisteredEndpoint,
    AmbiguousSourceIp,
    MissingSourceSet,
    UnsolicitedReply,
}

impl ReaskIgnoredReason {
    pub(crate) const fn reason(&self) -> &'static str {
        match self {
            Self::NonIpv4 => "non_ipv4",
            Self::CallbackControlReply => "callback_control_reply",
            Self::Parse(error) => error.reason(),
            Self::UnregisteredEndpoint => "unregistered_endpoint",
            Self::AmbiguousSourceIp => "ambiguous_source_ip",
            Self::MissingSourceSet => "missing_source_set",
            Self::UnsolicitedReply => "unsolicited_reply",
        }
    }
}

/// Per-tick work the caller must perform: datagrams to send, and sources whose
/// reask timed out (for TCP-fallback reasks the caller drives separately).
#[derive(Debug, Default)]
pub(crate) struct ReaskTickOutput {
    /// Reask pings to send via the shared socket, retaining the logical source
    /// endpoint separately from the actual wire destination.
    pub send: Vec<ReaskSend>,
    /// Endpoints whose UDP reask timed out and the resulting action
    /// (`RetryUdp`/`RetryTcp`).
    pub timed_out: Vec<(SocketAddr, ReaskAction)>,
    /// Direct waiters returned to Core, already removed from both indexes.
    pub retry_tcp: Vec<ReaskSource>,
}

/// Transfer-level inputs the tick needs for one file's reask pings.
#[derive(Debug, Clone, Default)]
pub(crate) struct TransferReaskInfo {
    /// Known file geometry for the version-4 part count.
    pub file_size: Option<u64>,
    /// Our part availability for the file (`None` = no partfile / complete).
    pub part_status: Option<Vec<bool>>,
    /// Our reported complete-source count for the file.
    pub complete_source_count: u16,
}

// The first failed UDP window hands a direct waiter back to TCP. Preserve
// its real reply history across that handoff, otherwise repeated losses
// could never reach the stock failure-ratio test. Never keep a lease alive.
const RECENT_DIRECT_ROUTES: usize = 256;

#[derive(Debug)]
struct DirectHistory {
    job: emulebb_metadata::JobToken,
    file: Ed2kHash,
    endpoint: (Ipv4Addr, u16),
    tcp_port: u16,
    user_hash: Option<[u8; 16]>,
    version: u8,
    total: u32,
    failed: u32,
    sample: Instant,
}

impl DirectHistory {
    fn matches(&self, source: &ReaskSource) -> bool {
        self.endpoint == source.endpoint
            && self.tcp_port == source.lease_endpoint.1
            && self.job == source.job_token
            && self.file == source.file_hash
            && self.user_hash == source.user_hash
            && self.version == source.udp_version
    }

    fn remember(recent: &mut VecDeque<Self>, source: &ReaskSource) {
        let Some(sample) = source.last_udp_sample else {
            return;
        };
        if recent.len() == RECENT_DIRECT_ROUTES {
            recent.pop_front();
        }
        recent.push_back(Self {
            job: source.job_token,
            file: source.file_hash,
            endpoint: source.endpoint,
            tcp_port: source.lease_endpoint.1,
            user_hash: source.user_hash,
            version: source.udp_version,
            total: source.udp_total,
            failed: source.udp_failed,
            sample,
        });
    }
}

// One file per 30 s tick. Two full source batches can overlap at the
// inclusive 30 s reply deadline. Never evict a live route to admit a send.
const MAX_REPLY_WINDOWS: usize = 2 * crate::ed2k_transfer::MAX_SOURCES_FILE_UDP;

/// Owns the downloader-side reask state across all transfers.
#[derive(Debug)]
pub(crate) struct ReaskService {
    our_user_hash: [u8; 16],
    our_udp_version: u8,
    /// Our learned public IP, read dynamically (it is set after connect, at the
    /// server `OP_IDCHANGE`) for the outbound obfuscation key.
    public_ip: ExternalReachability,
    /// Global routes ordered by address for exact and unique-IP reply lookup.
    endpoint_index: BTreeMap<(Ipv4Addr, u16), Ed2kHash>,
    /// A sent request can still yield an untagged or duplicate reply after
    /// its owner leaves. Keep only the source address and original deadline.
    reply_windows: BTreeMap<(Ipv4Addr, u16), Instant>,
    /// Per-file detached reask sources.
    per_file: HashMap<Ed2kHash, ReaskSourceSet>,
    recent_direct: VecDeque<DirectHistory>,
}

impl ReaskService {
    pub(crate) fn new(
        our_user_hash: [u8; 16],
        our_udp_version: u8,
        public_ip: ExternalReachability,
    ) -> Self {
        Self {
            our_user_hash,
            our_udp_version,
            public_ip,
            endpoint_index: BTreeMap::new(),
            reply_windows: BTreeMap::new(),
            per_file: HashMap::new(),
            recent_direct: VecDeque::new(),
        }
    }

    /// Restore real route observations across a TCP refresh. Expiry uses
    /// the last measured outcome, so local skips cannot renew a penalty.
    pub(crate) fn restore_direct_history(&mut self, source: &mut ReaskSource, now: Instant) {
        if source.low_id || source.tcp_eligible_at.is_none() {
            return;
        }
        let Some(index) = self
            .recent_direct
            .iter()
            .position(|item| item.matches(source))
        else {
            return;
        };
        let Some(item) = self.recent_direct.remove(index) else {
            return;
        };
        if now.saturating_duration_since(item.sample) >= super::state::FILE_REASK_TIME * 2 {
            return;
        }
        source.udp_total = item.total;
        source.udp_failed = item.failed;
        source.last_udp_sample = Some(item.sample);
        source.fallback_tcp_only = super::state::should_fall_back_to_tcp(item.total, item.failed);
    }

    /// Register a queued source in detached reask state for `file_hash` (the
    /// §4.1 transition; caller has already checked UDP-eligibility).
    pub(crate) fn register_source(&mut self, file_hash: Ed2kHash, mut source: ReaskSource) {
        if !source.low_id && source.tcp_eligible_at.is_some() {
            source.detached_public_ip = self.public_ip.get();
        }
        self.endpoint_index.insert(source.endpoint, file_hash);
        self.per_file.entry(file_hash).or_default().insert(source);
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(crate) fn diagnostic_arm_direct_source(
        &mut self,
        file_hash: Ed2kHash,
        endpoint: (Ipv4Addr, u16),
        lease_endpoint: (Ipv4Addr, u16),
        user_hash: [u8; 16],
        udp_version: u8,
        now: Instant,
    ) -> bool {
        if self.endpoint_index.get(&endpoint) != Some(&file_hash) {
            return false;
        }
        self.per_file.get_mut(&file_hash).is_some_and(|set| {
            set.diagnostic_arm_direct_source(endpoint, lease_endpoint, user_hash, udp_version, now)
        })
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(crate) fn per_file_source_pending(
        &self,
        file_hash: Ed2kHash,
        endpoint: (Ipv4Addr, u16),
    ) -> bool {
        self.per_file
            .get(&file_hash)
            .is_some_and(|set| set.is_pending(endpoint.0, endpoint.1))
    }

    pub(crate) fn source(&self, endpoint: (Ipv4Addr, u16)) -> Option<&ReaskSource> {
        let hash = self.endpoint_index.get(&endpoint)?;
        self.per_file.get(hash)?.get(endpoint.0, endpoint.1)
    }

    /// A returning HighID uses a new source TCP port. Bind to the observed
    /// address, HELLO listening port and the known hash together. Never
    /// guess a file if an inconsistent registration offers two choices.
    pub(crate) fn take_granted_waiter(
        &mut self,
        tcp: (Ipv4Addr, u16),
        user_hash: [u8; 16],
    ) -> Option<(ReaskSource, u64)> {
        let mut matches = self
            .endpoint_index
            .range((tcp.0, 0)..=(tcp.0, u16::MAX))
            .filter_map(|(&endpoint, _)| {
                let source = self.source(endpoint)?;
                let id = source.lease_id?;
                (!source.low_id
                    && source.tcp_eligible_at.is_some()
                    && source.lease_endpoint == tcp
                    && source.user_hash == Some(user_hash))
                .then_some((endpoint, id))
            });
        let ((ip, port), id) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some((self.remove_source(ip, port)?, id))
    }

    pub(crate) fn source_token(
        &self,
        endpoint: (Ipv4Addr, u16),
    ) -> Option<emulebb_metadata::JobToken> {
        self.source(endpoint).map(|source| source.job_token)
    }

    pub(crate) fn select_buddy_waiters(
        &mut self,
        hash: Ed2kHash,
        queued: emulebb_metadata::JobToken,
        selected: emulebb_metadata::JobToken,
    ) -> usize {
        self.per_file
            .get_mut(&hash)
            .map_or(0, |set| set.select_buddy_waiters(queued, selected))
    }

    /// Retire sources, pending replies and routing entries for exactly one
    /// execution. Other generations and unrelated jobs retain their state.
    pub(crate) fn retire_execution(
        &mut self,
        token: emulebb_metadata::JobToken,
        mut release: impl FnMut(&ReaskSource),
    ) {
        self.recent_direct.retain(|item| item.job != token);
        self.per_file.retain(|hash, set| {
            set.retire_execution(token, |source| {
                if self.endpoint_index.get(&source.endpoint) == Some(hash) {
                    self.endpoint_index.remove(&source.endpoint);
                }
                release(source);
            });
            !set.is_empty()
        });
    }

    /// Drop a source (e.g. the transfer completed or no longer needs it).
    /// Returns the source's lease endpoint (its TCP endpoint, the key core
    /// leased it under) when a source was actually present and removed, so the
    /// caller releases exactly the lease the loop really owned — and addresses
    /// it by the key core's bookkeeping uses, not the UDP routing endpoint
    /// (RUST-PAR-017 DL-11). `None` for an unknown endpoint.
    pub(crate) fn remove_source(&mut self, ip: Ipv4Addr, udp_port: u16) -> Option<ReaskSource> {
        let file_hash = self.endpoint_index.remove(&(ip, udp_port))?;
        let set = self.per_file.get_mut(&file_hash)?;
        let removed = set.remove(ip, udp_port);
        if set.is_empty() {
            self.per_file.remove(&file_hash);
        }
        removed
    }

    /// Flag a registered source as No Needed Parts, routed by endpoint (a TCP
    /// session just learned the peer serves no part we still need): its reask
    /// cadence doubles to `FILEREASKTIME * 2` (oracle `DS_NONEEDEDPARTS` +
    /// `GetTimeUntilReask`, DownloadClient.cpp:2425-2431). Returns whether a
    /// source was present at that endpoint.
    pub(crate) fn mark_no_needed_parts(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        now: Instant,
    ) -> bool {
        let Some(file_hash) = self.endpoint_index.get(&(ip, udp_port)) else {
            return false;
        };
        self.per_file
            .get_mut(file_hash)
            .is_some_and(|set| set.mark_no_needed_parts(ip, udp_port, now))
    }

    /// Apply the latest version-4 ACK usefulness verdict to a detached source.
    /// Unlike the TCP-only marker above, an ACK may move a source in either
    /// direction as its advertised availability changes.
    pub(crate) fn set_no_needed_parts(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        no_needed_parts: bool,
        now: Instant,
    ) -> bool {
        let Some(file_hash) = self.endpoint_index.get(&(ip, udp_port)) else {
            return false;
        };
        self.per_file
            .get_mut(file_hash)
            .is_some_and(|set| set.set_no_needed_parts(ip, udp_port, no_needed_parts, now))
    }

    /// Confirm that a scheduled reask reached the local UDP socket. Only this
    /// transition opens the pending-reply gate; failed or cancelled sends leave
    /// the source due and cannot later be counted as remote timeouts.
    pub(crate) fn mark_reask_sent(
        &mut self,
        source_endpoint: (Ipv4Addr, u16),
        request_part_status: Option<super::registry::ReaskPartStatusSnapshot>,
        now: Instant,
    ) -> bool {
        let Some(file_hash) = self.endpoint_index.get(&source_endpoint).copied() else {
            return false;
        };
        if self.reply_windows.len() >= MAX_REPLY_WINDOWS
            || self.reply_windows.contains_key(&source_endpoint)
        {
            return false;
        }
        let marked = self.per_file.get_mut(&file_hash).is_some_and(|set| {
            set.mark_reasked(
                source_endpoint.0,
                source_endpoint.1,
                request_part_status,
                now,
            )
        });
        if marked {
            self.reply_windows
                .insert(source_endpoint, now + REASK_REPLY_TIMEOUT);
        }
        marked
    }

    fn reply_source(
        &self,
        ip: Ipv4Addr,
        port: u16,
        now: Instant,
    ) -> Result<((Ipv4Addr, u16), Ed2kHash), ReaskIgnoredReason> {
        if let Some(&file_hash) = self.endpoint_index.get(&(ip, port)) {
            return Ok(((ip, port), file_hash));
        }

        // Stock checks every registered source at the IP before looking at its
        // pending flag. A second peer blocks fallback even if only one asked.
        let mut sources = self.endpoint_index.range((ip, 0)..=(ip, u16::MAX));
        let Some((&endpoint, &file_hash)) = sources.next() else {
            return Err(ReaskIgnoredReason::UnregisteredEndpoint);
        };
        // A retired source can reply from its original or a translated port.
        // Neither identifies the survivor. Exact ownership above still wins.
        if sources.next().is_some()
            || self
                .reply_windows
                .range((ip, 0)..=(ip, u16::MAX))
                .any(|(&other, &until)| other != endpoint && now <= until)
        {
            return Err(ReaskIgnoredReason::AmbiguousSourceIp);
        }
        Ok((endpoint, file_hash))
    }

    #[cfg(test)]
    pub(crate) fn handle_inbound(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> ReaskInboundOutcome {
        self.handle_inbound_with_control(datagram, from, now, |_| false)
    }

    /// Route a downloader reply or hand an inbound request to its owner.
    /// Check the old Buddy control response after UDP decoding, before
    /// touching any scheduled file reask at the same address.
    pub(crate) fn handle_inbound_with_control(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: Instant,
        take_control_reply: impl FnOnce(Ipv4Addr) -> bool,
    ) -> ReaskInboundOutcome {
        let SocketAddr::V4(v4) = from else {
            return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::NonIpv4);
        };
        let ip = *v4.ip();
        let port = v4.port();
        let frame = match decode_client_udp_frame(datagram, ip.octets(), &self.our_user_hash) {
            Ok(frame) => frame,
            Err(error) => return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(error)),
        };
        if let Some(body) = frame.reask_file_ping_body() {
            return ReaskInboundOutcome::AnswerNeeded {
                body: body.to_vec(),
                from,
            };
        }
        if frame.is_file_not_found() && take_control_reply(ip) {
            return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::CallbackControlReply);
        }
        let reply_route = if frame.is_reask_reply() {
            let (endpoint, file_hash) = match self.reply_source(ip, port, now) {
                Ok(route) => route,
                Err(reason) => return ReaskInboundOutcome::Ignored(reason),
            };
            let Some(set) = self.per_file.get_mut(&file_hash) else {
                return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::MissingSourceSet);
            };
            Some((endpoint, file_hash, set))
        } else {
            None
        };
        let pending = if let Some(((ip, port), _, set)) = &reply_route {
            let Some(pending) = set
                .pending_reask(*ip, *port)
                .filter(|pending| !pending.is_expired(now, REASK_REPLY_TIMEOUT))
            else {
                return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply);
            };
            Some(pending)
        } else {
            None
        };
        // Stock reads the ACK under the source's version. The local version
        // cannot distinguish a legacy rank-only ACK from a short v4 ACK.
        let udp_version = pending.map_or(self.our_udp_version, |pending| pending.peer_udp_version);
        let msg = match frame.decode(udp_version) {
            Ok(msg) => msg,
            Err(error) => {
                return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(error));
            }
        };

        let (reply, ack_part_status) = match msg {
            InboundReaskMessage::FilePing(_) => unreachable!("reask requests are passed through"),
            InboundReaskMessage::Ack(ack) => (
                ReaskReply::Ack {
                    rank: ack.queue_position,
                },
                Some(ack.part_status),
            ),
            InboundReaskMessage::QueueFull => (ReaskReply::QueueFull, None),
            InboundReaskMessage::FileNotFound => (ReaskReply::FileNotFound, None),
            // Buddy relay (we are the source's buddy): hand the decoded request +
            // requester endpoint back so the caller can match the buddy-id against
            // its served inbound buddy and relay it over the held buddy socket.
            InboundReaskMessage::CallbackUdp(callback) => {
                return ReaskInboundOutcome::BuddyRelay { callback, from };
            }
            // Direct UDP callback request (we are the firewalled LowID source the
            // requester cannot reach over TCP): hand it back so the caller can
            // verify the firewalled gate and connect out to the requester.
            InboundReaskMessage::DirectCallbackReq(req) => {
                return ReaskInboundOutcome::DirectCallbackReq { req, from };
            }
            InboundReaskMessage::PortTest => {
                return ReaskInboundOutcome::PortTest { from };
            }
        };

        let snapshot = pending.and_then(|pending| pending.request_part_status.as_ref());
        if let Some(part_status) = ack_part_status.as_ref()
            && let (Some(expected), Some(actual)) = (
                snapshot.map(|snapshot| snapshot.wire_part_count),
                part_status.wire_part_count(),
            )
            && actual != 0
            && actual != expected
        {
            return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(
                InboundReaskParseError::Malformed {
                    opcode: Some(super::codec::OP_REASKACK),
                    detail: format!("OP_REASKACK part_count {actual} expected {expected}"),
                },
            ));
        }
        let request_part_status = snapshot.map(|snapshot| snapshot.physical_parts.clone());
        // Preserve the registered UDP destination and the TCP lease when a
        // reply arrives from another port.
        let ((ip, port), file_hash, set) = reply_route.expect("decoded reask reply has a route");
        // Capture the lease key BEFORE applying the reply: `DropSource` removes
        // the source from the set, taking its TCP lease endpoint with it.
        let Some(source) = set.get(ip, port) else {
            return ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnregisteredEndpoint);
        };
        let lease_endpoint = source.lease_endpoint;
        let lease_id = source.lease_id;
        let job_token = source.job_token;
        let source_user_hash = source.user_hash;
        let low_id = source.low_id;
        #[cfg(feature = "packet-diagnostics")]
        let diagnostic_identity = source.diagnostic_identity();
        match set.apply_reply(ip, port, reply, now) {
            Some(action) => {
                if matches!(action, ReaskAction::DropSource) {
                    self.endpoint_index.remove(&(ip, port));
                }
                #[cfg(feature = "packet-diagnostics")]
                let request_pending_after = set.is_pending(ip, port);
                #[cfg(feature = "packet-diagnostics")]
                let remote_queue_full_after = set
                    .get(ip, port)
                    .is_some_and(|source| source.remote_queue_full);
                #[cfg(feature = "packet-diagnostics")]
                let (
                    udp_total_after,
                    udp_failed_after,
                    next_reask_scheduled,
                    source_retained_after,
                ) = set.get(ip, port).map_or((0, 0, false, false), |source| {
                    (
                        source.udp_total,
                        source.udp_failed,
                        !source.is_due(now),
                        true,
                    )
                });
                if set.is_empty() {
                    self.per_file.remove(&file_hash);
                }
                ReaskInboundOutcome::RoutedReply {
                    job_token,
                    file_hash,
                    endpoint: (ip, port),
                    lease_endpoint,
                    lease_id,
                    low_id,
                    source_user_hash,
                    ack_part_status,
                    request_part_status,
                    #[cfg(feature = "packet-diagnostics")]
                    diagnostic_identity,
                    #[cfg(feature = "packet-diagnostics")]
                    request_pending_after,
                    #[cfg(feature = "packet-diagnostics")]
                    remote_queue_full_after,
                    #[cfg(feature = "packet-diagnostics")]
                    udp_total_after,
                    #[cfg(feature = "packet-diagnostics")]
                    udp_failed_after,
                    #[cfg(feature = "packet-diagnostics")]
                    next_reask_scheduled,
                    #[cfg(feature = "packet-diagnostics")]
                    source_retained_after,
                    action,
                }
            }
            None => ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply),
        }
    }

    #[cfg(test)]
    pub(crate) fn tick(
        &mut self,
        now: Instant,
        reply_timeout: Duration,
        mut info_for: impl FnMut(&Ed2kHash) -> TransferReaskInfo,
    ) -> ReaskTickOutput {
        self.tick_paced(now, reply_timeout, |hash| Some(info_for(hash)))
    }

    /// Only due files compete for the global slot. No discovery budget is
    /// consumed by a refresh of an already registered waiter.
    pub(crate) fn due_file_hashes(&self, now: Instant) -> Vec<Ed2kHash> {
        // A full window must not spend the global file slot or fetch part status.
        if self.reply_windows.len() >= MAX_REPLY_WINDOWS
            && self.reply_windows.values().all(|&until| now <= until)
        {
            return Vec::new();
        }
        let mut files: Vec<_> = self
            .per_file
            .iter()
            .filter(|(_, set)| {
                set.has_due_source(now, |endpoint| {
                    self.reply_windows
                        .get(&endpoint)
                        .is_none_or(|&until| now > until)
                })
            })
            .map(|(hash, _)| *hash)
            .collect();
        files.sort_unstable_by_key(|hash| hash.0);
        files
    }

    /// A discovery can outlive its preparation. Forget obsolete Buddy
    /// owners before spending this file's slot, preserving late-reply windows.
    pub(crate) fn prune_buddy_waiters(
        &mut self,
        hash: Ed2kHash,
        current: Option<emulebb_metadata::JobToken>,
    ) {
        if let Some(set) = self.per_file.get_mut(&hash) {
            set.prune_buddy_waiters(current, |endpoint| {
                self.endpoint_index.remove(&endpoint);
            });
            if set.is_empty() {
                self.per_file.remove(&hash);
            }
        }
    }

    /// A missing slot suppresses new sends only. Ordinary deadlines and
    /// reply bookkeeping must make progress even with no outbound capacity.
    pub(crate) fn tick_paced(
        &mut self,
        now: Instant,
        reply_timeout: Duration,
        mut admitted_info: impl FnMut(&Ed2kHash) -> Option<TransferReaskInfo>,
    ) -> ReaskTickOutput {
        let mut out = ReaskTickOutput::default();
        self.reply_windows.retain(|_, until| now <= *until);
        let available = MAX_REPLY_WINDOWS.saturating_sub(self.reply_windows.len());
        self.per_file.retain(|file_hash, set| {
            for ((ip, port), action) in set.drain_timeouts(now, reply_timeout) {
                out.timed_out
                    .push((SocketAddr::new(ip.into(), port), action));
            }
            set.drain_tcp_due(now, |source| {
                self.endpoint_index.remove(&source.endpoint);
                DirectHistory::remember(&mut self.recent_direct, &source);
                out.retry_tcp.push(source);
            });
            if set.is_empty() {
                return false;
            }
            if out.send.len() >= available {
                return true;
            }
            let Some(info) = admitted_info(file_hash) else {
                return true;
            };
            let address = self.public_ip.get();
            for send in set.due_datagrams(
                info.file_size,
                now,
                info.part_status.as_deref(),
                info.complete_source_count,
                address.map_or([0; 4], |ip| ip.octets()),
            ) {
                if out.send.len() >= available
                    || self.reply_windows.contains_key(&send.source_endpoint)
                {
                    continue;
                }
                if set.admit_refresh(send.source_endpoint, address) {
                    out.send.push(send);
                }
            }
            true
        });
        out
    }

    pub(crate) fn source_count(&self) -> usize {
        self.per_file.values().map(ReaskSourceSet::len).sum()
    }

    #[cfg(test)]
    pub(crate) fn registered_file_hashes(&self) -> Vec<Ed2kHash> {
        self.per_file
            .iter()
            .filter(|(_, set)| !set.is_empty())
            .map(|(hash, _)| *hash)
            .collect()
    }
}

#[cfg(test)]
mod tests;
