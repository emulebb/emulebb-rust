//! Per-transfer set of TCP-detached reask sources + the pending-reply gate — the
//! state container the core download runtime's reask ticker owns. Composes
//! [`super::ReaskSource`] (per-source state + cadence), the
//! [`super::ReaskPendingRegistry`] (anti-spoof gate) and the
//! [`super::apply_reask_reply`] reaction table. Pure (no I/O, no socket); the
//! ticker drives it and performs the actual sends. `docs/design/udp-source-reask.md`
//! §4.1-§4.4.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use emulebb_kad_proto::Ed2kHash;

use super::buddy_relay::build_downloader_callback_origination;
use super::outbound::{OutboundReaskTarget, ReaskSend, build_reask_file_ping_packet};
use super::registry::ReaskPendingRegistry;
use super::state::{ReaskAction, ReaskReply, ReaskSource, apply_reask_reply};

/// The reask sources for one download transfer, keyed by UDP endpoint.
#[derive(Debug, Default)]
pub(crate) struct ReaskSourceSet {
    sources: HashMap<(Ipv4Addr, u16), ReaskSource>,
    pending: ReaskPendingRegistry,
}

impl ReaskSourceSet {
    /// Remove one execution's sources and reply gates without collecting an
    /// additional source snapshot. The callback receives each held TCP lease.
    pub(crate) fn retire_execution(
        &mut self,
        token: emulebb_metadata::JobToken,
        mut release: impl FnMut(&ReaskSource),
    ) {
        self.sources.retain(|endpoint, source| {
            if source.job_token != token {
                return true;
            }
            self.pending.take_reply(endpoint.0, endpoint.1);
            release(source);
            false
        });
    }

    /// Selection inherits only this job's queued LowID reasks. Preserve
    /// the pending nonce-free UDP window, peer identity and next deadline.
    pub(crate) fn select_buddy_waiters(
        &mut self,
        queued: emulebb_metadata::JobToken,
        selected: emulebb_metadata::JobToken,
    ) -> usize {
        if queued.job_id != selected.job_id
            || queued.generation.checked_add(1) != Some(selected.generation)
        {
            return 0;
        }
        let mut moved = 0;
        for source in self.sources.values_mut() {
            if source.low_id && source.lease_id.is_none() && source.job_token == queued {
                source.job_token = selected;
                moved += 1;
            }
        }
        moved
    }

    pub(crate) fn prune_buddy_waiters(
        &mut self,
        current: Option<emulebb_metadata::JobToken>,
        mut forget: impl FnMut((Ipv4Addr, u16)),
    ) {
        self.sources.retain(|&endpoint, source| {
            if !source.low_id || source.lease_id.is_some() || Some(source.job_token) == current {
                return true;
            }
            self.pending.take_reply(endpoint.0, endpoint.1);
            forget(endpoint);
            false
        });
    }

    pub(crate) fn new() -> Self {
        Self {
            sources: HashMap::new(),
            pending: ReaskPendingRegistry::new(),
        }
    }

    /// Add a queued, already-eligibility-checked source in detached reask state
    /// (§4.1). The caller decides UDP-eligibility via
    /// [`super::udp_reask_eligible`] and builds the [`ReaskSource`].
    pub(crate) fn insert(&mut self, source: ReaskSource) {
        self.sources.insert(source.endpoint, source);
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(crate) fn diagnostic_arm_direct_source(
        &mut self,
        endpoint: (Ipv4Addr, u16),
        lease_endpoint: (Ipv4Addr, u16),
        user_hash: [u8; 16],
        udp_version: u8,
        now: Instant,
    ) -> bool {
        if self.pending.is_pending(endpoint.0, endpoint.1) {
            return false;
        }
        let Some(source) = self.sources.get_mut(&endpoint) else {
            return false;
        };
        if source.lease_endpoint != lease_endpoint
            || source.user_hash != Some(user_hash)
            || source.udp_version != udp_version
            || source.low_id
            || source.fallback_tcp_only
        {
            return false;
        }
        source.next_reask = now;
        true
    }

    /// Deadline processing is independent of new UDP traffic and also
    /// consumes pending gates, so a late ACK cannot resurrect a release.
    pub(crate) fn drain_tcp_due(&mut self, now: Instant, mut release: impl FnMut(ReaskSource)) {
        for ((ip, port), source) in self.sources.extract_if(|_, source| source.tcp_due(now)) {
            self.pending.take_reply(ip, port);
            release(source);
        }
    }

    pub(crate) fn has_due_source(
        &self,
        now: Instant,
        available: impl Fn((Ipv4Addr, u16)) -> bool,
    ) -> bool {
        self.sources.values().any(|source| {
            source.is_due(now)
                && !source.fallback_tcp_only
                && !self
                    .pending
                    .is_pending(source.endpoint.0, source.endpoint.1)
                && available(source.endpoint)
        })
    }

    /// Spend one direct opportunity even on a local skip. The uploader
    /// may not recognize our new IPv4 (aMule PlanDirectUdpReask). Leave
    /// the TCP deadline intact and open no reply gate on a known change.
    pub(crate) fn admit_refresh(
        &mut self,
        endpoint: (Ipv4Addr, u16),
        address: Option<Ipv4Addr>,
    ) -> bool {
        let Some(source) = self.sources.get_mut(&endpoint) else {
            return false;
        };
        if let Some(deadline) = source.tcp_eligible_at {
            source.next_reask = deadline;
            if let (Some(detached), Some(current)) = (source.detached_public_ip, address)
                && detached != current
            {
                tracing::debug!("deferring direct UDP reask to TCP after public IPv4 change");
                return false;
            }
        }
        true
    }

    /// Endpoints whose next reask is due *and* have no reply outstanding — the
    /// ticker reasks exactly these (one in-flight reask per source).
    pub(crate) fn due(&self, now: Instant) -> Vec<(Ipv4Addr, u16)> {
        self.sources
            .iter()
            .filter(|((ip, port), source)| {
                source.is_due(now) && !self.pending.is_pending(*ip, *port)
            })
            .map(|(endpoint, _)| *endpoint)
            .collect()
    }

    /// Build the outbound reask datagrams for every source that is due (and not
    /// already awaiting a reply). Each [`ReaskSend`]
    /// retains both the source endpoint and actual destination: a HighID source
    /// gets a direct `OP_REASKFILEPING` to its own endpoint; a firewalled LowID
    /// source whose Kad buddy is known gets an `OP_REASKCALLBACKUDP` targeted at
    /// the **buddy** endpoint instead (oracle `UDPReaskForDownload` LowID branch).
    /// LowID sources without a complete buddy endpoint + id are skipped because
    /// MFC cannot route the callback request. Either send path keys the pending
    /// gate on the **source** endpoint, since the source itself answers (directly,
    /// or relayed back over UDP via its buddy).
    /// UDP-disqualified sources (`fallback_tcp_only`) are skipped — the caller
    /// reasks those over TCP.
    pub(crate) fn due_datagrams(
        &self,
        file_size: Option<u64>,
        now: Instant,
        our_part_status: Option<&[bool]>,
        complete_source_count: u16,
        our_public_ip: [u8; 4],
    ) -> Vec<ReaskSend> {
        let mut out = Vec::new();
        for (ip, udp_port) in self.due(now) {
            let Some(source) = self.sources.get(&(ip, udp_port)) else {
                continue;
            };
            if source.fallback_tcp_only {
                continue; // UDP disqualified — caller reasks over TCP
            }
            // LowID source with a known buddy: originate a buddy-relayed reask to
            // the buddy endpoint instead of a direct (unreachable) client-UDP ping.
            let (destination, datagram) = if let Some((buddy_addr, datagram)) =
                build_downloader_callback_origination(
                    file_size,
                    source,
                    our_part_status,
                    complete_source_count,
                ) {
                (buddy_addr, datagram)
            } else if source.low_id {
                // WHY: MFC only sends OP_REASKCALLBACKUDP for LowID sources when
                // both the buddy endpoint and buddy id are known. Direct-pinging
                // the firewalled source would create wire behavior MFC never emits.
                continue;
            } else {
                let target = OutboundReaskTarget {
                    dest_user_hash: source.user_hash.unwrap_or([0u8; 16]),
                    our_public_ip,
                    // Only obfuscate when we actually hold the peer's key.
                    obfuscate: source.should_crypt && source.user_hash.is_some(),
                };
                // The optional part-status / complete-count tails are gated on
                // the TARGET's advertised UDP version (oracle
                // UDPReaskForDownload: `GetUDPVersion() > 3` / `> 2` on the
                // remote client), so an old peer never receives a tail it
                // cannot parse.
                let datagram = build_reask_file_ping_packet(
                    file_size,
                    &source.file_hash,
                    our_part_status,
                    complete_source_count,
                    source.udp_version,
                    &target,
                );
                (SocketAddr::new(ip.into(), udp_port), datagram)
            };
            out.push(ReaskSend {
                source_endpoint: (ip, udp_port),
                destination,
                datagram,
                request_part_status: our_part_status
                    .map(|parts| super::registry::ReaskPartStatusSnapshot::new(file_size, parts)),
                #[cfg(feature = "packet-diagnostics")]
                diagnostic_identity: source.diagnostic_identity(),
            });
        }
        out
    }

    /// Mark that a reask was just sent to `endpoint` (opens the pending-reply
    /// gate). The source reschedules when the reply or timeout lands. Returns
    /// false for an unknown endpoint or an already-pending source.
    pub(crate) fn mark_reasked(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        request_part_status: Option<super::registry::ReaskPartStatusSnapshot>,
        now: Instant,
    ) -> bool {
        if self.pending.is_pending(ip, udp_port) {
            return false;
        }
        let Some(source) = self.sources.get(&(ip, udp_port)) else {
            return false;
        };
        self.pending.mark_sent(
            ip,
            udp_port,
            source.file_hash,
            source.udp_version,
            request_part_status,
            now,
        );
        true
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(crate) fn is_pending(&self, ip: Ipv4Addr, udp_port: u16) -> bool {
        self.pending.is_pending(ip, udp_port)
    }

    pub(crate) fn pending_reask(
        &self,
        ip: Ipv4Addr,
        udp_port: u16,
    ) -> Option<&super::registry::PendingReask> {
        self.pending.get(ip, udp_port)
    }

    /// Apply a *received* reply (`Ack`/`QueueFull`/`FileNotFound`) to the source,
    /// gated by the pending registry: an unsolicited reply (no outstanding reask)
    /// returns `None` and is dropped (R3 anti-spoof). Removes the source on
    /// `FileNotFound`. `Timeout` is handled by [`Self::drain_timeouts`], not here.
    pub(crate) fn apply_reply(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        reply: ReaskReply,
        now: Instant,
    ) -> Option<ReaskAction> {
        // Anti-spoof correlation gate: only accept a reply we asked for.
        self.pending.take_reply(ip, udp_port)?;
        let source = self.sources.get_mut(&(ip, udp_port))?;
        if source.tcp_due(now) {
            return None;
        }
        let action = apply_reask_reply(source, reply, now);
        if matches!(action, ReaskAction::DropSource) {
            self.sources.remove(&(ip, udp_port));
        }
        Some(action)
    }

    /// Reasks with no reply within `timeout` count as UDP failures: clears the
    /// pending entry and applies the timeout reaction (record_failure → cadence
    /// reschedule, flipping to TCP fallback past the failure-ratio threshold).
    /// Returns the per-endpoint action (`RetryUdp` / `RetryTcp`).
    pub(crate) fn drain_timeouts(
        &mut self,
        now: Instant,
        timeout: Duration,
    ) -> Vec<((Ipv4Addr, u16), ReaskAction)> {
        self.pending
            .drain_timed_out(now, timeout)
            .into_iter()
            .filter_map(|((ip, port), _)| {
                let source = self.sources.get_mut(&(ip, port))?;
                Some((
                    (ip, port),
                    apply_reask_reply(source, ReaskReply::Timeout, now),
                ))
            })
            .collect()
    }

    /// Flag a source as No Needed Parts (oracle `DS_NONEEDEDPARTS`): the TCP
    /// session just learned the peer serves no part we still need, so its reask
    /// cadence doubles (`FILEREASKTIME * 2`, oracle `GetTimeUntilReask`,
    /// DownloadClient.cpp:2425-2431) and the next ask is rescheduled one doubled
    /// interval out from `now` (the oracle stamps `SetLastAskedTime()` at the
    /// NNP verdict, DownloadClient.cpp:848-852). Returns whether the source was
    /// present. The flag is not cleared here: a fresh registration (the source
    /// re-queued us with needed parts) starts un-flagged, mirroring the oracle
    /// reset to `DS_ONQUEUE` at reask time (PartFile.cpp:3067-3068).
    pub(crate) fn mark_no_needed_parts(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        now: Instant,
    ) -> bool {
        let Some(source) = self.sources.get_mut(&(ip, udp_port)) else {
            return false;
        };
        source.no_needed_parts = true;
        source.schedule_next(now);
        true
    }

    /// Set the source's current usefulness verdict from a version-4 reask ACK.
    /// A later bitmap can make a former NNP source useful again, so this is a
    /// true setter rather than the one-way TCP-session marker above.
    pub(crate) fn set_no_needed_parts(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        no_needed_parts: bool,
        now: Instant,
    ) -> bool {
        let Some(source) = self.sources.get_mut(&(ip, udp_port)) else {
            return false;
        };
        source.no_needed_parts = no_needed_parts;
        source.schedule_next(now);
        true
    }

    /// Explicitly drop a source (e.g. the transfer no longer needs it). Returns
    /// the removed source so the caller can address its release event to the
    /// lease key core holds ([`ReaskSource::lease_endpoint`]).
    pub(crate) fn remove(&mut self, ip: Ipv4Addr, udp_port: u16) -> Option<ReaskSource> {
        let removed = self.sources.remove(&(ip, udp_port));
        self.pending.take_reply(ip, udp_port);
        removed
    }

    pub(crate) fn get(&self, ip: Ipv4Addr, udp_port: u16) -> Option<&ReaskSource> {
        self.sources.get(&(ip, udp_port))
    }

    pub(crate) fn len(&self) -> usize {
        self.sources.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash() -> Ed2kHash {
        Ed2kHash::from_bytes([
            0x9e, 0xce, 0xd4, 0x7d, 0xf2, 0xed, 0xfb, 0xd7, 0x2f, 0x29, 0xf9, 0x34, 0x47, 0xd6,
            0x0b, 0x7b,
        ])
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(198, 51, 100, last)
    }

    fn source(
        set: &mut ReaskSourceSet,
        job_token: emulebb_metadata::JobToken,
        last: u8,
        now: Instant,
    ) -> (Ipv4Addr, u16) {
        let endpoint = (ip(last), 4672);
        set.insert(ReaskSource::new(job_token, endpoint, hash(), 4, now));
        endpoint
    }

    #[test]
    fn due_lists_fresh_sources_then_excludes_pending() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 1, now);
        // A freshly inserted source reasks immediately.
        assert_eq!(set.due(now), vec![(a, pa)]);
        // Once a reask is outstanding it is no longer "due" (one in-flight reask).
        set.mark_reasked(a, pa, None, now);
        assert!(set.due(now).is_empty());
    }

    #[cfg(feature = "packet-diagnostics")]
    #[test]
    fn diagnostic_arm_requires_the_exact_direct_source_identity() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let endpoint = (ip(9), 4672);
        let lease_endpoint = (endpoint.0, 4662);
        let user_hash = [0x55; 16];
        let source = ReaskSource::new(job_token, endpoint, hash(), 4, now)
            .with_lease_endpoint(lease_endpoint)
            .with_obfuscation(user_hash, false);
        let mut set = ReaskSourceSet::new();
        set.insert(source);

        assert!(
            !set.diagnostic_arm_direct_source(endpoint, (endpoint.0, 4663), user_hash, 4, now,)
        );
        assert!(set.diagnostic_arm_direct_source(endpoint, lease_endpoint, user_hash, 4, now,));
        assert_eq!(set.due(now), vec![endpoint]);
        set.mark_reasked(endpoint.0, endpoint.1, None, now);
        assert!(!set.diagnostic_arm_direct_source(endpoint, lease_endpoint, user_hash, 4, now,));
    }

    #[test]
    fn ack_reply_is_gated_then_updates_rank_and_reschedules() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 2, now);
        // Unsolicited ack (no pending reask) is dropped.
        assert!(
            set.apply_reply(a, pa, ReaskReply::Ack { rank: 5 }, now)
                .is_none()
        );
        // After a reask is outstanding, the ack is accepted.
        set.mark_reasked(a, pa, None, now);
        assert_eq!(
            set.apply_reply(a, pa, ReaskReply::Ack { rank: 5 }, now),
            Some(ReaskAction::UpdatedRank(5))
        );
        assert_eq!(set.get(a, pa).unwrap().last_rank, Some(5));
        // Reply consumed the pending entry and the source rescheduled (not due now).
        assert!(set.due(now).is_empty());
    }

    #[test]
    fn file_not_found_drops_the_source() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 3, now);
        set.mark_reasked(a, pa, None, now);
        assert_eq!(
            set.apply_reply(a, pa, ReaskReply::FileNotFound, now),
            Some(ReaskAction::DropSource)
        );
        assert!(set.get(a, pa).is_none());
        assert_eq!(set.len(), 0);
    }

    #[test]
    fn queue_full_keeps_source_and_is_not_a_failure() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 4, now);
        set.mark_reasked(a, pa, None, now);
        assert_eq!(
            set.apply_reply(a, pa, ReaskReply::QueueFull, now),
            Some(ReaskAction::QueueFull)
        );
        let src = set.get(a, pa).unwrap();
        assert!(src.remote_queue_full);
        assert_eq!(src.udp_failed, 0);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn timeouts_drain_as_failures_and_eventually_fall_back_to_tcp() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let timeout = Duration::from_secs(20);
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 5, now);

        // Drive four timed-out reasks; the 4th trips the >3-attempts ratio backoff.
        let mut last_action = None;
        for i in 0..4 {
            let sent_at = now + Duration::from_secs(i * 60);
            set.mark_reasked(a, pa, None, sent_at);
            let drained = set.drain_timeouts(sent_at + timeout + Duration::from_secs(1), timeout);
            assert_eq!(drained.len(), 1);
            last_action = Some(drained[0].1);
        }
        assert_eq!(last_action, Some(ReaskAction::RetryTcp));
        assert!(set.get(a, pa).unwrap().fallback_tcp_only);
        assert_eq!(set.get(a, pa).unwrap().udp_failed, 4);
    }

    #[test]
    fn due_datagrams_gate_reask_tails_on_the_peers_udp_version() {
        // Oracle UDPReaskForDownload keys the optional tails on the TARGET's
        // GetUDPVersion(): v2 gets hash only, v3 gets hash+complete-count,
        // v4 additionally gets the part status.
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let our_ip = [203, 0, 113, 9];
        let part_status = [true, false, true];
        let mut lens = Vec::new();
        for (index, version) in [2u8, 3, 4].into_iter().enumerate() {
            let mut set = ReaskSourceSet::new();
            set.insert(ReaskSource::new(
                job_token,
                (ip(20 + index as u8), 4672),
                hash(),
                version,
                now,
            ));
            let datagrams = set.due_datagrams(None, now, Some(&part_status), 2, our_ip);
            assert_eq!(datagrams.len(), 1);
            lens.push(datagrams[0].datagram.payload.len());
        }
        assert_eq!(lens[0], 16); // v2: hash only
        assert_eq!(lens[1], 16 + 2); // v3: + complete-source count
        assert_eq!(lens[2], 16 + 2 + 1 + 2); // v4: + u16 part count + 1 bitfield byte
    }

    #[test]
    fn due_datagrams_builds_pings_without_marking_pending_and_skips_tcp_fallback() {
        use super::super::dispatch::{InboundReaskMessage, parse_inbound_reask_datagram};

        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let our_ip = [203, 0, 113, 9];
        let peer_hash = [0x55u8; 16];
        let mut set = ReaskSourceSet::new();

        // One obfuscation-capable due source.
        let endpoint = (ip(8), 4672);
        set.insert(
            ReaskSource::new(job_token, endpoint, hash(), 4, now).with_obfuscation(peer_hash, true),
        );

        let datagrams = set.due_datagrams(None, now, Some(&[true, false, true]), 2, our_ip);
        assert_eq!(datagrams.len(), 1);
        // A HighID source's direct ping is destined to the source's own endpoint.
        assert_eq!(
            datagrams[0].destination,
            SocketAddr::new(endpoint.0.into(), endpoint.1)
        );
        assert_eq!(datagrams[0].source_endpoint, endpoint);

        // The built datagram is a valid OP_REASKFILEPING the peer (keying on its
        // own hash == peer_hash + our IP as the sender) can parse back.
        let msg = parse_inbound_reask_datagram(&datagrams[0].datagram.bytes, our_ip, &peer_hash, 4)
            .expect("peer should parse our reask");
        match msg {
            InboundReaskMessage::FilePing(ping) => {
                assert_eq!(ping.file_hash, hash());
                assert_eq!(ping.complete_source_count, Some(2));
            }
            other => panic!("expected FilePing, got {other:?}"),
        }

        // Merely building work does not claim delivery or open the reply gate.
        assert_eq!(set.due(now), vec![endpoint]);
        assert!(set.mark_reasked(endpoint.0, endpoint.1, None, now));
        assert!(!set.mark_reasked(endpoint.0, endpoint.1, None, now));
        assert!(set.due(now).is_empty());

        // A TCP-fallback source produces no datagram.
        let tcp_endpoint = (ip(9), 4672);
        let mut tcp_src = ReaskSource::new(job_token, tcp_endpoint, hash(), 4, now);
        tcp_src.fallback_tcp_only = true;
        set.insert(tcp_src);
        let tcp_dest = SocketAddr::new(tcp_endpoint.0.into(), tcp_endpoint.1);
        let next = set.due_datagrams(None, now, None, 0, our_ip);
        assert!(
            next.iter().all(|send| send.destination != tcp_dest),
            "tcp-fallback source must not get a UDP reask datagram"
        );
    }

    #[test]
    fn low_id_buddy_source_originates_callback_udp_to_the_buddy_endpoint() {
        use super::super::codec::{OP_REASKCALLBACKUDP, decode_reask_callback_udp};

        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let our_ip = [203, 0, 113, 9];
        let mut set = ReaskSourceSet::new();

        // A firewalled LowID source whose Kad buddy (endpoint + id) is known.
        let source_endpoint = (ip(20), 4672);
        let buddy_endpoint = (Ipv4Addr::new(198, 51, 100, 200), 5000);
        let buddy_id = [0x77u8; 16];
        set.insert(
            ReaskSource::new(job_token, source_endpoint, hash(), 4, now).with_buddy(
                true,
                Some(buddy_endpoint),
                Some(buddy_id),
            ),
        );

        let datagrams = set.due_datagrams(None, now, Some(&[true, false]), 3, our_ip);
        assert_eq!(datagrams.len(), 1);
        // The reask is targeted at the BUDDY endpoint, not the (unreachable) source.
        assert_eq!(
            datagrams[0].destination,
            SocketAddr::new(buddy_endpoint.0.into(), buddy_endpoint.1)
        );
        assert_eq!(datagrams[0].source_endpoint, source_endpoint);

        // It is a plaintext OP_REASKCALLBACKUDP carrying [buddy_id][file_hash][tail].
        let datagram = &datagrams[0].datagram;
        assert_eq!(datagram.bytes[0], 0xC5); // OP_EMULEPROT (never obfuscated)
        assert_eq!(datagram.bytes[1], OP_REASKCALLBACKUDP);
        assert_eq!(datagram.opcode, OP_REASKCALLBACKUDP);
        assert!(!datagram.obfuscated);
        let decoded = decode_reask_callback_udp(&datagram.payload).unwrap();
        assert_eq!(decoded.buddy_id.0, buddy_id);
        assert_eq!(decoded.file_hash, hash());
        // The forwarded tail is everything after the buddy-id (file hash + the
        // udp_version 4 partstatus/count tail), kept verbatim for relaying.
        assert_eq!(decoded.forwarded_tail, &datagram.payload[16..]);
        // The origination still emitted the complete-source count (3) at the tail end.
        assert_eq!(
            u16::from_le_bytes(
                decoded.forwarded_tail[decoded.forwarded_tail.len() - 2..]
                    .try_into()
                    .unwrap()
            ),
            3
        );

        // The pending gate is keyed on the SOURCE endpoint (the source answers),
        // but building the buddy-targeted work alone does not open it.
        assert_eq!(set.due(now), vec![source_endpoint]);
        assert!(set.mark_reasked(source_endpoint.0, source_endpoint.1, None, now));
        assert!(set.due(now).is_empty());

        // A LowID source missing the buddy id (hello-only buddy) cannot originate
        // the MFC callback request and must not fall back to a direct ping.
        let no_id_endpoint = (ip(21), 4672);
        set.insert(
            ReaskSource::new(job_token, no_id_endpoint, hash(), 4, now).with_buddy(
                true,
                Some(buddy_endpoint),
                None,
            ),
        );
        let next = set.due_datagrams(None, now, None, 0, our_ip);
        assert!(
            next.iter().all(|send| {
                send.destination != SocketAddr::new(no_id_endpoint.0.into(), no_id_endpoint.1)
            }),
            "LowID source without a complete buddy target must not be direct-pinged"
        );
        assert!(
            set.due(now).contains(&no_id_endpoint),
            "skipped LowID source stays due because no UDP request was sent"
        );
    }

    #[test]
    fn mark_no_needed_parts_doubles_the_next_due_and_sets_the_flag() {
        use super::super::state::FILE_REASK_TIME;

        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 10, now);
        assert!(set.mark_no_needed_parts(a, pa, now));
        let src = set.get(a, pa).unwrap();
        assert!(src.no_needed_parts);
        // Not due at the single interval; due after the doubled one.
        assert!(set.due(now + FILE_REASK_TIME).is_empty());
        assert_eq!(set.due(now + FILE_REASK_TIME * 2), vec![(a, pa)]);
        // Unknown endpoint is a no-op.
        assert!(!set.mark_no_needed_parts(ip(99), 4672, now));
    }

    #[test]
    fn ack_usefulness_can_clear_a_previous_no_needed_parts_verdict() {
        use super::super::state::FILE_REASK_TIME;

        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (ip, port) = source(&mut set, job_token, 10, now);

        assert!(set.set_no_needed_parts(ip, port, true, now));
        assert!(set.get(ip, port).unwrap().no_needed_parts);
        assert!(set.due(now + FILE_REASK_TIME).is_empty());

        assert!(set.set_no_needed_parts(ip, port, false, now));
        assert!(!set.get(ip, port).unwrap().no_needed_parts);
        assert_eq!(set.due(now + FILE_REASK_TIME), vec![(ip, port)]);
    }

    #[test]
    fn multiple_sources_are_tracked_independently() {
        let now = Instant::now();
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(hash());
        let mut set = ReaskSourceSet::new();
        let (a, pa) = source(&mut set, job_token, 6, now);
        let (b, pb) = source(&mut set, job_token, 7, now);
        assert_eq!(set.len(), 2);
        // Reask only A; B stays due, A does not.
        set.mark_reasked(a, pa, None, now);
        let due = set.due(now);
        assert!(due.contains(&(b, pb)));
        assert!(!due.contains(&(a, pa)));
        set.remove(b, pb);
        assert_eq!(set.len(), 1);
        assert!(set.get(b, pb).is_none());
    }
}
