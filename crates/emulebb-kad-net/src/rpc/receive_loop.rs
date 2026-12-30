use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use emulebb_kad_proto::{KadPacket, NodeId};
use tracing::{debug, error, trace, warn};

use super::packet_info::{
    correlated_response_target, inbound_transport_mode, inspect_inbound_packet, is_publish_opcode,
    is_tracked_response_opcode, opcode_name, search_response_target,
    should_learn_sender_verify_key, should_log_unsolicited_opcode,
    tracked_request_opcode_for_response,
};
use super::{PendingEntry, ReceivedKadPacket, RpcManager};
use crate::error::NetError;
use crate::obfuscation::DecryptResult;
use crate::tracker::{PacketTrackerAction, PacketTrackerBucket, PacketTrackerKey};
use crate::wire_dump::{KadUdpDumpSummary, KadUdpOutcome, dump_kad_udp_packet};

impl RpcManager {
    /// Start the background receive loop. Returns the JoinHandle.
    /// The handle will run until the transport is closed or an unrecoverable error occurs.
    pub fn start(&self) -> tokio::task::JoinHandle<()> {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            loop {
                match inner.transport.recv_raw().await {
                    Ok((data, from)) => {
                        let received_at = tokio::time::Instant::now();
                        // WHY: A datagram from a blocked sender must not satisfy a
                        // pending request, teach an obfuscation key or reach eD2K.
                        if let IpAddr::V4(ip) = from.ip()
                            && inner.ip_filter.get().is_some_and(|filter| filter(ip))
                        {
                            trace!(%from, "shared UDP datagram rejected by IP policy");
                            continue;
                        }
                        let evidence_epoch = inner
                            .udp_probe_epoch
                            .load(std::sync::atomic::Ordering::SeqCst);
                        let peer_key_epoch = inner.obfuscation.peer_key_epoch();
                        let DecryptResult {
                            data: plain,
                            was_obfuscated,
                            sender_verify_key,
                            receiver_verify_key_valid,
                        } = inner.obfuscation.decrypt(from, &data);
                        debug!("packet from {} was_obfuscated={}", from, was_obfuscated);

                        // DNS-confusion hardening (oracle KademliaUDPListener.cpp:250):
                        // drop a Kad datagram whose SOURCE UDP port is 53 unless it
                        // carries a nonzero sender key. The encrypted envelope may
                        // contain an explicit zero, which stock still treats as no key.
                        if should_drop_sender_port_53(from, sender_verify_key) {
                            debug!("kad recv drop reason=sender_port_53 from={from}");
                            dump_kad_udp_packet(
                                "recv",
                                from,
                                &data,
                                &plain,
                                inbound_dump_summary(
                                    &plain,
                                    plain.get(1).copied(),
                                    was_obfuscated,
                                    sender_verify_key,
                                    receiver_verify_key_valid,
                                    Some("sender_port_53"),
                                    None,
                                ),
                            );
                            continue;
                        }

                        let packet = match KadPacket::decode(&plain) {
                            Ok(p) => p,
                            Err(e) => {
                                // Before treating this as a Kad decode failure,
                                // offer the raw datagram to a registered foreign
                                // handler (e.g. eD2k client UDP reask sharing the
                                // Kad port). If it consumes the datagram, this was
                                // never a Kad packet — skip the decode-failure path.
                                if let Some(handler) = inner.foreign_datagram_handler.get()
                                    && handler(&data, from)
                                {
                                    continue;
                                }
                                inner.observability.lock().record_decode_failure();
                                dump_kad_udp_packet(
                                    "recv",
                                    from,
                                    &data,
                                    &plain,
                                    inbound_dump_summary(
                                        &plain,
                                        plain.get(1).copied(),
                                        was_obfuscated,
                                        sender_verify_key,
                                        receiver_verify_key_valid,
                                        Some("decode_failed"),
                                        Some(e.to_string()),
                                    ),
                                );
                                trace!(
                                    from = %from,
                                    obfuscated = was_obfuscated,
                                    raw_len = data.len(),
                                    plain_len = plain.len(),
                                    error = %e,
                                    "dropped malformed Kad packet"
                                );
                                continue;
                            }
                        };

                        // Keep the socket alive for foreign eD2K client-UDP
                        // datagrams, but do not mutate Kad state or answer Kad
                        // packets after the operator pressed Stop.
                        if !inner.kad_enabled.load(std::sync::atomic::Ordering::SeqCst) {
                            debug!("kad recv drop reason=kad_stopped from={from}");
                            dump_kad_udp_packet(
                                "recv",
                                from,
                                &data,
                                &plain,
                                inbound_dump_summary(
                                    &plain,
                                    Some(packet.opcode()),
                                    was_obfuscated,
                                    sender_verify_key,
                                    receiver_verify_key_valid,
                                    Some("kad_stopped"),
                                    None,
                                ),
                            );
                            continue;
                        }

                        // WHY: stock updates Kad connection liveness before its
                        // flood/request tracker dispatch. Bootstrap completion is
                        // a different state and cannot substitute for this signal
                        // when eD2k peer identity is selected after Kad traffic.
                        *inner.last_contact_at.lock() = Some(std::time::Instant::now());

                        let response_opcode = packet.opcode();
                        let inbound = inspect_inbound_packet(&packet);

                        if let Some(target) = search_response_target(&packet)
                            && !inner.search_response_registry.contains(target, from)
                        {
                            inner
                                .observability
                                .lock()
                                .record_response_dropped_unrequested(response_opcode);
                            let mut dump_summary = inbound_dump_summary(
                                &plain,
                                Some(response_opcode),
                                was_obfuscated,
                                sender_verify_key,
                                receiver_verify_key_valid,
                                Some("unregistered_search_response"),
                                Some(format!("target={target}")),
                            );
                            dump_summary.tracker_bucket =
                                inbound.tracker_bucket.map(PacketTrackerBucket::label);
                            dump_kad_udp_packet("recv", from, &data, &plain, dump_summary);
                            debug!(
                                "kad recv dropping unregistered search response opcode={} from={} target={}",
                                opcode_name(response_opcode),
                                from,
                                target,
                            );
                            continue;
                        }

                        // Validate response correlation without consuming either
                        // request tracker. Rejected/spoofed replies must not spend
                        // the legitimate sender's flood budget or pending request.
                        let response_target = correlated_response_target(&packet);
                        let pending_correlation = {
                            let pending = inner.pending.lock();
                            // A dropped fanout can race the final budget check
                            // of another generation using the same endpoint.
                            if is_publish_opcode(response_opcode)
                                && response_target.is_some_and(|target| {
                                    inner.destinations.lock().is_retired(
                                        from.ip(),
                                        response_opcode,
                                        target,
                                    )
                                })
                            {
                                None
                            } else {
                                find_pending_correlation(
                                    &pending,
                                    from,
                                    response_opcode,
                                    response_target,
                                )
                            }
                        };
                        let tracked_correlation = if response_target.is_none() {
                            tracked_request_opcode_for_response(
                                &inner.outbound_tracker,
                                from.ip(),
                                response_opcode,
                                false,
                            )
                        } else {
                            None
                        };
                        if is_tracked_response_opcode(response_opcode)
                            && pending_correlation.is_none()
                            && tracked_correlation.is_none()
                        {
                            inner
                                .observability
                                .lock()
                                .record_response_dropped_unrequested(response_opcode);
                            let mut dump_summary = inbound_dump_summary(
                                &plain,
                                Some(response_opcode),
                                was_obfuscated,
                                sender_verify_key,
                                receiver_verify_key_valid,
                                Some("unrequested_response"),
                                None,
                            );
                            dump_summary.tracker_bucket =
                                inbound.tracker_bucket.map(PacketTrackerBucket::label);
                            dump_kad_udp_packet("recv", from, &data, &plain, dump_summary);
                            debug!(
                                "kad recv dropping-unrequested-response opcode={} from={} obfuscated={} sender_verify_key={}",
                                opcode_name(response_opcode),
                                from,
                                was_obfuscated,
                                sender_verify_key.unwrap_or_default(),
                            );
                            continue;
                        }

                        // LAN/loopback peers are exempt from the inbound flood
                        // guard: the anti-flood + per-IP ban is a public-network
                        // DoS protection (oracle treats LAN as trusted), and on a
                        // single host every local node shares one loopback IP, so
                        // throttling/banning by IP there would collapse all of
                        // them together. Public peers are still fully throttled.
                        let flood_exempt = is_lan_ip(from.ip());

                        // Drop everything from an IP previously flood-banned
                        // (oracle banned-client check), before any per-bucket
                        // accounting or handler dispatch.
                        if !flood_exempt && inner.tracker.lock().is_banned(from.ip()) {
                            inner.observability.lock().record_tracker_action(
                                inbound
                                    .tracker_bucket
                                    .unwrap_or(PacketTrackerBucket::Default),
                                PacketTrackerAction::MassiveDrop,
                            );
                            debug!(
                                "dropping Kad packet from flood-banned IP {} opcode={}",
                                from.ip(),
                                opcode_name(response_opcode),
                            );
                            let mut dump_summary = inbound_dump_summary(
                                &plain,
                                Some(response_opcode),
                                was_obfuscated,
                                sender_verify_key,
                                receiver_verify_key_valid,
                                Some("tracker_banned"),
                                None,
                            );
                            dump_summary.tracker_bucket = Some(
                                inbound
                                    .tracker_bucket
                                    .unwrap_or(PacketTrackerBucket::Default)
                                    .label(),
                            );
                            dump_summary.tracker_action = Some("banned_drop");
                            dump_kad_udp_packet("recv", from, &data, &plain, dump_summary);
                            continue;
                        }

                        if let Some(bucket) = inbound.tracker_bucket.filter(|_| !flood_exempt) {
                            let decision = inner.tracker.lock().record_with_attribution(
                                PacketTrackerKey {
                                    ip: from.ip(),
                                    bucket,
                                },
                                receiver_verify_key_valid,
                            );
                            inner
                                .observability
                                .lock()
                                .record_tracker_action(bucket, decision.action);
                            if !decision.allowed {
                                let drop_reason = match decision.action {
                                    PacketTrackerAction::Allow => None,
                                    PacketTrackerAction::Drop => Some("tracker_drop"),
                                    PacketTrackerAction::CapacityDrop => Some("tracker_capacity"),
                                    PacketTrackerAction::MassiveDrop => {
                                        Some("tracker_massive_drop")
                                    }
                                };
                                dump_kad_udp_packet(
                                    "recv",
                                    from,
                                    &data,
                                    &plain,
                                    KadUdpDumpSummary {
                                        request_id: None,
                                        protocol: plain.first().copied(),
                                        opcode: Some(response_opcode),
                                        opcode_name: Some(opcode_name(response_opcode)),
                                        raw_obfuscated: was_obfuscated,
                                        transport_mode: Some(inbound_transport_mode(
                                            was_obfuscated,
                                            receiver_verify_key_valid,
                                        )),
                                        requested_obfuscation: None,
                                        receiver_verify_key: None,
                                        sender_verify_key,
                                        receiver_verify_key_valid: Some(receiver_verify_key_valid),
                                        tracked_request_opcode: None,
                                        drop_reason,
                                        detail: None,
                                        outcome: KadUdpOutcome::Dropped,
                                        tracker_bucket: Some(bucket.label()),
                                        tracker_action: Some(decision.action.label()),
                                        tracker_observed_packets: Some(decision.observed_packets),
                                        tracker_max_packets: Some(decision.max_packets),
                                    },
                                );
                                warn!(
                                    "tracker-dropping {} opcode={} bucket={} action={} observed_packets={} max_packets={} window_ms={}",
                                    from.ip(),
                                    opcode_name(response_opcode),
                                    bucket.label(),
                                    decision.action.label(),
                                    decision.observed_packets,
                                    decision.max_packets,
                                    decision.window.as_millis(),
                                );
                                // bad_peer: the per-bucket anti-flood token limiter
                                // dropped this packet (uniform-diagnostics-v2 §3.4).
                                // repeatCount = packets observed in the window;
                                // windowSeconds = the limiter window.
                                let (bad_event, bad_behavior, bad_severity) = if matches!(
                                    decision.action,
                                    PacketTrackerAction::MassiveDrop
                                ) {
                                    ("anti_flood_ban", "anti_flood_ban", "high")
                                } else {
                                    ("anti_flood_drop", "anti_flood_drop", "medium")
                                };
                                crate::diag_event::bad_peer_kad_drop(
                                    bad_event,
                                    bad_severity,
                                    bad_behavior,
                                    // Shared canonical anti-flood `reason` string the
                                    // MFC oracle also emits (its kad_event flood
                                    // milestone reason). The machine action
                                    // (`drop`/`massive_drop`) stays in the bad_peer
                                    // body `action` field and in the rich udp dump's
                                    // `tracker_action`, so nothing is lost.
                                    "request-token-deficit",
                                    from,
                                    decision.observed_packets,
                                    decision.window.as_secs(),
                                );
                                if matches!(decision.action, PacketTrackerAction::MassiveDrop)
                                    && let Some(handler) = &inner.massive_flood_handler
                                {
                                    handler(from);
                                }
                                continue;
                            }
                        }

                        // Admission succeeded. Correlation may now be consumed.
                        let pending_reply = pending_correlation.and_then(|correlation| {
                            inner
                                .pending
                                .lock()
                                .remove(&correlation.id)
                                .map(|entry| (correlation.id, entry))
                        });
                        // WHY: a cancellation during admission invalidates a
                        // targeted reply before it can teach peer metadata.
                        if response_target.is_some() && pending_reply.is_none() {
                            continue;
                        }
                        if should_learn_sender_verify_key(response_opcode)
                            && let Some(sender_verify_key) = sender_verify_key
                        {
                            inner.obfuscation.register_peer_key_at_epoch(
                                from,
                                sender_verify_key,
                                peer_key_epoch,
                            );
                        }

                        // WHY: an admitted search result still carries only
                        // payload metadata. The routing owner publishes contact
                        // identity and version after accepting a contact update.
                        debug!(
                            "kad recv opcode={} from={} obfuscated={} receiver_key_valid={} sender_verify_key={} bucket={} peer_id={} peer_version={}",
                            opcode_name(response_opcode),
                            from,
                            was_obfuscated,
                            receiver_verify_key_valid,
                            sender_verify_key.unwrap_or_default(),
                            inbound
                                .tracker_bucket
                                .map(PacketTrackerBucket::label)
                                .unwrap_or("-"),
                            inbound
                                .peer_id
                                .map(|peer_id| peer_id.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            inbound
                                .kad_version
                                .map_or_else(|| "-".to_string(), |version| version.to_string()),
                        );

                        let mut detached_request_opcode = None;
                        let matched = pending_reply.and_then(|(id, mut entry)| {
                                let Some(tx) = entry.tx.take() else {
                                    detached_request_opcode = Some(entry.request_opcode);
                                    return None;
                                };
                                let age_ms = entry.created_at.elapsed().as_millis();
                                let matched_by_ip_only = entry.remote_addr != from;
                                debug!(
                                    "matched pending response: opcode=0x{:02X} from={}",
                                    response_opcode, from
                                );
                                if is_publish_opcode(entry.request_opcode)
                                    || is_publish_opcode(response_opcode)
                                {
                                    debug!(
                                        "kad publish pending match pending_id={} request_opcode={} response_opcode={} from={} age_ms={}",
                                        id,
                                        opcode_name(entry.request_opcode),
                                        opcode_name(response_opcode),
                                        from,
                                        age_ms,
                                    );
                                }
                                super::outbound::emit_rpc_terminal(
                                    id,
                                    &entry,
                                    Some(response_opcode),
                                    "response",
                                    None,
                                );
                                let _ = tx.send((ReceivedKadPacket {
                                    packet: packet.clone(),
                                    from,
                                    was_obfuscated,
                                    sender_verify_key,
                                    receiver_verify_key_valid,
                                    key_epoch: peer_key_epoch,
                                }, received_at));
                                Some((
                                    id,
                                    age_ms,
                                    entry.request_opcode,
                                    matched_by_ip_only,
                                ))
                        });

                        let tracked_request_opcode = if response_target.is_some() {
                            detached_request_opcode
                        } else {
                            tracked_request_opcode_for_response(
                                &inner.outbound_tracker,
                                from.ip(),
                                response_opcode,
                                true,
                            )
                            .or(tracked_correlation)
                        };
                        if matched.is_some() || tracked_request_opcode.is_some() {
                            *inner.matched_reply.lock() =
                                Some((evidence_epoch, tokio::time::Instant::now()));
                        }
                        let dump_request_opcode = matched
                            .map(|(_, _, request_opcode, _)| request_opcode)
                            .or(tracked_request_opcode)
                            .or(pending_correlation.map(|correlation| correlation.request_opcode));

                        let dump_summary = KadUdpDumpSummary {
                            request_id: matched.map(|(id, _, _, _)| id),
                            protocol: plain.first().copied(),
                            opcode: Some(response_opcode),
                            opcode_name: Some(opcode_name(response_opcode)),
                            raw_obfuscated: was_obfuscated,
                            transport_mode: Some(inbound_transport_mode(
                                was_obfuscated,
                                receiver_verify_key_valid,
                            )),
                            requested_obfuscation: None,
                            receiver_verify_key: None,
                            sender_verify_key,
                            receiver_verify_key_valid: Some(receiver_verify_key_valid),
                            tracked_request_opcode: dump_request_opcode.map(opcode_name),
                            drop_reason: None,
                            detail: None,
                            outcome: KadUdpOutcome::Accepted,
                            tracker_bucket: inbound.tracker_bucket.map(PacketTrackerBucket::label),
                            tracker_action: inbound.tracker_bucket.map(|_| "allow"),
                            tracker_observed_packets: None,
                            tracker_max_packets: None,
                        };

                        if is_publish_opcode(response_opcode) {
                            debug!(
                                "kad publish recv opcode={} from={} matched_pending={} matched_pending_id={} matched_age_ms={} matched_request_opcode={} matched_by_ip_only={} tracked_by_ip={} tracked_request_opcode={} obfuscated={} sender_verify_key={}",
                                opcode_name(response_opcode),
                                from,
                                matched.is_some(),
                                matched.map(|(id, _, _, _)| id).unwrap_or_default(),
                                matched.map(|(_, age_ms, _, _)| age_ms).unwrap_or_default(),
                                matched
                                    .map(|(_, _, request_opcode, _)| opcode_name(request_opcode))
                                    .unwrap_or("-"),
                                matched
                                    .map(|(_, _, _, matched_by_ip_only)| matched_by_ip_only)
                                    .unwrap_or(false),
                                tracked_request_opcode.is_some(),
                                tracked_request_opcode.map(opcode_name).unwrap_or("-"),
                                was_obfuscated,
                                sender_verify_key.unwrap_or_default(),
                            );
                        }

                        if matched.is_none() {
                            if is_tracked_response_opcode(response_opcode) {
                                inner
                                    .observability
                                    .lock()
                                    .record_response_matched_tracked(response_opcode);
                            } else {
                                inner
                                    .observability
                                    .lock()
                                    .record_response_accepted_unsolicited(response_opcode);
                            }
                            dump_kad_udp_packet("recv", from, &data, &plain, dump_summary);
                            if should_log_unsolicited_opcode(response_opcode) {
                                debug!(
                                    "kad recv unsolicited opcode={} from={} obfuscated={} sender_verify_key={} tracked_request_opcode={}",
                                    opcode_name(response_opcode),
                                    from,
                                    was_obfuscated,
                                    sender_verify_key.unwrap_or_default(),
                                    tracked_request_opcode.map(opcode_name).unwrap_or("-"),
                                );
                            }
                            debug!(
                                "unsolicited packet: opcode=0x{:02X} from={}",
                                response_opcode, from
                            );
                            let _ = inner.unsolicited_tx.send(ReceivedKadPacket {
                                packet,
                                from,
                                was_obfuscated,
                                sender_verify_key,
                                receiver_verify_key_valid,
                                key_epoch: peer_key_epoch,
                            });
                        } else {
                            inner
                                .observability
                                .lock()
                                .record_response_matched_pending(response_opcode);
                            dump_kad_udp_packet("recv", from, &data, &plain, dump_summary);
                        }
                    }
                    Err(NetError::ChannelClosed) => break,
                    Err(e) => {
                        if matches!(&e, NetError::Io(io_err) if io_err.raw_os_error() == Some(10054))
                        {
                            debug!(
                                "ignoring transient Windows UDP reset while receiving: {}",
                                e
                            );
                        } else {
                            error!("transport recv error: {}", e);
                        }
                    }
                }
            }
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingCorrelation {
    id: u64,
    request_opcode: u8,
}

fn find_pending_correlation(
    pending: &HashMap<u64, PendingEntry>,
    from: SocketAddr,
    response_opcode: u8,
    response_target: Option<NodeId>,
) -> Option<PendingCorrelation> {
    let candidates = pending.iter().filter(|(_, entry)| {
        entry.dispatched_at.is_some()
            && entry.expected_opcode == response_opcode
            && entry.response_target == response_target
            && entry.remote_addr.ip() == from.ip()
            && entry.is_live()
    });
    let exact = candidates
        .clone()
        .filter(|(_, entry)| entry.remote_addr == from)
        .min_by_key(|(id, entry)| (entry.dispatched_at, **id));
    let matched = exact.or_else(|| {
        let oldest = candidates
            .clone()
            .min_by_key(|(id, entry)| (entry.dispatched_at, **id))?;
        if response_target.is_some()
            && candidates
                .clone()
                .any(|(_, entry)| entry.remote_addr != oldest.1.remote_addr)
        {
            return None;
        }
        Some(oldest)
    });
    matched.map(|(id, entry)| PendingCorrelation {
        id: *id,
        request_opcode: entry.request_opcode,
    })
}

fn should_drop_sender_port_53(from: SocketAddr, sender_verify_key: Option<u32>) -> bool {
    from.port() == 53 && sender_verify_key.is_none_or(|key| key == 0)
}

fn inbound_dump_summary(
    plain: &[u8],
    opcode: Option<u8>,
    was_obfuscated: bool,
    sender_verify_key: Option<u32>,
    receiver_verify_key_valid: bool,
    drop_reason: Option<&'static str>,
    detail: Option<String>,
) -> KadUdpDumpSummary {
    KadUdpDumpSummary {
        request_id: None,
        protocol: plain.first().copied(),
        opcode,
        opcode_name: opcode.map(opcode_name),
        raw_obfuscated: was_obfuscated,
        transport_mode: Some(inbound_transport_mode(
            was_obfuscated,
            receiver_verify_key_valid,
        )),
        requested_obfuscation: None,
        receiver_verify_key: None,
        sender_verify_key,
        receiver_verify_key_valid: Some(receiver_verify_key_valid),
        tracked_request_opcode: None,
        drop_reason,
        detail,
        outcome: if drop_reason.is_some() {
            KadUdpOutcome::Dropped
        } else {
            KadUdpOutcome::Accepted
        },
        tracker_bucket: None,
        tracker_action: None,
        tracker_observed_packets: None,
        tracker_max_packets: None,
    }
}

/// Whether `ip` is a LAN/local address exempt from the public-network anti-flood
/// guard (loopback, RFC1918 private, link-local, or unspecified). On a single
/// host all local Kad nodes share one loopback IP, so per-IP throttling/banning
/// must not apply to them; only public peers are flood-tracked.
fn is_lan_ip(ip: std::net::IpAddr) -> bool {
    // IPv4-only client: a non-IPv4 source (never expected) is treated as public
    // and stays flood-tracked.
    if let std::net::IpAddr::V4(v4) = ip {
        v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
    } else {
        false
    }
}

#[cfg(test)]
mod lan_exempt_tests {
    use super::{inbound_dump_summary, is_lan_ip, should_drop_sender_port_53};
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn loopback_and_private_are_lan_public_is_not() {
        assert!(is_lan_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_lan_ip("192.168.1.10".parse::<IpAddr>().unwrap()));
        assert!(is_lan_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(is_lan_ip("169.254.1.1".parse::<IpAddr>().unwrap()));
        assert!(!is_lan_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
        assert!(!is_lan_ip("45.82.80.155".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn dropped_summary_keeps_exact_decode_context() {
        let summary = inbound_dump_summary(
            &[0xE4, 0x21, 0xAA],
            Some(0x21),
            true,
            Some(123),
            true,
            Some("decode_failed"),
            Some("exact codec error".to_string()),
        );

        assert_eq!(summary.protocol, Some(0xE4));
        assert_eq!(summary.opcode, Some(0x21));
        assert_eq!(summary.opcode_name, Some("KADEMLIA2_REQ"));
        assert!(summary.raw_obfuscated);
        assert_eq!(summary.sender_verify_key, Some(123));
        assert_eq!(summary.drop_reason, Some("decode_failed"));
        assert_eq!(summary.detail.as_deref(), Some("exact codec error"));
    }

    #[test]
    fn sender_port_53_requires_an_effective_nonzero_key() {
        let dns_source: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let normal_source: SocketAddr = "198.51.100.7:4672".parse().unwrap();

        assert!(should_drop_sender_port_53(dns_source, None));
        // Successful decryption represents an explicit encrypted trailer key as
        // `Some`; stock treats an explicit zero exactly like an absent key.
        assert!(should_drop_sender_port_53(dns_source, Some(0)));
        assert!(!should_drop_sender_port_53(dns_source, Some(1)));
        assert!(!should_drop_sender_port_53(normal_source, None));
    }
}
