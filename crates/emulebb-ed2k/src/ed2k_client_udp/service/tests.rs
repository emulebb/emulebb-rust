use super::*;
use crate::ed2k_client_udp::outbound::{OutboundReaskTarget, build_reask_ack_datagram};
use crate::reachability::{ReachabilityRuntimeAuthority, ReachabilityRuntimeLease};

const OUR_HASH: [u8; 16] = [0x10; 16];
const PEER_HASH: [u8; 16] = [0x55; 16];

fn file_hash() -> Ed2kHash {
    Ed2kHash::from_bytes([0xAB; 16])
}

fn peer_addr() -> SocketAddr {
    "198.51.100.7:4672".parse().unwrap()
}

fn peer_v4() -> (Ipv4Addr, u16) {
    (Ipv4Addr::new(198, 51, 100, 7), 4672)
}

/// The peer's TCP endpoint — core's lease key, distinct from the UDP routing
/// endpoint so tests catch a release addressed to the wrong keyspace.
fn peer_lease_v4() -> (Ipv4Addr, u16) {
    (Ipv4Addr::new(198, 51, 100, 7), 4662)
}

#[cfg(feature = "packet-diagnostics")]
fn diagnostic_identity() -> ReaskDiagnosticIdentity {
    ReaskDiagnosticIdentity {
        peer_endpoint: peer_lease_v4(),
        peer_hash: Some(PEER_HASH),
        source_udp_endpoint: peer_v4(),
        source_udp_version: 4,
        should_crypt: true,
        low_id: false,
        buddy_endpoint: None,
        buddy_id: None,
    }
}

fn service() -> (ReaskService, ReachabilityRuntimeLease) {
    let authority = ReachabilityRuntimeAuthority::new();
    let public_ip = authority.reader();
    let lease = authority.begin_runtime();
    lease
        .writer()
        .set_fallback_public_ip(Ipv4Addr::new(203, 0, 113, 9));
    (ReaskService::new(OUR_HASH, 4, public_ip), lease)
}

fn admitted_job() -> (emulebb_metadata::MetadataStore, emulebb_metadata::JobToken) {
    admitted_for_file(file_hash())
}

fn admitted_for_file(
    hash: Ed2kHash,
) -> (emulebb_metadata::MetadataStore, emulebb_metadata::JobToken) {
    let store = emulebb_metadata::MetadataStore::in_memory().unwrap();
    let token = store
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "reask.bin".to_owned(),
            expected_size_bytes: Some(16),
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: crate::ed2k_transfer::ED2K_PART_SIZE,
        })
        .unwrap()
        .job
        .token;
    (store, token)
}

fn register(
    svc: &mut ReaskService,
    now: Instant,
) -> (emulebb_metadata::MetadataStore, emulebb_metadata::JobToken) {
    let (store, token) = admitted_job();
    let src = ReaskSource::new(token, peer_v4(), file_hash(), 4, now)
        .with_lease_endpoint(peer_lease_v4())
        .with_obfuscation(PEER_HASH, true);
    svc.register_source(file_hash(), src);
    (store, token)
}

#[test]
fn tick_originates_buddy_callback_udp_for_a_low_id_buddy_source() {
    use super::super::codec::{OP_REASKCALLBACKUDP, decode_reask_callback_udp};
    use super::super::state::ReaskSource;

    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let source_endpoint = (Ipv4Addr::new(198, 51, 100, 50), 4672);
    let buddy_endpoint = (Ipv4Addr::new(203, 0, 113, 80), 5000);
    let buddy_id = [0x99u8; 16];
    let (_job_store, job_token) = admitted_job();
    let src = ReaskSource::new(job_token, source_endpoint, file_hash(), 4, now).with_buddy(
        true,
        Some(buddy_endpoint),
        Some(buddy_id),
    );
    svc.register_source(file_hash(), src);

    let out = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: Some(vec![true, false]),
        complete_source_count: 4,
    });
    assert_eq!(out.send.len(), 1);
    let send = &out.send[0];
    assert_eq!(
        send.destination,
        SocketAddr::new(buddy_endpoint.0.into(), buddy_endpoint.1)
    );
    assert_eq!(send.source_endpoint, source_endpoint);
    let datagram = &send.datagram;
    assert_eq!(datagram.bytes[0], 0xC5);
    assert_eq!(datagram.bytes[1], OP_REASKCALLBACKUDP);
    assert_eq!(datagram.opcode, OP_REASKCALLBACKUDP);
    assert!(!datagram.obfuscated);
    let decoded = decode_reask_callback_udp(&datagram.payload).unwrap();
    assert_eq!(decoded.buddy_id.0, buddy_id);
    assert_eq!(decoded.file_hash, file_hash());
    assert!(svc.mark_reask_sent(send.source_endpoint, send.request_part_status.clone(), now));
    let next = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(next.send.is_empty());
}

#[test]
fn tick_routes_the_ack_only_after_the_send_is_confirmed() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);

    let out = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: Some(vec![true, false]),
        complete_source_count: 1,
    });
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].destination, peer_addr());
    assert_eq!(out.send[0].source_endpoint, peer_v4());

    let ack = build_reask_ack_datagram(
        None,
        12,
        4,
        &OutboundReaskTarget {
            dest_user_hash: OUR_HASH,
            our_public_ip: peer_v4().0.octets(),
            obfuscate: true,
        },
    );
    assert_eq!(
        svc.handle_inbound(&ack, peer_addr(), now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
    );
    assert!(svc.mark_reask_sent(
        out.send[0].source_endpoint,
        out.send[0].request_part_status.clone(),
        now
    ));
    let outcome = svc.handle_inbound(&ack, peer_addr(), now);
    assert_eq!(
        outcome,
        ReaskInboundOutcome::RoutedReply {
            job_token: _job_token,
            file_hash: file_hash(),
            endpoint: peer_v4(),
            lease_endpoint: peer_lease_v4(),
            lease_id: None,
            low_id: false,
            source_user_hash: Some(PEER_HASH),
            ack_part_status: Some(ReaskAckPartStatus::CompleteSource),
            request_part_status: Some(vec![true, false]),
            #[cfg(feature = "packet-diagnostics")]
            diagnostic_identity: diagnostic_identity(),
            #[cfg(feature = "packet-diagnostics")]
            request_pending_after: false,
            #[cfg(feature = "packet-diagnostics")]
            remote_queue_full_after: false,
            #[cfg(feature = "packet-diagnostics")]
            udp_total_after: 1,
            #[cfg(feature = "packet-diagnostics")]
            udp_failed_after: 0,
            #[cfg(feature = "packet-diagnostics")]
            next_reask_scheduled: true,
            #[cfg(feature = "packet-diagnostics")]
            source_retained_after: true,
            action: ReaskAction::UpdatedRank(12),
        }
    );
}

#[test]
fn rank_only_ack_uses_the_version_of_the_pending_source() {
    use crate::ed2k_wire::OP_EMULEPROT;

    let (_job_store, job_token) = admitted_job();
    let now = Instant::now();
    for version in 1..=3 {
        let (mut svc, _reachability) = service();
        svc.register_source(
            file_hash(),
            ReaskSource::new(job_token, peer_v4(), file_hash(), version, now),
        );
        assert!(svc.mark_reask_sent(peer_v4(), None, now));

        // A fresh advertisement at this endpoint must not reinterpret the
        // already sent request as v4.
        svc.register_source(
            file_hash(),
            ReaskSource::new(job_token, peer_v4(), file_hash(), 4, now),
        );
        let short_ack = [OP_EMULEPROT, super::super::codec::OP_REASKACK, 12];
        assert!(matches!(
            svc.handle_inbound(&short_ack, peer_addr(), now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(
                InboundReaskParseError::Malformed { .. }
            ))
        ));
        let ack = build_reask_ack_datagram(
            None,
            12,
            version,
            &OutboundReaskTarget {
                dest_user_hash: OUR_HASH,
                our_public_ip: peer_v4().0.octets(),
                obfuscate: true,
            },
        );
        assert!(matches!(
            svc.handle_inbound(&ack, peer_addr(), now),
            ReaskInboundOutcome::RoutedReply {
                ack_part_status: Some(ReaskAckPartStatus::NotIncluded),
                action: ReaskAction::UpdatedRank(12),
                ..
            }
        ));
        assert_eq!(
            svc.handle_inbound(&ack, peer_addr(), now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
        );
    }
}

#[test]
fn exact_boundary_ack_matches_the_sent_wire_count() {
    use crate::ed2k_transfer::ED2K_PART_SIZE;

    let (_store, token) = admitted_job();
    let now = Instant::now();
    let target = OutboundReaskTarget {
        dest_user_hash: OUR_HASH,
        our_public_ip: peer_v4().0.octets(),
        obfuscate: false,
    };
    for (physical_count, buddy_relay, wide_bitmap) in [
        (2, false, false),
        (2, true, false),
        (8, false, false),
        (8, true, true),
    ] {
        let (mut svc, _reachability) = service();
        let buddy = (Ipv4Addr::new(203, 0, 113, 80), 5000);
        svc.register_source(
            file_hash(),
            ReaskSource::new(token, peer_v4(), file_hash(), 4, now).with_buddy(
                buddy_relay,
                buddy_relay.then_some(buddy),
                buddy_relay.then_some([0x99; 16]),
            ),
        );
        let size = physical_count as u64 * ED2K_PART_SIZE;
        let local_parts = vec![false; physical_count];
        let offered = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
            file_size: Some(size),
            part_status: Some(local_parts.clone()),
            complete_source_count: 0,
        });
        let send = &offered.send[0];
        let dest = if buddy_relay {
            SocketAddr::new(buddy.0.into(), buddy.1)
        } else {
            peer_addr()
        };
        assert_eq!(send.destination, dest);
        assert!(svc.mark_reask_sent(send.source_endpoint, send.request_part_status.clone(), now));

        let remote_parts = vec![true; physical_count];
        let invalid = build_reask_ack_datagram(Some(&remote_parts), 12, 4, &target);
        assert!(matches!(
            svc.handle_inbound(&invalid, peer_addr(), now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(
                InboundReaskParseError::Malformed { .. }
            ))
        ));

        let mut valid = super::super::outbound::build_reask_ack_packet(
            Some(size),
            Some(&remote_parts),
            12,
            4,
            &target,
        )
        .bytes;
        if wide_bitmap {
            // Some writers store the virtual EOF bit in an extra byte.
            valid.insert(valid.len() - size_of::<u16>(), 1);
        }
        assert!(matches!(
            svc.handle_inbound(&valid, peer_addr(), now),
            ReaskInboundOutcome::RoutedReply {
                ack_part_status: Some(status),
                request_part_status: Some(sent_parts),
                action: ReaskAction::UpdatedRank(12),
                ..
            } if status.wire_part_count() == Some(physical_count + 1) && sent_parts == local_parts
        ));
    }
}

#[test]
fn v4_ack_rejects_a_nonzero_part_count_mismatch_without_consuming_pending() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let out = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: Some(vec![false, false]),
        complete_source_count: 0,
    });
    assert!(svc.mark_reask_sent(
        out.send[0].source_endpoint,
        out.send[0].request_part_status.clone(),
        now
    ));

    let wrong = build_reask_ack_datagram(
        Some(&[true, false, true]),
        12,
        4,
        &OutboundReaskTarget {
            dest_user_hash: OUR_HASH,
            our_public_ip: peer_v4().0.octets(),
            obfuscate: true,
        },
    );
    assert!(matches!(
        svc.handle_inbound(&wrong, peer_addr(), now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(
            InboundReaskParseError::Malformed { .. }
        ))
    ));

    let valid = build_reask_ack_datagram(
        Some(&[true, false]),
        12,
        4,
        &OutboundReaskTarget {
            dest_user_hash: OUR_HASH,
            our_public_ip: peer_v4().0.octets(),
            obfuscate: true,
        },
    );
    assert!(matches!(
        svc.handle_inbound(&valid, peer_addr(), now),
        ReaskInboundOutcome::RoutedReply {
            job_token,
            ack_part_status: Some(ReaskAckPartStatus::Bitmap(parts)),
            request_part_status: Some(request_parts),
            action: ReaskAction::UpdatedRank(12),
            ..
        } if job_token == _job_token && parts == vec![true, false] && request_parts == vec![false, false]
    ));
}

#[test]
fn denied_slot_suppresses_new_udp_sends_only() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let out = svc.tick_paced(now, Duration::from_secs(20), |_| None);
    assert!(out.send.is_empty());

    let out = svc.tick_paced(now, Duration::from_secs(20), |_| {
        Some(TransferReaskInfo {
            file_size: None,
            part_status: Some(vec![true, false]),
            complete_source_count: 1,
        })
    });
    assert_eq!(out.send.len(), 1);
}

#[test]
fn unsolicited_reply_without_pending_is_ignored() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let ack = build_reask_ack_datagram(
        None,
        1,
        4,
        &OutboundReaskTarget {
            dest_user_hash: OUR_HASH,
            our_public_ip: peer_v4().0.octets(),
            obfuscate: true,
        },
    );
    assert_eq!(
        svc.handle_inbound(&ack, peer_addr(), now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
    );
}

#[test]
fn port_change_routes_all_three_reply_variants_to_the_original_source() {
    use super::super::codec::{OP_FILENOTFOUND, OP_QUEUEFULL, OP_REASKACK};
    use crate::ed2k_wire::OP_EMULEPROT;

    let now = Instant::now();
    let changed = SocketAddr::from((peer_v4().0, 5700));
    let unrelated = (Ipv4Addr::new(198, 51, 100, 8), 5700);
    let (_store, unrelated_job) = admitted_job();
    let unrelated_hash = Ed2kHash([0xBC; 16]);
    for (packet, expected) in [
        (
            &[OP_EMULEPROT, OP_REASKACK, 29, 0][..],
            ReaskAction::UpdatedRank(29),
        ),
        (&[OP_EMULEPROT, OP_QUEUEFULL][..], ReaskAction::QueueFull),
        (
            &[OP_EMULEPROT, OP_FILENOTFOUND][..],
            ReaskAction::DropSource,
        ),
    ] {
        let (mut svc, _reachability) = service();
        let (_store, job) = admitted_job();
        svc.register_source(
            file_hash(),
            ReaskSource::new(job, peer_v4(), file_hash(), 3, now)
                .with_lease_endpoint(peer_lease_v4())
                .with_obfuscation(PEER_HASH, false),
        );
        svc.register_source(
            unrelated_hash,
            ReaskSource::new(unrelated_job, unrelated, unrelated_hash, 4, now),
        );
        assert!(svc.mark_reask_sent(unrelated, None, now));
        assert_eq!(
            svc.handle_inbound(packet, changed, now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
        );
        assert!(svc.mark_reask_sent(peer_v4(), None, now));
        let routed = svc.handle_inbound(packet, changed, now);
        assert!(matches!(
            routed,
            ReaskInboundOutcome::RoutedReply {
                job_token,
                file_hash: routed_hash,
                endpoint,
                lease_endpoint,
                source_user_hash: Some(PEER_HASH),
                action,
                ..
            } if job_token == job && routed_hash == file_hash() && endpoint == peer_v4()
                && lease_endpoint == peer_lease_v4() && action == expected
        ));
        if expected == ReaskAction::DropSource {
            assert!(!svc.per_file.contains_key(&file_hash()));
            assert!(!svc.endpoint_index.contains_key(&peer_v4()));
            assert!(svc.source(peer_v4()).is_none());
        } else {
            let set = &svc.per_file[&file_hash()];
            assert!(set.pending_reask(peer_v4().0, peer_v4().1).is_none());
            let source = set.get(peer_v4().0, peer_v4().1).unwrap();
            assert_eq!(source.remote_queue_full, expected == ReaskAction::QueueFull);
        }
        assert!(
            svc.per_file[&unrelated_hash]
                .pending_reask(unrelated.0, unrelated.1)
                .is_some()
        );
        assert!(matches!(
            svc.handle_inbound(packet, changed, now),
            ReaskInboundOutcome::Ignored(_)
        ));
    }
}

#[test]
fn exact_endpoint_outranks_port_fallback_even_when_only_the_other_peer_is_pending() {
    use super::super::codec::{OP_FILENOTFOUND, OP_QUEUEFULL, OP_REASKACK};
    use crate::ed2k_wire::OP_EMULEPROT;

    let now = Instant::now();
    let second = (peer_v4().0, 5701);
    let second_hash = Ed2kHash([0xBC; 16]);
    let changed = SocketAddr::from((peer_v4().0, 5702));
    let unrelated = (Ipv4Addr::new(198, 51, 100, 9), 5702);
    let unrelated_hash = Ed2kHash([0xBD; 16]);
    let (_store, second_job) = admitted_job();
    let (_other_store, unrelated_job) = admitted_job();
    // Both peers use v4. A zero part count precedes the rank in an ACK.
    for (packet, expected) in [
        (
            &[OP_EMULEPROT, OP_REASKACK, 0, 0, 29, 0][..],
            ReaskAction::UpdatedRank(29),
        ),
        (&[OP_EMULEPROT, OP_QUEUEFULL][..], ReaskAction::QueueFull),
        (
            &[OP_EMULEPROT, OP_FILENOTFOUND][..],
            ReaskAction::DropSource,
        ),
    ] {
        let (mut svc, _reachability) = service();
        let (_first_store, first_job) = register(&mut svc, now);
        svc.register_source(
            second_hash,
            ReaskSource::new(second_job, second, second_hash, 4, now),
        );
        svc.register_source(
            unrelated_hash,
            ReaskSource::new(unrelated_job, unrelated, unrelated_hash, 4, now),
        );
        assert!(svc.mark_reask_sent(peer_v4(), None, now));
        assert!(svc.mark_reask_sent(unrelated, None, now));

        let unchanged = |svc: &ReaskService, endpoint, pending| {
            let source = svc.source(endpoint).expect("registered source");
            let set = &svc.per_file[&source.file_hash];
            assert_eq!(set.pending_reask(endpoint.0, endpoint.1).is_some(), pending);
            assert!(!source.remote_queue_full);
            assert!(source.last_rank.is_none());
        };
        // Stock chooses among all registered peers before testing whether a
        // request is pending. Even the sole pending peer cannot claim this.
        assert_eq!(
            svc.handle_inbound(packet, changed, now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::AmbiguousSourceIp)
        );
        assert_eq!(
            svc.handle_inbound(packet, SocketAddr::from(second), now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
        );
        unchanged(&svc, peer_v4(), true);
        unchanged(&svc, second, false);
        unchanged(&svc, unrelated, true);
        assert!(svc.mark_reask_sent(second, None, now));
        assert_eq!(
            svc.handle_inbound(packet, changed, now),
            ReaskInboundOutcome::Ignored(ReaskIgnoredReason::AmbiguousSourceIp)
        );
        unchanged(&svc, peer_v4(), true);
        unchanged(&svc, second, true);
        assert!(matches!(
            svc.handle_inbound(packet, peer_addr(), now),
            ReaskInboundOutcome::RoutedReply { job_token, endpoint, lease_endpoint, action, .. }
                if endpoint == peer_v4() && lease_endpoint == peer_lease_v4()
                    && job_token == first_job && action == expected
        ));
        unchanged(&svc, second, true);
        unchanged(&svc, unrelated, true);
    }
}

#[test]
fn retired_reask_cannot_settle_a_different_peer_behind_the_same_ip() {
    use super::super::codec::{OP_FILENOTFOUND, OP_QUEUEFULL, OP_REASKACK};
    use crate::ed2k_wire::OP_EMULEPROT;

    let retired = (peer_v4().0, 5701);
    let changed = (peer_v4().0, 5702);
    let earlier = Instant::now();
    let now = earlier + Duration::from_secs(1);
    let file = Ed2kHash([0xbc; 16]);
    let (store, old) = admitted_job();
    let (_other_store, other) = admitted_for_file(file);
    let next = store
        .begin_download_job_execution(old, None)
        .unwrap()
        .unwrap()
        .token;
    let gone = [OP_EMULEPROT, OP_FILENOTFOUND];
    let full = [OP_EMULEPROT, OP_QUEUEFULL];
    let rank = [OP_EMULEPROT, OP_REASKACK, 0, 0, 29, 0];
    for end_job in [false, true] {
        let (mut svc, _reachability) = service();
        let (retired_file, previous) = if end_job {
            (file_hash(), old)
        } else {
            (file, other)
        };
        svc.register_source(
            retired_file,
            ReaskSource::new(previous, retired, retired_file, 4, earlier),
        );
        svc.register_source(
            file_hash(),
            ReaskSource::new(next, peer_v4(), file_hash(), 4, now)
                .with_lease_endpoint(peer_lease_v4()),
        );
        assert!(svc.mark_reask_sent(retired, None, earlier));
        assert!(svc.mark_reask_sent(peer_v4(), None, now));
        if end_job {
            svc.retire_execution(old, |source| assert_eq!(source.endpoint, retired));
        } else {
            assert!(svc.remove_source(retired.0, retired.1).is_some());
        }
        assert_eq!(svc.source_count(), 1);
        assert!(svc.source(retired).is_none());
        for from in [retired, changed] {
            for packet in [&gone[..], &full, &rank] {
                assert_eq!(
                    svc.handle_inbound(
                        packet,
                        SocketAddr::from(from),
                        earlier + REASK_REPLY_TIMEOUT
                    ),
                    ReaskInboundOutcome::Ignored(ReaskIgnoredReason::AmbiguousSourceIp),
                    "late reply settled the surviving request"
                );
            }
        }
        let survivor = svc.source(peer_v4()).unwrap();
        assert_eq!(survivor.job_token, next);
        assert_eq!(survivor.last_rank, None);
        assert!(!survivor.remote_queue_full);
        let (from, received) = if end_job {
            // A port change is safe again as soon as the earlier window ends.
            (
                SocketAddr::from(changed),
                earlier + REASK_REPLY_TIMEOUT + Duration::from_millis(1),
            )
        } else {
            (peer_addr(), earlier + REASK_REPLY_TIMEOUT)
        };
        assert!(matches!(
            svc.handle_inbound(&rank, from, received),
            ReaskInboundOutcome::RoutedReply { job_token, endpoint, lease_endpoint,
                action: ReaskAction::UpdatedRank(29), .. }
                if endpoint == peer_v4() && lease_endpoint == peer_lease_v4() && job_token == next
        ));
    }
}

#[test]
fn retired_reask_keeps_only_the_original_reply_window_across_endpoint_reuse() {
    use super::super::codec::OP_FILENOTFOUND;
    use crate::ed2k_wire::OP_EMULEPROT;

    let now = Instant::now();
    let deadline = now + REASK_REPLY_TIMEOUT;
    let (mut svc, _reachability) = service();
    let (_store, _) = register(&mut svc, now);
    assert!(svc.mark_reask_sent(peer_v4(), None, now));
    let gone = [OP_EMULEPROT, OP_FILENOTFOUND];
    assert!(matches!(
        svc.handle_inbound(&gone, peer_addr(), now),
        ReaskInboundOutcome::RoutedReply {
            action: ReaskAction::DropSource,
            ..
        }
    ));
    let next = Ed2kHash([0xee; 16]);
    let (_next_store, token) = admitted_for_file(next);
    svc.register_source(next, ReaskSource::new(token, peer_v4(), next, 4, now));
    let info = |_: &Ed2kHash| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    };
    assert!(svc.due_file_hashes(deadline).is_empty());
    assert!(
        svc.tick(deadline, REASK_REPLY_TIMEOUT, info)
            .send
            .is_empty()
    );
    assert_eq!(
        svc.handle_inbound(&gone, peer_addr(), deadline),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
    );
    let later = deadline + Duration::from_millis(1);
    assert_eq!(svc.due_file_hashes(later), vec![next]);
    let out = svc.tick(later, REASK_REPLY_TIMEOUT, info);
    assert!(out.timed_out.is_empty());
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].source_endpoint, peer_v4());
    assert_eq!(svc.source(peer_v4()).unwrap().udp_failed, 0);
}

#[test]
fn retired_reask_pressure_defers_only_unsent_work_without_charging_a_timeout() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_store, token) = admitted_job();
    let info = |_: &Ed2kHash| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    };
    for i in 0..=MAX_REPLY_WINDOWS {
        let endpoint = (peer_v4().0, 6000 + u16::try_from(i).unwrap());
        svc.register_source(
            file_hash(),
            ReaskSource::new(token, endpoint, file_hash(), 3, now),
        );
    }
    let out = svc.tick(now, REASK_REPLY_TIMEOUT, info);
    assert_eq!(out.send.len(), MAX_REPLY_WINDOWS);
    for send in out.send {
        let (ip, port) = send.source_endpoint;
        assert!(svc.mark_reask_sent((ip, port), None, now));
        assert!(svc.remove_source(ip, port).is_some());
    }
    assert_eq!(svc.source_count(), 1);
    assert!(svc.due_file_hashes(now).is_empty());
    let deferred = svc.tick_paced(now, REASK_REPLY_TIMEOUT, |_| panic!("no global slot"));
    assert!(deferred.send.is_empty());
    assert!(svc.tick(now, REASK_REPLY_TIMEOUT, info).send.is_empty());
    let out = svc.tick(
        now + REASK_REPLY_TIMEOUT + Duration::from_millis(1),
        REASK_REPLY_TIMEOUT,
        info,
    );
    assert!(out.timed_out.is_empty());
    assert_eq!(out.send.len(), 1);
    assert_eq!(
        svc.source(out.send[0].source_endpoint).unwrap().udp_failed,
        0
    );
    assert!(svc.reply_windows.is_empty());
}

#[test]
fn changed_port_cannot_retire_a_reask_after_its_deadline() {
    use super::super::codec::OP_FILENOTFOUND;
    use crate::ed2k_wire::OP_EMULEPROT;

    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_store, job) = register(&mut svc, now);
    assert!(svc.mark_reask_sent(peer_v4(), None, now));
    assert_eq!(
        svc.handle_inbound(
            &[OP_EMULEPROT, OP_FILENOTFOUND],
            SocketAddr::from((peer_v4().0, 5700)),
            now + REASK_REPLY_TIMEOUT + Duration::from_millis(1),
        ),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
    );
    assert_eq!(svc.source_token(peer_v4()), Some(job));
    assert!(
        svc.per_file[&file_hash()]
            .pending_reask(peer_v4().0, peer_v4().1)
            .is_some()
    );
}

#[test]
fn inbound_file_ping_is_handed_back_for_the_caller_to_answer() {
    use crate::ed2k_client_udp::outbound::build_reask_file_ping_datagram;
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let ping = build_reask_file_ping_datagram(
        &file_hash(),
        None,
        0,
        1,
        &OutboundReaskTarget {
            dest_user_hash: OUR_HASH,
            our_public_ip: peer_v4().0.octets(),
            obfuscate: true,
        },
    );
    match svc.handle_inbound(&ping, peer_addr(), now) {
        ReaskInboundOutcome::AnswerNeeded { body, from } => {
            assert_eq!(body, file_hash().0);
            assert_eq!(from, peer_addr());
        }
        other => panic!("expected AnswerNeeded, got {other:?}"),
    }
}

#[test]
fn file_not_found_drops_source_and_clears_routing() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let out = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(svc.mark_reask_sent(
        out.send[0].source_endpoint,
        out.send[0].request_part_status.clone(),
        now
    ));
    let fnf = vec![0xC5u8, 0x92];
    // A legacy response to the companion reaches this UDP socket first.
    // It must leave the real reask and source intact for the next reply.
    let ignored = svc.handle_inbound_with_control(&fnf, peer_addr(), now, |ip| {
        assert_eq!(std::net::IpAddr::V4(ip), peer_addr().ip());
        true
    });
    assert_eq!(
        ignored,
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::CallbackControlReply)
    );
    let outcome = svc.handle_inbound(&fnf, peer_addr(), now);
    assert_eq!(
        outcome,
        ReaskInboundOutcome::RoutedReply {
            job_token: _job_token,
            file_hash: file_hash(),
            endpoint: peer_v4(),
            lease_endpoint: peer_lease_v4(),
            lease_id: None,
            low_id: false,
            source_user_hash: Some(PEER_HASH),
            ack_part_status: None,
            request_part_status: None,
            #[cfg(feature = "packet-diagnostics")]
            diagnostic_identity: diagnostic_identity(),
            #[cfg(feature = "packet-diagnostics")]
            request_pending_after: false,
            #[cfg(feature = "packet-diagnostics")]
            remote_queue_full_after: false,
            #[cfg(feature = "packet-diagnostics")]
            udp_total_after: 0,
            #[cfg(feature = "packet-diagnostics")]
            udp_failed_after: 0,
            #[cfg(feature = "packet-diagnostics")]
            next_reask_scheduled: false,
            #[cfg(feature = "packet-diagnostics")]
            source_retained_after: false,
            action: ReaskAction::DropSource,
        }
    );
    assert_eq!(svc.source_count(), 0);
    assert_eq!(
        svc.handle_inbound(&fnf, peer_addr(), now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnregisteredEndpoint)
    );
}

#[test]
fn inbound_callback_udp_is_handed_back_for_buddy_relay() {
    use crate::ed2k_client_udp::outbound::build_reask_callback_udp_datagram;
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let buddy_id = Ed2kHash::from_bytes([0x77; 16]);
    let datagram =
        build_reask_callback_udp_datagram(&buddy_id, &file_hash(), Some(&[true, false]), 3, 4);
    match svc.handle_inbound(&datagram, peer_addr(), now) {
        ReaskInboundOutcome::BuddyRelay { callback, from } => {
            assert_eq!(callback.buddy_id, buddy_id);
            assert_eq!(callback.file_hash, file_hash());
            assert_eq!(from, peer_addr());
        }
        other => panic!("expected BuddyRelay, got {other:?}"),
    }
}

#[test]
fn inbound_direct_callback_req_is_handed_back_for_connect_out() {
    use crate::ed2k_client_udp::codec::OP_DIRECTCALLBACKREQ;
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let mut body = Vec::new();
    body.extend_from_slice(&4662u16.to_le_bytes());
    body.extend_from_slice(&PEER_HASH);
    body.push(0x01);
    let mut datagram = vec![0xC5u8, OP_DIRECTCALLBACKREQ];
    datagram.extend_from_slice(&body);
    match svc.handle_inbound(&datagram, peer_addr(), now) {
        ReaskInboundOutcome::DirectCallbackReq { req, from } => {
            assert_eq!(req.tcp_port, 4662);
            assert_eq!(req.user_hash, PEER_HASH);
            assert_eq!(from, peer_addr());
        }
        other => panic!("expected DirectCallbackReq, got {other:?}"),
    }
}

#[test]
fn junk_and_non_ipv4_are_ignored() {
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    assert_eq!(
        svc.handle_inbound(&[0x42; 30], peer_addr(), now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::Parse(
            InboundReaskParseError::Undecodable
        ))
    );
    let v6: SocketAddr = "[2001:db8::1]:4672".parse().unwrap();
    assert_eq!(
        svc.handle_inbound(&[0xC5, 0x93], v6, now),
        ReaskInboundOutcome::Ignored(ReaskIgnoredReason::NonIpv4)
    );
}

#[test]
fn mark_no_needed_parts_routes_by_endpoint_and_doubles_the_cadence() {
    use crate::ed2k_client_udp::state::FILE_REASK_TIME;
    let now = Instant::now();
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let (ip, port) = peer_v4();

    assert!(svc.mark_no_needed_parts(ip, port, now));
    // Not due at the single interval: no ping goes out.
    let out = svc.tick(now + FILE_REASK_TIME, Duration::from_secs(20), |_| {
        TransferReaskInfo {
            file_size: None,
            part_status: None,
            complete_source_count: 0,
        }
    });
    assert!(out.send.is_empty());
    // Due after the doubled interval (oracle FILEREASKTIME * 2).
    let out = svc.tick(now + FILE_REASK_TIME * 2, Duration::from_secs(20), |_| {
        TransferReaskInfo {
            file_size: None,
            part_status: None,
            complete_source_count: 0,
        }
    });
    assert_eq!(out.send.len(), 1);
    // Unknown endpoint is a no-op.
    assert!(!svc.mark_no_needed_parts(Ipv4Addr::new(198, 51, 100, 99), port, now));
}

#[test]
fn timed_out_reask_surfaces_in_tick_output() {
    let now = Instant::now();
    let timeout = Duration::from_secs(20);
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);
    let sent = svc.tick(now, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(svc.mark_reask_sent(
        sent.send[0].source_endpoint,
        sent.send[0].request_part_status.clone(),
        now
    ));
    let later = now + timeout + Duration::from_secs(1);
    let out = svc.tick(later, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(out.timed_out.len(), 1);
    assert_eq!(out.timed_out[0].0, peer_addr());
}

#[test]
fn abandoned_staged_send_stays_due_without_remote_timeout_accounting() {
    let now = Instant::now();
    let timeout = Duration::from_secs(20);
    let (mut svc, _reachability) = service();
    let (_job_store, _job_token) = register(&mut svc, now);

    let abandoned = svc.tick(now, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(abandoned.send.len(), 1);

    let retry = svc.tick(now + timeout + Duration::from_secs(1), timeout, |_| {
        TransferReaskInfo {
            file_size: None,
            part_status: None,
            complete_source_count: 0,
        }
    });
    assert!(retry.timed_out.is_empty());
    assert_eq!(retry.send.len(), 1);
    assert_eq!(retry.send[0].source_endpoint, peer_v4());
}
