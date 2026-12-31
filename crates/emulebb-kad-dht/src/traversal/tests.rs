use super::*;
use emulebb_kad_net::MockTransport;
use emulebb_kad_net::{ObfuscationLayer, RpcConfig};
use emulebb_kad_proto::constants::OP_KADEMLIAHEADER;
use emulebb_kad_proto::{CallbackReq, Ed2kHash, packet::SearchRes};
use emulebb_kad_proto::{KadPacket, NodeId};
use std::sync::Arc;

mod progress;

#[test]
fn test_traversal_kind_clone() {
    let k = TraversalKind::FindNode;
    let _ = k;
    let k2 = TraversalKind::Keyword {
        request: SearchKeyReq {
            target: NodeId::from_bytes([0x11; 16]),
            start_position: 5,
            restrictive_payload: Vec::new(),
        },
    };
    let _ = k2;
}

#[test]
fn test_candidate_sorting() {
    let target = NodeId::ZERO;
    let mut candidates = [
        TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([0xFF; 16]),
                addr: "127.0.0.1:1".parse().unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Pending,
            distance: target.distance(&NodeId::from_bytes([0xFF; 16])),
        },
        TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([0x01; 16]),
                addr: "127.0.0.1:2".parse().unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Pending,
            distance: target.distance(&NodeId::from_bytes([0x01; 16])),
        },
    ];
    candidates.sort_by_key(|candidate| candidate.distance);
    // 0x01... is closer to ZERO than 0xFF...
    assert_eq!(candidates[0].contact.id, NodeId::from_bytes([0x01; 16]));
}

#[test]
fn find_source_uses_value_lookup_and_callback_packet() {
    let target = NodeId::from_bytes([0x52; 16]);
    let request = CallbackReq {
        buddy_id: target,
        file_hash: Ed2kHash::from_bytes([0xA4; 16]),
        tcp_port: 4662,
        crypt: None,
    };
    let kind = TraversalKind::FindSource {
        request: CallbackReq {
            crypt: Some(emulebb_kad_proto::CallbackCrypt::new(0x07, [0x42; 16])),
            ..request.clone()
        },
    };

    assert_eq!(req_count_for_kind(&kind), KADEMLIA_FIND_VALUE);
    let KadPacket::CallbackReq(sent) = search_phase_packet(&kind, target, 10) else {
        panic!("expected KADEMLIA_CALLBACK_REQ");
    };
    assert_eq!(sent, request);
    assert_eq!(KadPacket::CallbackReq(sent).encode().unwrap().len(), 36);
}

#[tokio::test]
async fn find_source_no_longer_eligible_at_udp_dispatch_has_no_wire_or_registration() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x21; 16]),
        addr: "192.0.2.31:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let target = NodeId::from_bytes([0x52; 16]);
    let kind = TraversalKind::FindSource {
        request: CallbackReq {
            buddy_id: target,
            file_hash: Ed2kHash::from_bytes([0xA4; 16]),
            tcp_port: 4662,
            crypt: None,
        },
    };
    let mut registered = Vec::new();
    let mut queried = HashMap::new();
    for current in [false, true] {
        let sent = emit_next_search_packet(
            &rpc,
            &kind,
            target,
            RpcWorkClass::Interactive,
            Duration::from_secs(1),
            &mut VecDeque::from([&contact]),
            &mut queried,
            &mut registered,
            &|| current,
        )
        .await
        .unwrap()
        .1;
        assert_eq!(sent, current);
        assert_eq!(transport.drain_outgoing().len(), usize::from(current));
        assert_eq!(registered.len(), usize::from(current));
    }
}

#[test]
fn search_phase_selects_stock_packet_family_for_versions_two_through_ten() {
    let target = NodeId::from_bytes([0x31; 16]);
    let requester_id = NodeId::from_bytes([0x42; 16]);
    let keyword = TraversalKind::Keyword {
        request: SearchKeyReq {
            target,
            start_position: 0x8000,
            restrictive_payload: vec![0xAA, 0xBB],
        },
    };
    let source = TraversalKind::Source {
        request: SearchSourceReq {
            target,
            start_position: 7,
            size: 0x1_0000_0000,
        },
    };
    let notes = TraversalKind::Notes {
        size: 1234,
        requester_id,
    };

    assert!(matches!(
        search_phase_packet(&keyword, target, 2),
        KadPacket::LegacySearchReq(LegacySearchReq {
            kind: LegacySearchKind::Keyword { restrictive_payload },
            ..
        }) if restrictive_payload == vec![0xAA, 0xBB]
    ));
    assert!(matches!(
        search_phase_packet(&source, target, 2),
        KadPacket::LegacySearchReq(LegacySearchReq {
            kind: LegacySearchKind::Source,
            ..
        })
    ));
    assert!(matches!(
        search_phase_packet(&notes, target, 2),
        KadPacket::LegacySearchNotesReq(LegacySearchNotesReq {
            requester_id: id,
            ..
        }) if id == requester_id
    ));

    for version in 3..=10 {
        assert!(matches!(
            search_phase_packet(&keyword, target, version),
            KadPacket::SearchKeyReq(_)
        ));
        assert!(matches!(
            search_phase_packet(&source, target, version),
            KadPacket::SearchSourceReq(_)
        ));
        assert!(matches!(
            search_phase_packet(&notes, target, version),
            KadPacket::SearchNotesReq(_)
        ));
    }
}

#[test]
fn test_traversal_closest_limit_keeps_store_fanout_above_oracle_k() {
    assert_eq!(traversal_closest_limit(&TraversalKind::Store, 20), 20);
    assert_eq!(traversal_closest_limit(&TraversalKind::Store, 4), K);
}

#[test]
fn test_traversal_closest_limit_honors_search_fanout_but_keeps_find_node_at_k() {
    assert_eq!(traversal_closest_limit(&TraversalKind::FindNode, 20), K);
    assert_eq!(
        traversal_closest_limit(
            &TraversalKind::Keyword {
                request: SearchKeyReq {
                    target: NodeId::ZERO,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            20,
        ),
        20
    );
    assert_eq!(
        traversal_closest_limit(
            &TraversalKind::Keyword {
                request: SearchKeyReq {
                    target: NodeId::ZERO,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            4,
        ),
        K
    );
}

#[test]
fn search_lookup_deadline_reserves_the_configured_phase2_walk() {
    let started_at = Instant::now();
    let emit_deadline = started_at + Duration::from_secs(90);
    let kind = TraversalKind::Keyword {
        request: SearchKeyReq {
            target: NodeId::ZERO,
            start_position: 0,
            restrictive_payload: Vec::new(),
        },
    };

    let lookup_deadline = lookup_deadline_for_search(
        &kind,
        started_at,
        emit_deadline,
        Duration::from_secs(10),
        50,
    );

    // 10s response window + 3s idle grace + 49 one-second walk slots leaves
    // 28 seconds for the lookup half of the two-phase implementation.
    assert_eq!(
        lookup_deadline.duration_since(started_at),
        Duration::from_secs(28)
    );
}

#[test]
fn test_insert_response_contact_threads_res_tcp_port() {
    // A lookup-learned contact must keep the real eD2k TCP port carried by the
    // RES entry, distinct from the Kad UDP port, so a routing contact built from
    // it (node/search.rs) connects to the correct eD2k endpoint instead of the
    // UDP port.
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let entry = ContactEntry {
        node_id: NodeId::from_bytes([7; 16]),
        ip: 0x01020304,
        udp_port: 4672,
        tcp_port: 4662,
        version: 9,
    };

    assert!(insert_response_contact(
        &mut candidates,
        &mut seen,
        NodeId::ZERO,
        entry
    ));

    assert_eq!(candidates.len(), 1);
    let contact = &candidates[0].contact;
    assert_eq!(contact.addr.port(), 4672, "UDP endpoint port preserved");
    assert_eq!(
        contact.tcp_port, 4662,
        "real eD2k TCP port threaded through"
    );
    assert_ne!(
        contact.tcp_port,
        contact.addr.port(),
        "the TCP port must not collapse onto the UDP port"
    );
}

#[test]
fn test_sanitize_res_contacts_rejects_overlarge_reply() {
    let contacts = vec![
        ContactEntry {
            node_id: NodeId::from_bytes([1; 16]),
            ip: 0x01020304,
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
        };
        3
    ];
    assert!(
        sanitize_res_contacts(&contacts, "2.3.4.5:4672".parse().unwrap(), 2, None, None).is_none()
    );
}

#[test]
fn test_sanitize_res_contacts_drops_kad1_and_dns_port_contacts() {
    let contacts = vec![
        // Kad1 (version < 2) -> dropped.
        ContactEntry {
            node_id: NodeId::from_bytes([1; 16]),
            ip: 0x05060708,
            udp_port: 4672,
            tcp_port: 4662,
            version: 1,
        },
        // Legacy node on DNS port 53 (version <= 5) -> dropped.
        ContactEntry {
            node_id: NodeId::from_bytes([2; 16]),
            ip: 0x06070809,
            udp_port: 53,
            tcp_port: 4663,
            version: 5,
        },
        // Modern node on port 53 (version > 5) -> kept ("No DNS Port without
        // encryption" only blocks legacy versions).
        ContactEntry {
            node_id: NodeId::from_bytes([3; 16]),
            ip: 0x07080910,
            udp_port: 53,
            tcp_port: 4664,
            version: 8,
        },
        // Ordinary modern contact -> kept.
        ContactEntry {
            node_id: NodeId::from_bytes([4; 16]),
            ip: 0x08091011,
            udp_port: 4675,
            tcp_port: 4665,
            version: 9,
        },
    ];

    let sanitized =
        sanitize_res_contacts(&contacts, "9.9.9.9:4672".parse().unwrap(), 10, None, None)
            .expect("sanitized");
    assert_eq!(sanitized.len(), 2);
    assert_eq!(sanitized[0].ip_addr(), Ipv4Addr::new(7, 8, 9, 16));
    assert_eq!(sanitized[1].ip_addr(), Ipv4Addr::new(8, 9, 16, 17));
}

#[test]
fn local_udp_endpoint_does_not_displace_a_sibling_from_a_lookup() {
    let local = SocketAddr::from(([192, 0, 2, 11], 4672));
    let peer = SocketAddr::from(([192, 0, 2, 11], 4673));
    let distinct = NodeId::from_bytes([2; 16]);
    let entries = [4672, 4673].map(|port| ContactEntry {
        node_id: if port == 4672 {
            NodeId::from_bytes([1; 16])
        } else {
            distinct
        },
        ip: u32::from_be_bytes([192, 0, 2, 11]),
        udp_port: port,
        tcp_port: 4662,
        version: 10,
    });
    let accepted = sanitize_res_contacts(
        &entries,
        SocketAddr::from(([192, 0, 2, 10], 4672)),
        2,
        None,
        Some(local),
    )
    .unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].node_id, distinct);
    let seeds = [local, peer]
        .into_iter()
        .map(|addr| TraversalContact {
            id: distinct,
            addr,
            tcp_port: 4662,
            version: 10,
        })
        .collect();
    let frontier = initial_traversal_candidates(seeds, NodeId::ZERO, Some(local));
    assert_eq!(frontier.len(), 1);
    assert_eq!(frontier[0].contact.addr, peer);
}

#[test]
fn test_sanitize_res_contacts_drops_ip_filtered_contacts() {
    // B10: the per-contact ip-filter hook must drop filtered/banned IPs from a RES
    // answer, mirroring KademliaUDPListener.cpp:830-857 `IsFiltered()`.
    let contacts = vec![
        // Banned IP -> dropped by the hook.
        ContactEntry {
            node_id: NodeId::from_bytes([1; 16]),
            ip: 0x0A0B0C0D, // 10.11.12.13
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
        },
        // Allowed IP -> kept.
        ContactEntry {
            node_id: NodeId::from_bytes([2; 16]),
            ip: 0x14151617, // 20.21.22.23
            udp_port: 4673,
            tcp_port: 4663,
            version: 9,
        },
    ];
    let banned = Ipv4Addr::new(10, 11, 12, 13);
    let filter: crate::traversal::KadIpFilter = std::sync::Arc::new(move |ip| ip == banned);

    let sanitized = sanitize_res_contacts(
        &contacts,
        "9.9.9.9:4672".parse().unwrap(),
        10,
        Some(&filter),
        None,
    )
    .expect("sanitized");
    assert_eq!(sanitized.len(), 1, "the banned contact must be dropped");
    assert_eq!(sanitized[0].ip_addr(), Ipv4Addr::new(20, 21, 22, 23));

    // Without the hook, both contacts are kept (filter disabled).
    let unfiltered =
        sanitize_res_contacts(&contacts, "9.9.9.9:4672".parse().unwrap(), 10, None, None)
            .expect("sanitized");
    assert_eq!(unfiltered.len(), 2);
}

#[test]
fn test_res_contacts_feed_the_addunfiltered_sink_as_they_arrive() {
    // Oracle AddUnfiltered (KademliaUDPListener.cpp:849): every good RES contact
    // is offered to the routing table as it arrives, independent of whether it
    // ends up in the final closest-set. Here we assert the sink fires once per
    // sanitized contact and is NOT called for the banned/clustered drops.
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let response = emulebb_kad_proto::packet::Res {
        target: NodeId::ZERO,
        contacts: vec![
            // Kept.
            ContactEntry {
                node_id: NodeId::from_bytes([1; 16]),
                ip: 0x14151617, // 20.21.22.23
                udp_port: 4672,
                tcp_port: 4662,
                version: 9,
            },
            // Banned -> dropped by the filter, sink must not fire.
            ContactEntry {
                node_id: NodeId::from_bytes([2; 16]),
                ip: 0x0A0B0C0D, // 10.11.12.13
                udp_port: 4673,
                tcp_port: 4663,
                version: 9,
            },
            // Kept (distinct /24).
            ContactEntry {
                node_id: NodeId::from_bytes([3; 16]),
                ip: 0x1E1F2021, // 30.31.32.33
                udp_port: 4674,
                tcp_port: 4664,
                version: 9,
            },
        ],
    };

    let banned = Ipv4Addr::new(10, 11, 12, 13);
    let filter: crate::traversal::KadIpFilter = Arc::new(move |ip| ip == banned);
    let fired = Arc::new(AtomicUsize::new(0));
    let fired_clone = Arc::clone(&fired);
    let sink: crate::traversal::KadResContactSink = Arc::new(move |entry: &ContactEntry| {
        // The banned IP must never reach the sink.
        assert_ne!(entry.ip_addr(), Ipv4Addr::new(10, 11, 12, 13));
        fired_clone.fetch_add(1, Ordering::SeqCst);
    });

    let cancel = CancellationToken::new();
    let search_kind = TraversalKind::FindNode;
    let config = LookupPhaseConfig {
        target: NodeId::ZERO,
        search_kind: &search_kind,
        deadline: Instant::now() + std::time::Duration::from_secs(1),
        query_timeout: std::time::Duration::from_secs(1),
        closest_limit: K,
        req_count: 16,
        more_results: MoreResultsMode::RecoveryOnly,
        work_class: RpcWorkClass::Maintenance,
        cancel: &cancel,
        ip_filter: Some(&filter),
        local_endpoint: None,
        res_contact_sink: Some(&sink),
    };

    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    insert_response_contacts(
        &mut candidates,
        &mut seen,
        &config,
        NodeId::from_bytes([9; 16]),
        None,
        &HashSet::new(),
        response,
    );

    // Two good contacts fed the sink; the banned one did not.
    assert_eq!(fired.load(Ordering::SeqCst), 2);
    // Both good contacts also became lookup candidates.
    assert_eq!(candidates.len(), 2);
}

#[test]
fn test_sanitize_res_contacts_filters_duplicate_ip_and_overpopulated_prefix() {
    let contacts = vec![
        ContactEntry {
            node_id: NodeId::from_bytes([1; 16]),
            ip: 0x01020304,
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
        },
        ContactEntry {
            node_id: NodeId::from_bytes([2; 16]),
            ip: 0x01020304,
            udp_port: 4673,
            tcp_port: 4663,
            version: 9,
        },
        ContactEntry {
            node_id: NodeId::from_bytes([3; 16]),
            ip: 0x01020355,
            udp_port: 4674,
            tcp_port: 4664,
            version: 9,
        },
        ContactEntry {
            node_id: NodeId::from_bytes([4; 16]),
            ip: 0x01020399,
            udp_port: 4675,
            tcp_port: 4665,
            version: 9,
        },
    ];

    let sanitized =
        sanitize_res_contacts(&contacts, "1.2.3.1:4672".parse().unwrap(), 10, None, None)
            .expect("sanitized");
    assert_eq!(sanitized.len(), 1);
    assert_eq!(sanitized[0].ip_addr(), Ipv4Addr::new(1, 2, 3, 4));
}

#[test]
fn test_passes_search_tolerance_with_lan_exemption() {
    let target = NodeId::ZERO;
    let contact = TraversalContact {
        id: NodeId::from_bytes([0xFF; 16]),
        addr: "192.168.1.10:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    assert!(passes_search_tolerance(target, &contact));
}

#[test]
fn test_passes_search_tolerance_rejects_far_contact() {
    let target = NodeId::ZERO;
    let contact = TraversalContact {
        id: NodeId::from_bytes([0xFF; 16]),
        addr: "8.8.8.8:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    assert!(!passes_search_tolerance(target, &contact));
}

#[test]
fn test_find_node_lookup_converged_ignores_farther_unfinished_candidates() {
    let mut candidates = (0u8..K as u8)
        .map(|n| TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([n; 16]),
                addr: format!("127.0.0.1:{}", 4600 + u16::from(n))
                    .parse()
                    .unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Responded,
            distance: NodeId::from_bytes([n; 16]),
        })
        .collect::<Vec<_>>();
    candidates.push(TraversalCandidate {
        contact: TraversalContact {
            id: NodeId::from_bytes([0xFF; 16]),
            addr: "127.0.0.1:4700".parse().unwrap(),
            tcp_port: 0,
            version: 9,
        },
        state: CandidateState::Pending,
        distance: NodeId::from_bytes([0xFF; 16]),
    });

    assert!(find_node_lookup_converged(&candidates));
}

#[test]
fn test_find_node_lookup_converged_waits_for_unfinished_closer_candidate() {
    let mut candidates = (1u8..=K as u8)
        .map(|n| TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([n; 16]),
                addr: format!("127.0.0.1:{}", 4600 + u16::from(n))
                    .parse()
                    .unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Responded,
            distance: NodeId::from_bytes([n; 16]),
        })
        .collect::<Vec<_>>();
    candidates.push(TraversalCandidate {
        contact: TraversalContact {
            id: NodeId::from_bytes([0; 16]),
            addr: "127.0.0.1:4701".parse().unwrap(),
            tcp_port: 0,
            version: 9,
        },
        state: CandidateState::Inflight,
        distance: NodeId::from_bytes([0; 16]),
    });

    assert!(!find_node_lookup_converged(&candidates));
}

#[test]
fn lookup_frontier_replaces_failed_slots_without_walks_past_healthy_peers() {
    let mut candidates = initial_traversal_candidates(
        (1..=5)
            .map(|n| TraversalContact {
                id: NodeId::from_bytes([n; 16]),
                addr: SocketAddr::from(([192, 168, n, 1], 4672)),
                tcp_port: 4662,
                version: 9,
            })
            .collect(),
        NodeId::ZERO,
        None,
    );
    let kind = TraversalKind::Store;
    assert_eq!(lookup_frontier(&candidates, &kind, 3).len(), 3);
    candidates[0].state = CandidateState::Failed;
    candidates[1].state = CandidateState::Inflight;
    candidates[2].state = CandidateState::Responded;
    assert_eq!(lookup_frontier(&candidates, &kind, 3).len(), 4);
    candidates[1].state = CandidateState::Responded;
    assert!(!lookup_phase_done(&candidates, &kind, 3));
    candidates[3].state = CandidateState::Responded;
    assert!(lookup_phase_done(&candidates, &kind, 3));
}

#[test]
fn test_store_lookup_done_once_publish_fanout_has_responded() {
    let mut candidates = (1u8..=K as u8)
        .map(|n| TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([n; 16]),
                addr: format!("127.0.0.1:{}", 4600 + u16::from(n))
                    .parse()
                    .unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Responded,
            distance: NodeId::from_bytes([n; 16]),
        })
        .collect::<Vec<_>>();
    candidates.insert(
        0,
        TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([0; 16]),
                addr: "127.0.0.1:4701".parse().unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Pending,
            distance: NodeId::from_bytes([0; 16]),
        },
    );

    assert!(lookup_phase_done(&candidates, &TraversalKind::Store, K));
}

#[test]
fn test_keyword_lookup_still_waits_for_unfinished_closest_frontier() {
    let mut candidates = (1u8..=K as u8)
        .map(|n| TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([n; 16]),
                addr: format!("127.0.0.1:{}", 4600 + u16::from(n))
                    .parse()
                    .unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Responded,
            distance: NodeId::from_bytes([n; 16]),
        })
        .collect::<Vec<_>>();
    candidates.insert(
        0,
        TraversalCandidate {
            contact: TraversalContact {
                id: NodeId::from_bytes([0; 16]),
                addr: "127.0.0.1:4701".parse().unwrap(),
                tcp_port: 0,
                version: 9,
            },
            state: CandidateState::Pending,
            distance: NodeId::from_bytes([0; 16]),
        },
    );

    assert!(!lookup_phase_done(
        &candidates,
        &TraversalKind::Keyword {
            request: SearchKeyReq {
                target: NodeId::ZERO,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
        },
        K
    ));
}

#[test]
fn test_select_phase2_contacts_honors_configured_fanout_above_k() {
    let target = NodeId::ZERO;
    let responded: Vec<TraversalContact> = (1u8..=20)
        .map(|n| TraversalContact {
            id: NodeId::from_bytes([0, 0, 0, 0, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            addr: format!("192.168.1.{}:4672", n).parse().unwrap(),
            tcp_port: 0,
            version: 9,
        })
        .collect();

    let selected = select_phase2_contacts(&responded, &TraversalKind::Store, target, 15);
    assert_eq!(selected.len(), 15);
}

#[test]
fn test_select_phase2_contacts_respects_fanout_ceiling() {
    let target = NodeId::ZERO;
    let responded: Vec<TraversalContact> = (1u8..=5)
        .map(|n| TraversalContact {
            id: NodeId::from_bytes([0, 0, 0, 0, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            addr: format!("192.168.1.{}:4672", n).parse().unwrap(),
            tcp_port: 0,
            version: 9,
        })
        .collect();

    let selected = select_phase2_contacts(&responded, &TraversalKind::Store, target, 3);
    assert_eq!(selected.len(), 3);
}

/// Regression for the Kad keyword search returning 0 results on the live wire:
/// phase 2 must keep collecting SEARCH_RES for the full traversal `deadline`,
/// not just for one per-node `query_timeout` window. Here a SEARCH_RES arrives
/// well after `query_timeout` has elapsed but comfortably before `deadline`;
/// the previous code capped the phase at `query_timeout` and dropped it.
#[tokio::test(start_paused = true)]
async fn test_run_search_phase_collects_results_after_query_timeout_until_deadline() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x55; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x66; 16]),
        addr: "192.168.1.30:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let (result_tx, mut result_rx) = mpsc::channel(8);

    tokio::spawn(async move {
        // Deliver the only SEARCH_RES *after* the old per-node query window
        // (40ms) would have closed the phase, but before the deadline (400ms).
        tokio::time::sleep(Duration::from_millis(120)).await;
        let res = KadPacket::SearchRes(SearchRes {
            sender_id: contact.id,
            target,
            results: vec![emulebb_kad_proto::packet::SearchResultEntry {
                entry_id: Ed2kHash::from_bytes([0x77; 16]),
                tags: vec![],
            }],
        });
        injector
            .send((res.encode().unwrap(), contact.addr))
            .await
            .unwrap();
    });

    let _ = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: std::slice::from_ref(&contact),
            kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            target,
            // Short per-node window: with the old `qt = query_timeout` cap the
            // phase would end at ~40ms and never see the 120ms response.
            query_timeout: Duration::from_millis(40),
            emit_deadline: Instant::now() + Duration::from_millis(400),
            response_deadline: Instant::now() + Duration::from_millis(400),
            phase2_fanout: 1,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: Some(result_tx),
        },
    )
    .await;

    let streamed = result_rx
        .recv()
        .await
        .expect("result collected after query_timeout");
    assert_eq!(streamed.entry_id, Ed2kHash::from_bytes([0x77; 16]));
    assert_eq!(streamed.responder_addr, contact.addr);
    assert_eq!(streamed.responder_version, contact.version);
}

#[tokio::test]
async fn test_run_search_phase_cancellation_unregisters_search_response() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();
    let mut observer = rpc.subscribe();
    let target = NodeId::from_bytes([0x35; 16]);
    let contact = TraversalContact {
        id: target,
        addr: "192.0.2.30:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let cancel = CancellationToken::new();
    let task_rpc = rpc.clone();
    let task_cancel = cancel.clone();
    let task_contact = contact.clone();
    let search_task = tokio::spawn(async move {
        run_search_phase(
            &task_rpc,
            SearchPhaseConfig {
                dispatch_finished: None,
                responded: std::slice::from_ref(&task_contact),
                kind: TraversalKind::Keyword {
                    request: SearchKeyReq {
                        target,
                        start_position: 0,
                        restrictive_payload: Vec::new(),
                    },
                },
                target,
                query_timeout: Duration::from_millis(20),
                emit_deadline: Instant::now() + Duration::from_secs(2),
                response_deadline: Instant::now() + Duration::from_secs(2),
                phase2_fanout: 1,
                last_lookup_response_at: None,
                jumpstart_idle_grace: Duration::ZERO,
                jumpstart_tick: Duration::from_millis(10),
                work_class: RpcWorkClass::Interactive,
                cancel: &task_cancel,
                result_tx: None,
            },
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if !transport.drain_outgoing().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("phase-2 request sent");
    cancel.cancel();
    let search_phase = tokio::time::timeout(Duration::from_secs(1), search_task)
        .await
        .expect("cancelled search exits")
        .expect("search task joins");
    assert_eq!(
        search_phase.terminal_reason,
        KadSearchTerminalReason::Cancelled
    );

    injector
        .send((
            KadPacket::SearchRes(SearchRes {
                sender_id: contact.id,
                target,
                results: Vec::new(),
            })
            .encode()
            .unwrap(),
            contact.addr,
        ))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let dropped = rpc
                .observability()
                .response_opcodes
                .iter()
                .map(|snapshot| snapshot.dropped_unrequested)
                .sum::<u64>();
            if dropped != 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("late response rejected after cancellation cleanup");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), observer.recv())
            .await
            .is_err(),
        "late response must not reach traversal broadcasts"
    );
}

#[tokio::test(start_paused = true)]
async fn test_run_search_phase_collects_multiple_search_res_packets() {
    use emulebb_kad_proto::{TagValue, tag_name};

    let exact_size = (1u64 << 32) + 0x01_02_03;
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x22; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x11; 16]),
        addr: "192.168.1.10:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let (result_tx, mut result_rx) = mpsc::channel(8);

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let first = KadPacket::SearchRes(SearchRes {
            sender_id: contact.id,
            target,
            results: vec![emulebb_kad_proto::packet::SearchResultEntry {
                entry_id: Ed2kHash::from_bytes([1; 16]),
                tags: vec![
                    Tag::filename("sample.bin"),
                    Tag::new_short(
                        tag_name::FILESIZE,
                        TagValue::SmallBlob(exact_size.to_le_bytes().to_vec()),
                    ),
                ],
            }],
        });
        injector
            .send((first.encode().unwrap(), contact.addr))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(10)).await;
        let second = KadPacket::SearchRes(SearchRes {
            sender_id: contact.id,
            target,
            results: [7, 9]
                .into_iter()
                .enumerate()
                .map(
                    |(index, len)| emulebb_kad_proto::packet::SearchResultEntry {
                        entry_id: Ed2kHash::from_bytes([index as u8 + 2; 16]),
                        tags: vec![
                            Tag::filename("sample.bin"),
                            Tag::new_short(tag_name::FILESIZE, TagValue::SmallBlob(vec![1; len])),
                        ],
                    },
                )
                .collect(),
        });
        injector
            .send((second.encode().unwrap(), contact.addr))
            .await
            .unwrap();
    });

    let search_phase = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: std::slice::from_ref(&contact),
            kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            target,
            query_timeout: Duration::from_millis(100),
            emit_deadline: Instant::now() + Duration::from_millis(300),
            response_deadline: Instant::now() + Duration::from_millis(300),
            phase2_fanout: 10,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: Some(result_tx),
        },
    )
    .await;

    assert!(
        search_phase.search_entries.is_empty(),
        "streaming searches should not duplicate raw SEARCH_RES storage"
    );
    assert_eq!(
        search_phase.dispatch,
        Phase2DispatchStats {
            attempted: 1,
            sent: 1,
        }
    );
    assert_eq!(
        search_phase.terminal_reason,
        KadSearchTerminalReason::Completed
    );
    let streamed_first = result_rx.recv().await.expect("first streamed result");
    assert_eq!(streamed_first.entry_id, Ed2kHash::from_bytes([1; 16]));
    assert_eq!(streamed_first.responder_addr, contact.addr);
    assert_eq!(streamed_first.responder_version, contact.version);
    let SocketAddr::V4(reporter) = streamed_first.responder_addr else {
        panic!("expected an IPv4 reporter");
    };
    let parsed = crate::SearchResult::from_observation(
        streamed_first.entry_id,
        streamed_first.tags,
        reporter,
        streamed_first.responder_version,
    );
    assert_eq!(parsed.size, Some(exact_size));
    for id in [2, 3] {
        let observation = result_rx.recv().await.expect("streamed malformed size");
        assert_eq!(observation.entry_id, Ed2kHash::from_bytes([id; 16]));
        let parsed = crate::SearchResult::from_observation(
            observation.entry_id,
            observation.tags,
            reporter,
            observation.responder_version,
        );
        assert_eq!(parsed.size, None);
    }
}

#[tokio::test(start_paused = true)]
async fn test_run_search_phase_replays_plain_keyword_request_shape() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x44; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x12; 16]),
        addr: "192.168.1.20:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };

    let _ = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: std::slice::from_ref(&contact),
            kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            target,
            query_timeout: Duration::from_millis(20),
            emit_deadline: Instant::now() + Duration::from_millis(50),
            response_deadline: Instant::now() + Duration::from_millis(50),
            phase2_fanout: 1,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, contact.addr);
    let packet = KadPacket::decode(&outgoing[0].1).unwrap();
    let KadPacket::SearchKeyReq(request) = packet else {
        panic!("expected SearchKeyReq");
    };
    assert_eq!(request.target, target);
    assert_eq!(request.start_position, 0);
    assert!(request.restrictive_payload.is_empty());
}

#[tokio::test(start_paused = true)]
async fn test_run_search_phase_replays_restrictive_keyword_payload() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x55; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x13; 16]),
        addr: "192.168.1.21:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let restrictive_request = SearchKeyReq {
        target,
        start_position: 0x8000,
        restrictive_payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };

    let _ = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: std::slice::from_ref(&contact),
            kind: TraversalKind::Keyword {
                request: restrictive_request.clone(),
            },
            target,
            query_timeout: Duration::from_millis(20),
            emit_deadline: Instant::now() + Duration::from_millis(50),
            response_deadline: Instant::now() + Duration::from_millis(50),
            phase2_fanout: 1,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, contact.addr);
    let packet = KadPacket::decode(&outgoing[0].1).unwrap();
    let KadPacket::SearchKeyReq(request) = packet else {
        panic!("expected SearchKeyReq");
    };
    assert_eq!(request, restrictive_request);
}

#[tokio::test(start_paused = true)]
async fn test_run_search_phase_replays_source_request_wire_shape() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x77; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x14; 16]),
        addr: "192.168.1.22:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let source_request = SearchSourceReq {
        target,
        start_position: 0x1234,
        size: 123_456,
    };

    let _ = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: std::slice::from_ref(&contact),
            kind: TraversalKind::Source {
                request: source_request.clone(),
            },
            target,
            query_timeout: Duration::from_millis(20),
            emit_deadline: Instant::now() + Duration::from_millis(50),
            response_deadline: Instant::now() + Duration::from_millis(50),
            phase2_fanout: 1,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, contact.addr);
    assert_eq!(outgoing[0].1[0], OP_KADEMLIAHEADER);
    assert_eq!(
        outgoing[0].1[1],
        emulebb_kad_proto::opcode::SEARCH_SOURCE_REQ
    );
    assert_eq!(&outgoing[0].1[2..18], &source_request.target.0);
    assert_eq!(
        &outgoing[0].1[18..20],
        &source_request.start_position.to_le_bytes()
    );
    assert_eq!(&outgoing[0].1[20..28], &source_request.size.to_le_bytes());

    let packet = KadPacket::decode(&outgoing[0].1).unwrap();
    let KadPacket::SearchSourceReq(request) = packet else {
        panic!("expected SearchSourceReq");
    };
    assert_eq!(request.target, source_request.target);
    // The source-page offset stays on the wire and the decoder preserves it.
    assert_eq!(request.start_position, source_request.start_position);
    assert_eq!(request.size, source_request.size);
}

#[tokio::test(start_paused = true)]
async fn source_walk_reports_actual_sends_only_after_the_last_scheduled_contact() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let driver = rpc.start();
    let target = NodeId::from_bytes([0x33; 16]);
    let contacts = [31, 32].map(|octet| TraversalContact {
        id: NodeId::from_bytes([octet; 16]),
        addr: SocketAddr::from(([192, 168, 1, octet], 4672)),
        tcp_port: 4662,
        version: 5,
    });
    let cancel = CancellationToken::new();
    let (finished, mut reported) = oneshot::channel();
    let phase = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: Some(finished),
            responded: &contacts,
            kind: TraversalKind::Source {
                request: SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 2048,
                },
            },
            target,
            query_timeout: Duration::from_secs(10),
            emit_deadline: Instant::now() + Duration::from_secs(10),
            response_deadline: Instant::now() + Duration::from_secs(20),
            phase2_fanout: 2,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: SEARCH_JUMPSTART_TICK,
            work_class: RpcWorkClass::Interactive,
            cancel: &cancel,
            result_tx: None,
        },
    );
    tokio::pin!(phase);
    tokio::select! {
        _ = &mut phase => panic!("walk stopped after first contact"),
        _ = tokio::time::sleep(Duration::from_millis(800)) => {}
    }
    let first = transport.drain_outgoing();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, contacts[0].addr);
    assert!(matches!(
        reported.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let dispatch = tokio::select! {
        _ = &mut phase => panic!("must keep the reply window open"),
        counts = &mut reported => counts.unwrap(),
    };
    let second = transport.drain_outgoing();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].0, contacts[1].addr);
    for (_, bytes) in first.iter().chain(&second) {
        assert!(
            matches!(KadPacket::decode(bytes).unwrap(), KadPacket::SearchSourceReq(request) if request.target == target)
        );
    }
    assert_eq!(
        dispatch,
        Phase2DispatchStats {
            attempted: 2,
            sent: 2
        }
    );
    cancel.cancel();
    assert_eq!(phase.await.dispatch, dispatch);
    driver.abort();
}

#[tokio::test]
async fn source_walk_with_only_an_out_of_range_responder_sends_no_query() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let target = NodeId::ZERO;
    let distant = TraversalContact {
        id: NodeId::from_bytes([0xff; 16]),
        addr: "203.0.113.20:4672".parse().unwrap(),
        tcp_port: 4662,
        version: 5,
    };
    let phase = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: &[distant],
            kind: TraversalKind::Source {
                request: SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 2048,
                },
            },
            target,
            query_timeout: Duration::from_secs(10),
            emit_deadline: Instant::now() + Duration::from_secs(10),
            response_deadline: Instant::now() + Duration::from_secs(20),
            phase2_fanout: 2,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: SEARCH_JUMPSTART_TICK,
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;
    assert_eq!(
        phase.terminal_reason,
        KadSearchTerminalReason::NoEligibleSearchContacts
    );
    assert_eq!(phase.dispatch, Phase2DispatchStats::default());
    assert!(transport.drain_outgoing().is_empty());
}

#[tokio::test(start_paused = true)]
async fn admitted_source_walk_without_lookup_replies_does_not_dispatch() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let driver = rpc.start();
    let target = NodeId::ZERO;
    let seed = TraversalContact {
        id: NodeId::from_bytes([1; 16]),
        addr: "192.168.1.1:4672".parse().unwrap(),
        tcp_port: 4662,
        version: 5,
    };
    let result = run_traversal(
        &rpc,
        vec![seed],
        TraversalConfig {
            target,
            search_kind: TraversalKind::Source {
                request: SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 2048,
                },
            },
            timeout: Duration::from_secs(10),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_secs(1),
            phase2_fanout: 1,
            more_results: MoreResultsMode::Maximize,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class: RpcWorkClass::Interactive,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;
    assert_eq!(
        result.terminal_reason,
        KadSearchTerminalReason::NoRespondingContacts
    );
    assert_eq!(result.phase2_dispatch, Phase2DispatchStats::default());
    let outgoing = transport.drain_outgoing();
    assert!(!outgoing.is_empty());
    assert!(
        outgoing
            .iter()
            .all(|(_, bytes)| matches!(KadPacket::decode(bytes), Ok(KadPacket::Req(_))))
    );
    driver.abort();
}

#[tokio::test(start_paused = true)]
async fn test_run_search_phase_walks_one_contact_per_jumpstart_tick() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x66; 16]);
    let contacts = vec![
        TraversalContact {
            id: NodeId::from_bytes([0x21; 16]),
            addr: "192.168.1.31:4672".parse().unwrap(),
            tcp_port: 0,
            version: 9,
        },
        TraversalContact {
            id: NodeId::from_bytes([0x22; 16]),
            addr: "192.168.1.32:4672".parse().unwrap(),
            tcp_port: 0,
            version: 9,
        },
    ];
    let first_addr = contacts[0].addr;
    let second_addr = contacts[1].addr;
    let test_contacts = contacts.clone();

    let run = tokio::spawn({
        let rpc = rpc.clone();
        async move {
            run_search_phase(
                &rpc,
                SearchPhaseConfig {
                    dispatch_finished: None,
                    responded: &test_contacts,
                    kind: TraversalKind::Keyword {
                        request: SearchKeyReq {
                            target,
                            start_position: 0,
                            restrictive_payload: Vec::new(),
                        },
                    },
                    target,
                    // The first send follows the 60 ms idle grace. Sample
                    // between sends and again after the next 200 ms tick.
                    query_timeout: Duration::from_millis(640),
                    emit_deadline: Instant::now() + Duration::from_millis(900),
                    response_deadline: Instant::now() + Duration::from_millis(900),
                    phase2_fanout: 2,
                    last_lookup_response_at: Some(Instant::now()),
                    jumpstart_idle_grace: Duration::from_millis(60),
                    jumpstart_tick: Duration::from_millis(200),
                    work_class: RpcWorkClass::Interactive,
                    cancel: &CancellationToken::new(),
                    result_tx: None,
                },
            )
            .await
        }
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let first_wave = transport.drain_outgoing();
    assert_eq!(first_wave.len(), 1);
    assert_eq!(first_wave[0].0, first_addr);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let second_wave = transport.drain_outgoing();
    assert_eq!(second_wave.len(), 1);
    assert_eq!(second_wave[0].0, second_addr);

    run.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn test_run_traversal_obfuscates_phase1_queries_for_fresh_contacts() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::from_bytes([0x10; 16]), 0x1122_3344, true),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x44; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x12; 16]),
        addr: "127.0.0.1:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let reply_addr = contact.addr;

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let packet = KadPacket::Res(emulebb_kad_proto::packet::Res {
            target,
            contacts: Vec::new(),
        });
        injector
            .send((packet.encode().unwrap(), reply_addr))
            .await
            .unwrap();
    });

    let result = run_traversal(
        &rpc,
        vec![contact.clone()],
        TraversalConfig {
            target,
            search_kind: TraversalKind::FindNode,
            timeout: Duration::from_secs(1),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_millis(200),
            phase2_fanout: 1,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class: RpcWorkClass::Interactive,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    assert!(!outgoing.is_empty(), "expected traversal to send a query");
    assert_eq!(outgoing[0].0, contact.addr);
    assert_ne!(
        outgoing[0].1[0], OP_KADEMLIAHEADER,
        "phase1 query should already be obfuscated for a known Kad ID"
    );
    assert_eq!(result.closest.len(), 1);
    assert_eq!(result.closest[0].id, contact.id);
}

/// Regression for the live "Kad keyword search returns 0 results, zero
/// KADEMLIA2_SEARCH_KEY_REQ (0x33) on the wire" bug. When phase 1 consumes
/// nearly the whole shared search budget (a slow, rate-limited 0x21 walk can
/// eat almost all of `SEARCH_TIMEOUT`), the lookup's last response is recent
/// when phase 2 starts but only a sliver of the deadline remains. The
/// unclamped 3s jump-start idle grace then pushed the first emit to/past the
/// phase deadline, so the drain loop reached the deadline and broke having sent
/// nothing. The closest contact must still be queried with one SEARCH_KEY_REQ
/// while any budget remains (eMule `CSearch::JumpStart`/`SendFindValue`).
#[tokio::test]
async fn test_run_search_phase_emits_even_when_idle_grace_exceeds_remaining_budget() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x66; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x21; 16]),
        addr: "192.168.1.31:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };

    let now = Instant::now();
    let deadline = now + Duration::from_millis(300);
    let first = compute_initial_jumpstart_emit_at(Some(now), now, Duration::from_secs(3), deadline);
    assert_eq!(first, deadline - JUMPSTART_DEADLINE_MARGIN);
    assert!(
        first < deadline,
        "idle grace must not consume the send budget"
    );

    let kind = TraversalKind::Keyword {
        request: SearchKeyReq {
            target,
            start_position: 0,
            restrictive_payload: Vec::new(),
        },
    };
    let mut pending = VecDeque::from([&contact]);
    let mut queried = HashMap::new();
    let mut registrations = Vec::new();
    let emission = emit_next_search_packet(
        &rpc,
        &kind,
        target,
        RpcWorkClass::Interactive,
        Duration::from_secs(1),
        &mut pending,
        &mut queried,
        &mut registrations,
        &|| true,
    )
    .await;
    assert!(matches!(emission, Some((_, true))));

    let outgoing = transport.drain_outgoing();
    assert!(
        outgoing.iter().any(|(_, bytes)| KadPacket::decode(bytes)
            .map(|p| matches!(p, KadPacket::SearchKeyReq(_)))
            .unwrap_or(false)),
        "phase-2 must send at least one SEARCH_KEY_REQ even under a tight deadline; sent {} packets",
        outgoing.len()
    );
}

/// Regression for issue #19's VPN-only Kad zero-result failure. Observe the
/// actual lookup and keyword requests, then deliver a valid result after active
/// sending stops but inside eMule's result-only grace. Tight lookup reservation
/// and first-emission clamping are covered separately; this fixture gives the
/// real-time scheduler room to exercise the complete traversal and late reply.
#[tokio::test]
async fn keyword_traversal_collects_reply_after_active_deadline() {
    async fn observe_request(
        transport: &MockTransport,
        outgoing: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
        target: NodeId,
        search_request: bool,
        deadline: Instant,
    ) -> Instant {
        tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), async {
            loop {
                let packets = transport.drain_outgoing();
                let observed = packets.iter().any(|(_, bytes)| {
                    KadPacket::decode(bytes).is_ok_and(|packet| match packet {
                        KadPacket::Req(request) => !search_request && request.target == target,
                        KadPacket::SearchKeyReq(request) => {
                            search_request && request.target == target
                        }
                        _ => false,
                    })
                });
                outgoing.extend(packets);
                if observed {
                    return Instant::now();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("traversal must emit the causally observed request before its fixture deadline")
    }

    let active_budget = Duration::from_secs(6);
    let query_budget = Duration::from_secs(1);
    let response_grace = Duration::from_secs(3);
    let late_reply_margin = Duration::from_millis(100);
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x67; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x22; 16]),
        addr: "192.168.1.32:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let reply_addr = contact.addr;
    let sender_id = contact.id;

    // The private traversal start is after this lower bound and before its
    // outgoing lookup is observed. Bracket it instead of assuming task-spawn
    // time equals the traversal's own start.
    let before_run = Instant::now();
    let observer_transport = Arc::clone(&transport);
    let replies = tokio::spawn(async move {
        let mut outgoing = Vec::new();
        let lookup_observed_at = observe_request(
            &observer_transport,
            &mut outgoing,
            target,
            false,
            before_run + query_budget,
        )
        .await;
        injector
            .send((
                KadPacket::Res(emulebb_kad_proto::packet::Res {
                    target,
                    contacts: Vec::new(),
                })
                .encode()
                .unwrap(),
                reply_addr,
            ))
            .await
            .unwrap();

        let earliest_active_deadline = before_run + active_budget;
        let latest_active_deadline = lookup_observed_at + active_budget;
        let earliest_response_deadline = earliest_active_deadline + response_grace;
        let search_observed_at = observe_request(
            &observer_transport,
            &mut outgoing,
            target,
            true,
            earliest_active_deadline,
        )
        .await;
        assert!(
            search_observed_at < earliest_active_deadline,
            "the keyword request must be observed before every possible active deadline"
        );
        let reply_at = latest_active_deadline + late_reply_margin;
        assert!(reply_at < earliest_response_deadline);
        tokio::time::sleep(reply_at.saturating_duration_since(Instant::now())).await;
        let injected_at = Instant::now();
        assert!(
            injected_at > latest_active_deadline,
            "the result must arrive after every possible active deadline"
        );
        assert!(
            injected_at < earliest_response_deadline,
            "the result must arrive before every possible response-grace deadline"
        );
        injector
            .send((
                KadPacket::SearchRes(SearchRes {
                    sender_id,
                    target,
                    results: vec![emulebb_kad_proto::packet::SearchResultEntry {
                        entry_id: Ed2kHash::from_bytes([0x88; 16]),
                        tags: vec![],
                    }],
                })
                .encode()
                .unwrap(),
                reply_addr,
            ))
            .await
            .unwrap();
        assert!(
            Instant::now() < earliest_response_deadline,
            "the result must finish enqueueing before every possible response-grace deadline"
        );
        outgoing
    });

    let result = run_traversal(
        &rpc,
        vec![contact],
        TraversalConfig {
            target,
            search_kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            timeout: active_budget,
            response_grace,
            query_timeout: query_budget,
            phase2_fanout: 1,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class: RpcWorkClass::Interactive,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;

    let mut outgoing = replies
        .await
        .expect("causal response fixture must complete");
    outgoing.extend(transport.drain_outgoing());
    assert!(
        outgoing.iter().any(|(_, bytes)| {
            KadPacket::decode(bytes)
                .map(|packet| matches!(packet, KadPacket::SearchKeyReq(_)))
                .unwrap_or(false)
        }),
        "phase 2 must emit SEARCH_KEY_REQ before active sending stops: {outgoing:?}"
    );
    assert_eq!(result.search_entries.len(), 1);
    assert_eq!(result.search_entries[0].0, Ed2kHash::from_bytes([0x88; 16]));
    assert_eq!(result.routing_seed_count, 1);
    assert_eq!(result.responding_contact_count, 1);
    assert_eq!(result.phase2_dispatch.attempted, 1);
    assert_eq!(result.phase2_dispatch.sent, 1);
    assert_eq!(result.terminal_reason, KadSearchTerminalReason::Completed);
    assert!(!result.elapsed.is_zero());
}

#[tokio::test]
async fn search_phase_reports_no_responding_contacts_without_dispatch() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let cancel = CancellationToken::new();
    let target = NodeId::from_bytes([0x77; 16]);
    let search_phase = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: &[],
            kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            target,
            query_timeout: Duration::from_millis(100),
            emit_deadline: Instant::now() + Duration::from_secs(1),
            response_deadline: Instant::now() + Duration::from_secs(1),
            phase2_fanout: 10,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(10),
            work_class: RpcWorkClass::Interactive,
            cancel: &cancel,
            result_tx: None,
        },
    )
    .await;

    assert_eq!(search_phase.dispatch, Phase2DispatchStats::default());
    assert_eq!(
        search_phase.terminal_reason,
        KadSearchTerminalReason::NoRespondingContacts
    );
}

/// A mixed table should yield a stock-sized pool while a successful store
/// walk spends just K requests and has at most ALPHA outstanding.
#[tokio::test]
async fn publication_walk_uses_verified_seeds_and_stops_at_healthy_fanout() {
    use emulebb_kad_routing::{Contact, RoutingTable};

    let target = NodeId::ZERO;
    let mut table = RoutingTable::new(NodeId::ZERO);
    for n in 1u8..=80 {
        let mut c = Contact::new(
            NodeId::from_bytes([n * 3; 16]),
            Ipv4Addr::new(192, 168, n, 1),
            4672,
            4662,
            9,
        );
        c.verified = n > 10;
        c.probe_type = 2 + n % 2;
        if n <= 20 && c.verified {
            c.expires_at = Some(std::time::SystemTime::UNIX_EPOCH);
        }
        table.add_contact(c).unwrap();
    }
    let initial = routing_seeds(&table, &target, SEARCH_SEEDS);
    assert_eq!(initial.len(), 50);
    let expected = initial
        .iter()
        .take(K)
        .map(|c| c.addr)
        .collect::<HashSet<_>>();
    assert_eq!(initial[0].id, NodeId::from_bytes([63; 16]));
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();
    let run = tokio::spawn(async move {
        run_traversal(
            &rpc,
            initial,
            TraversalConfig {
                target,
                search_kind: TraversalKind::Store,
                timeout: Duration::from_secs(10),
                response_grace: Duration::ZERO,
                query_timeout: Duration::from_secs(2),
                phase2_fanout: K,
                more_results: MoreResultsMode::RecoveryOnly,
                cancel: CancellationToken::new(),
                result_tx: None,
                work_class: RpcWorkClass::Interactive,
                ip_filter: None,
                res_contact_sink: None,
            },
        )
        .await
    });
    let mut queried = HashSet::new();
    let reply = KadPacket::Res(emulebb_kad_proto::packet::Res {
        target,
        contacts: Vec::new(),
    })
    .encode()
    .unwrap();
    while !run.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let batch = transport.drain_outgoing();
        assert!(batch.len() <= ALPHA);
        for (addr, bytes) in batch {
            let KadPacket::Req(req) = KadPacket::decode(&bytes).unwrap() else {
                panic!("expected routing request")
            };
            assert_eq!(req.count, KADEMLIA_STORE);
            assert_eq!(req.target, target);
            let c = table.get(&req.recipient_id).unwrap();
            assert_eq!(addr, SocketAddr::from((c.ip, c.udp_port)));
            assert!(expected.contains(&addr) && queried.insert(addr));
            injector.send((reply.clone(), addr)).await.unwrap();
        }
    }
    let result = run.await.unwrap();
    assert_eq!(result.routing_seed_count, SEARCH_SEEDS);
    assert_eq!(queried, expected);
    assert_eq!(result.responding_contact_count, K);
    assert_eq!(result.closest.len(), K);
}

/// RUST-PAR-017 KAD-G1 guard: the NODE-lite refresh lookup must NOT change the
/// full traversal used by value lookups — a keyword walk still fans out
/// `ALPHA` initial `KADEMLIA2_REQ`s with the value contact-count byte (2).
#[tokio::test]
async fn test_value_lookup_phase_still_fans_out_alpha_initial_reqs() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::ZERO;
    let initial: Vec<TraversalContact> = (1u8..=4)
        .map(|n| TraversalContact {
            id: NodeId::from_bytes([n; 16]),
            addr: format!("192.168.1.{n}:4672").parse().unwrap(),
            tcp_port: 0,
            version: 9,
        })
        .collect();

    let _ = run_traversal(
        &rpc,
        initial,
        TraversalConfig {
            target,
            search_kind: TraversalKind::Keyword {
                request: SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
            },
            timeout: Duration::from_millis(150),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_millis(150),
            phase2_fanout: 1,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class: RpcWorkClass::Interactive,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;

    let reqs: Vec<_> = transport
        .drain_outgoing()
        .into_iter()
        .filter_map(|(addr, bytes)| match KadPacket::decode(&bytes) {
            Ok(KadPacket::Req(req)) => Some((addr, req)),
            _ => None,
        })
        .collect();
    assert!(
        reqs.len() >= ALPHA,
        "value lookups keep the ALPHA fan-out, sent {} REQs",
        reqs.len()
    );
    assert!(
        reqs.iter().all(|(_, req)| req.count == KADEMLIA_FIND_VALUE),
        "value lookups keep the FIND_VALUE contact-count byte"
    );
}

#[tokio::test(start_paused = true)]
async fn maximize_more_results_reasks_four_distinct_responders_on_wire() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let injector = transport.injector();
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::ZERO;
    let initial = (1u8..=4)
        .map(|n| TraversalContact {
            id: NodeId::from_bytes([n; 16]),
            addr: format!("192.168.1.{n}:4672").parse().unwrap(),
            tcp_port: 0,
            version: 9,
        })
        .collect::<Vec<_>>();
    let cancel = CancellationToken::new();
    let run_cancel = cancel.clone();
    let run_rpc = rpc.clone();
    let run = tokio::spawn(async move {
        run_traversal(
            &run_rpc,
            initial,
            TraversalConfig {
                target,
                search_kind: TraversalKind::Keyword {
                    request: SearchKeyReq {
                        target,
                        start_position: 0,
                        restrictive_payload: Vec::new(),
                    },
                },
                timeout: Duration::from_secs(10),
                response_grace: Duration::ZERO,
                query_timeout: Duration::from_millis(250),
                phase2_fanout: 1,
                more_results: MoreResultsMode::Maximize,
                cancel: run_cancel,
                result_tx: None,
                work_class: RpcWorkClass::Interactive,
                ip_filter: None,
                res_contact_sink: None,
            },
        )
        .await
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut normal_targets = HashSet::new();
    let mut wider_targets = Vec::new();
    while Instant::now() < deadline && wider_targets.len() < KADEMLIA_FIND_VALUE_MORE_REASKS {
        tokio::time::sleep(Duration::from_millis(5)).await;
        for (addr, bytes) in transport.drain_outgoing() {
            let Ok(KadPacket::Req(request)) = KadPacket::decode(&bytes) else {
                continue;
            };
            match request.count {
                KADEMLIA_FIND_VALUE => {
                    normal_targets.insert(addr);
                }
                KADEMLIA_FIND_VALUE_MORE => wider_targets.push(addr),
                other => panic!("unexpected lookup contact count {other}"),
            }
            injector
                .send((
                    KadPacket::Res(emulebb_kad_proto::packet::Res {
                        target,
                        contacts: Vec::new(),
                    })
                    .encode()
                    .unwrap(),
                    addr,
                ))
                .await
                .unwrap();
        }
    }

    // Give the scheduler an opportunity to violate the cap before cancelling
    // the otherwise long result-collection phase.
    tokio::time::sleep(Duration::from_millis(30)).await;
    for (addr, bytes) in transport.drain_outgoing() {
        if let Ok(KadPacket::Req(request)) = KadPacket::decode(&bytes)
            && request.count == KADEMLIA_FIND_VALUE_MORE
        {
            wider_targets.push(addr);
        }
    }
    cancel.cancel();
    let result = run.await.unwrap();

    assert_eq!(normal_targets.len(), 4);
    assert_eq!(wider_targets.len(), KADEMLIA_FIND_VALUE_MORE_REASKS);
    assert_eq!(
        wider_targets.iter().copied().collect::<HashSet<_>>().len(),
        KADEMLIA_FIND_VALUE_MORE_REASKS,
        "each wider request must target a distinct prior responder"
    );
    assert_eq!(
        result.more_results.requested, KADEMLIA_FIND_VALUE_MORE_REASKS,
        "diagnostics retain the bounded widening cost"
    );
}

#[test]
fn more_results_diagnostics_count_responses_and_unique_contact_yield() {
    let responder_id = NodeId::from_bytes([0x01; 16]);
    let responder = reask_candidate(0x01, CandidateState::Responded);
    let duplicate_id = NodeId::from_bytes([0x20; 16]);
    let mut candidates = vec![responder];
    let mut seen = HashSet::from([responder_id, duplicate_id]);
    let cancel = CancellationToken::new();
    let kind = TraversalKind::Keyword {
        request: SearchKeyReq {
            target: NodeId::ZERO,
            start_position: 0,
            restrictive_payload: Vec::new(),
        },
    };
    let config = LookupPhaseConfig {
        target: NodeId::ZERO,
        search_kind: &kind,
        deadline: Instant::now() + Duration::from_secs(1),
        query_timeout: Duration::from_secs(1),
        closest_limit: K,
        req_count: KADEMLIA_FIND_VALUE,
        more_results: MoreResultsMode::Maximize,
        work_class: RpcWorkClass::Interactive,
        cancel: &cancel,
        ip_filter: None,
        local_endpoint: None,
        res_contact_sink: None,
    };
    let more_asked = HashSet::from([responder_id]);
    let mut stats = MoreResultsStats {
        requested: 1,
        ..MoreResultsStats::default()
    };
    let response = KadPacket::Res(emulebb_kad_proto::packet::Res {
        target: NodeId::ZERO,
        contacts: vec![
            ContactEntry {
                node_id: duplicate_id,
                ip: 0x0A00_0001,
                udp_port: 4672,
                tcp_port: 4662,
                version: 9,
            },
            ContactEntry {
                node_id: NodeId::from_bytes([0x21; 16]),
                ip: 0x0A00_0002,
                udp_port: 4672,
                tcp_port: 4662,
                version: 9,
            },
            ContactEntry {
                node_id: NodeId::from_bytes([0x22; 16]),
                ip: 0x0A00_0103,
                udp_port: 4672,
                tcp_port: 4662,
                version: 9,
            },
        ],
    });

    assert!(handle_lookup_response(
        &mut candidates,
        &mut seen,
        &config,
        responder_id,
        &more_asked,
        &mut stats,
        Ok(response),
    ));
    assert_eq!(
        stats,
        MoreResultsStats {
            requested: 1,
            responded: 1,
            yielded_contacts: 2,
        }
    );
}

fn reask_candidate(last_octet: u8, state: CandidateState) -> TraversalCandidate {
    let id = NodeId::from_bytes([last_octet; 16]);
    TraversalCandidate {
        contact: TraversalContact {
            id,
            addr: format!("127.0.0.1:{}", 4000 + last_octet as u16)
                .parse()
                .unwrap(),
            tcp_port: 0,
            version: 9,
        },
        state,
        distance: NodeId::ZERO.distance(&id),
    }
}

#[test]
fn reask_more_fires_when_best_two_tried_are_dead_and_targets_closest_responder() {
    // Distance grows with the last octet (target ZERO), so 0x01 < 0x02 < ... The
    // two closest tried (0x01, 0x02) are Failed, a farther one (0x03) responded,
    // and >= 6 contacts have been tried: re-ask 0x03 for more.
    let candidates = vec![
        reask_candidate(0x01, CandidateState::Failed),
        reask_candidate(0x02, CandidateState::Failed),
        reask_candidate(0x03, CandidateState::Responded),
        reask_candidate(0x04, CandidateState::Failed),
        reask_candidate(0x05, CandidateState::Responded),
        reask_candidate(0x06, CandidateState::Failed),
    ];
    assert_eq!(
        select_reask_more_target(&candidates, KADEMLIA_FIND_VALUE, &HashSet::new()),
        Some(NodeId::from_bytes([0x03; 16]))
    );
}

#[test]
fn reask_more_suppressed_when_a_best_two_contact_responded_or_too_few_tried() {
    // The closest tried (0x01) responded -> we already have a live closest node.
    let closest_alive = vec![
        reask_candidate(0x01, CandidateState::Responded),
        reask_candidate(0x02, CandidateState::Failed),
        reask_candidate(0x03, CandidateState::Responded),
        reask_candidate(0x04, CandidateState::Failed),
        reask_candidate(0x05, CandidateState::Failed),
        reask_candidate(0x06, CandidateState::Failed),
    ];
    assert_eq!(
        select_reask_more_target(&closest_alive, KADEMLIA_FIND_VALUE, &HashSet::new()),
        None
    );

    // Fewer than 3 * KADEMLIA_FIND_VALUE (6) tried contacts.
    let too_few = vec![
        reask_candidate(0x01, CandidateState::Failed),
        reask_candidate(0x02, CandidateState::Failed),
        reask_candidate(0x03, CandidateState::Responded),
    ];
    assert_eq!(
        select_reask_more_target(&too_few, KADEMLIA_FIND_VALUE, &HashSet::new()),
        None
    );

    // A node lookup (request count 11, not the value count 2) never re-asks.
    let node_lookup = vec![
        reask_candidate(0x01, CandidateState::Failed),
        reask_candidate(0x02, CandidateState::Failed),
        reask_candidate(0x03, CandidateState::Responded),
        reask_candidate(0x04, CandidateState::Failed),
        reask_candidate(0x05, CandidateState::Failed),
        reask_candidate(0x06, CandidateState::Failed),
    ];
    assert_eq!(
        select_reask_more_target(&node_lookup, KADEMLIA_FIND_NODE, &HashSet::new()),
        None
    );
}

#[test]
fn maximize_more_results_selects_closest_distinct_responders_within_bound() {
    let candidates = vec![
        reask_candidate(0x01, CandidateState::Responded),
        reask_candidate(0x02, CandidateState::Failed),
        reask_candidate(0x03, CandidateState::Responded),
        reask_candidate(0x04, CandidateState::Responded),
        reask_candidate(0x05, CandidateState::Responded),
        reask_candidate(0x06, CandidateState::Responded),
    ];
    let already_asked = HashSet::from([NodeId::from_bytes([0x01; 16])]);

    let selected = select_more_results_targets(
        &candidates,
        KADEMLIA_FIND_VALUE,
        &already_asked,
        KADEMLIA_FIND_VALUE_MORE_REASKS - already_asked.len(),
    );

    assert_eq!(MoreResultsMode::RecoveryOnly.reask_limit(), 1);
    assert_eq!(
        MoreResultsMode::Maximize.reask_limit(),
        KADEMLIA_FIND_VALUE_MORE_REASKS
    );
    assert_eq!(
        selected,
        vec![
            NodeId::from_bytes([0x03; 16]),
            NodeId::from_bytes([0x04; 16]),
            NodeId::from_bytes([0x05; 16]),
        ]
    );
    assert!(
        select_more_results_targets(
            &candidates,
            KADEMLIA_FIND_NODE,
            &already_asked,
            KADEMLIA_FIND_VALUE_MORE_REASKS,
        )
        .is_empty(),
        "the wider action is only legal for FIND_VALUE lookups"
    );
}

#[test]
fn reask_more_target_admits_eleven_contacts_only_from_that_contact() {
    // A RES from the re-ask target may carry up to KADEMLIA_FIND_VALUE_MORE (11)
    // contacts even on a value lookup; the same over-count from any other contact
    // is rejected as it exceeds the value request count.
    let target = NodeId::from_bytes([0x03; 16]);
    let contacts: Vec<ContactEntry> = (0u8..11)
        .map(|n| ContactEntry {
            node_id: NodeId::from_bytes([0x20 + n; 16]),
            ip: 0x0A00_0001 + u32::from(n),
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
        })
        .collect();
    let responder = "127.0.0.1:4003".parse().unwrap();

    // From the more-asked target: admitted (11 <= KADEMLIA_FIND_VALUE_MORE).
    assert!(
        sanitize_res_contacts(
            &contacts,
            responder,
            KADEMLIA_FIND_VALUE_MORE as usize,
            None,
            None,
        )
        .is_some()
    );
    // From an ordinary value-lookup contact: rejected (11 > KADEMLIA_FIND_VALUE).
    assert!(
        sanitize_res_contacts(
            &contacts,
            responder,
            KADEMLIA_FIND_VALUE as usize,
            None,
            None
        )
        .is_none()
    );
    let _ = target;
}

// ── FINDBUDDY walk (oracle CSearch type FINDBUDDY) ──────────────────────────

fn find_buddy_request(target: NodeId) -> FindBuddyReq {
    FindBuddyReq {
        buddy_id: target,
        client_hash: Ed2kHash::from_bytes([0xC1; 16]),
        tcp_port: 4662,
        connect_options: None,
        extensions: Vec::new(),
    }
}

/// Oracle `CSearch::GetRequestContactCount` (Search.cpp:1653-1657) maps
/// FINDBUDDY together with the STORE searches to KADEMLIA_STORE (0x04).
#[test]
fn find_buddy_req_count_is_the_store_contact_count() {
    let kind = TraversalKind::FindBuddy {
        request: find_buddy_request(NodeId::from_bytes([0x55; 16])),
        refused_buddy_ips: HashSet::new(),
    };
    assert_eq!(req_count_for_kind(&kind), KADEMLIA_STORE);
    assert_eq!(KADEMLIA_STORE, 0x04);
}

/// Every KADEMLIA2_REQ of the buddy walk must carry the STORE contact count
/// byte on the wire (previously the walk was a FindNode lookup asking 0x0B).
#[tokio::test(start_paused = true)]
async fn test_find_buddy_walk_req_carries_store_contact_count() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x55; 16]);
    let contact = TraversalContact {
        id: NodeId::from_bytes([0x12; 16]),
        addr: "192.168.1.50:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };

    let _ = run_traversal(
        &rpc,
        vec![contact.clone()],
        TraversalConfig {
            target,
            search_kind: TraversalKind::FindBuddy {
                request: find_buddy_request(target),
                refused_buddy_ips: HashSet::new(),
            },
            timeout: Duration::from_millis(100),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_millis(40),
            phase2_fanout: emulebb_kad_proto::constants::SEARCHFINDBUDDY_TOTAL,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class: RpcWorkClass::Interactive,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    assert!(!outgoing.is_empty(), "expected the walk to send a REQ");
    assert_eq!(outgoing[0].0, contact.addr);
    let packet = KadPacket::decode(&outgoing[0].1).unwrap();
    let KadPacket::Req(req) = packet else {
        panic!("expected KADEMLIA2_REQ");
    };
    assert_eq!(req.count, KADEMLIA_STORE);
    assert_eq!(req.target, target);
    assert_eq!(req.recipient_id, contact.id);
}

/// Oracle `CSearch::StorePacket` FINDBUDDY (Search.cpp:864-896): as the walk
/// progresses, a KADEMLIA_FINDBUDDY_REQ with the verified payload (buddy
/// target id + own client hash + own TCP port) goes to EACH responded contact
/// that passes SEARCHTOLERANCE (Search.cpp:536); a too-distant responder is
/// never asked.
#[tokio::test(start_paused = true)]
async fn test_find_buddy_action_walk_targets_each_tolerated_responder() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let _handle = rpc.start();

    let target = NodeId::from_bytes([0x55; 16]);
    // LAN responder: tolerance-exempt (oracle IsLANIP).
    let lan_contact = TraversalContact {
        id: NodeId::from_bytes([0x11; 16]),
        addr: "192.168.1.60:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    // Public responder within tolerance: same high-32 chunk as the target.
    let mut close_id = [0xAA; 16];
    close_id[..4].copy_from_slice(&[0x55; 4]);
    let close_contact = TraversalContact {
        id: NodeId::from_bytes(close_id),
        addr: "8.8.8.10:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    // Public responder beyond tolerance: chunk-0 distance 0x55555555.
    let far_contact = TraversalContact {
        id: NodeId::ZERO,
        addr: "8.8.4.4:4672".parse().unwrap(),
        tcp_port: 0,
        version: 9,
    };
    let request = find_buddy_request(target);
    let responded = vec![
        lan_contact.clone(),
        close_contact.clone(),
        far_contact.clone(),
    ];

    let _ = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded: &responded,
            kind: TraversalKind::FindBuddy {
                request: request.clone(),
                refused_buddy_ips: HashSet::new(),
            },
            target,
            query_timeout: Duration::from_millis(30),
            emit_deadline: Instant::now() + Duration::from_millis(200),
            response_deadline: Instant::now() + Duration::from_millis(200),
            phase2_fanout: emulebb_kad_proto::constants::SEARCHFINDBUDDY_TOTAL,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(5),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;

    let outgoing = transport.drain_outgoing();
    let mut asked = Vec::new();
    for (addr, bytes) in &outgoing {
        let packet = KadPacket::decode(bytes).unwrap();
        let KadPacket::FindBuddyReq(sent) = packet else {
            panic!("expected KADEMLIA_FINDBUDDY_REQ");
        };
        assert_eq!(sent, request, "FINDBUDDY_REQ payload must be the request");
        asked.push(*addr);
    }
    assert!(asked.contains(&lan_contact.addr), "LAN responder asked");
    assert!(
        asked.contains(&close_contact.addr),
        "tolerated public responder asked"
    );
    assert!(
        !asked.contains(&far_contact.addr),
        "beyond-tolerance responder must be skipped"
    );
    assert_eq!(asked.len(), 2);
}

/// The action walk stops at the oracle answer target: each FINDBUDDY_REQ sent
/// counts as one answer (Search.cpp:892) and the manager stops the search at
/// SEARCHFINDBUDDY_TOTAL (SearchManager.cpp:324), so at most 10 responders are
/// ever asked per search round.
#[tokio::test(start_paused = true)]
async fn test_find_buddy_walk_replaces_refused_ips_within_the_oracle_answer_target() {
    let target = NodeId::from_bytes([0x55; 16]);
    let responded: Vec<TraversalContact> = (1u8..=12)
        .map(|n| {
            let mut id = target.0;
            id[15] ^= n;
            TraversalContact {
                id: NodeId::from_bytes(id),
                addr: SocketAddr::from(([192, 168, 1, n], 4672)),
                tcp_port: 0,
                version: 9,
            }
        })
        .collect();

    let refused_buddy_ips = [Ipv4Addr::new(192, 168, 1, 1)].into_iter().collect();
    let kind = TraversalKind::FindBuddy {
        request: find_buddy_request(target),
        refused_buddy_ips,
    };
    let mut candidates = responded
        .iter()
        .take(11)
        .map(|contact| TraversalCandidate {
            contact: contact.clone(),
            state: CandidateState::Responded,
            distance: contact.id.distance(&target),
        })
        .collect::<Vec<_>>();
    candidates[10].state = CandidateState::Pending;
    assert!(
        !lookup_phase_done(&candidates, &kind, 10),
        "the replacement must get a routing query"
    );
    candidates[10].state = CandidateState::Responded;
    assert!(lookup_phase_done(&candidates, &kind, 10));

    // Four initial credits plus six refills at 4 packets/s fit in two
    // seconds. At 1.4 s the final send must recheck its deadline after
    // waiting for credit. A paused clock isolates both cases from OS load.
    assert_buddy_dispatch(&responded, kind.clone(), target, Duration::from_secs(2), 10).await;
    assert_buddy_dispatch(&responded, kind, target, Duration::from_millis(1400), 9).await;
}

async fn assert_buddy_dispatch(
    responded: &[TraversalContact],
    kind: TraversalKind,
    target: NodeId,
    budget: Duration,
    expected_sent: usize,
) {
    use emulebb_kad_proto::constants::SEARCHFINDBUDDY_TOTAL;

    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig {
            class_budgets: emulebb_kad_net::RpcClassBudgetConfig {
                interactive_max_outbound_pps: 4,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let driver = rpc.start();

    let deadline = Instant::now() + budget;
    let phase = run_search_phase(
        &rpc,
        SearchPhaseConfig {
            dispatch_finished: None,
            responded,
            kind,
            target,
            query_timeout: Duration::from_millis(30),
            emit_deadline: deadline,
            response_deadline: deadline,
            phase2_fanout: SEARCHFINDBUDDY_TOTAL,
            last_lookup_response_at: None,
            jumpstart_idle_grace: Duration::ZERO,
            jumpstart_tick: Duration::from_millis(1),
            work_class: RpcWorkClass::Interactive,
            cancel: &CancellationToken::new(),
            result_tx: None,
        },
    )
    .await;
    driver.abort();

    assert_eq!(
        phase.dispatch,
        Phase2DispatchStats {
            attempted: SEARCHFINDBUDDY_TOTAL,
            sent: expected_sent,
        }
    );
    let asked: Vec<_> = transport
        .drain_outgoing()
        .into_iter()
        .map(|(addr, bytes)| {
            let KadPacket::FindBuddyReq(sent) = KadPacket::decode(&bytes).unwrap() else {
                panic!("expected KADEMLIA_FINDBUDDY_REQ");
            };
            assert_eq!(sent, find_buddy_request(target));
            addr
        })
        .collect();
    // Skip the refused first IP and walk the nearest remaining contacts
    // in order, with neither duplicates nor a request to the spare.
    let expected: Vec<_> = responded[1..=expected_sent]
        .iter()
        .map(|contact| contact.addr)
        .collect();
    assert_eq!(asked, expected);
}
