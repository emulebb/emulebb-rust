mod source_walk;

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use emulebb_ed2k::config::Ed2kRuntimeConfig;
use emulebb_ed2k::ed2k_server::{Ed2kFoundSource, Ed2kFoundSourceKey};
use emulebb_kad_dht::SourceResult;
use emulebb_kad_proto::Ed2kHash;

use super::{
    ED2K_SERVER_CALLBACK_COOLDOWN, cancel_ed2k_server_callback_request,
    claim_ed2k_server_callback_request, commit_ed2k_server_callback_request,
    configured_server_attempts, direct_download_candidate_sources, ed2k_server_callback_permitted,
    global_udp_source_batch_server_attempts, kad_source_result_to_ed2k_found_source,
    merge_download_sources,
};

async fn admit_kad_download_source(sources: &mut Vec<Ed2kFoundSource>, result: SourceResult) {
    super::admit_kad_download_source(sources, result, &mut |_| std::future::ready(true)).await;
}

fn kad_source(udp_port: u16) -> SourceResult {
    SourceResult {
        file_hash: Ed2kHash::from_bytes([0x31; 16]),
        source_id: Ed2kHash::from_bytes([0x32; 16]),
        ip: Ipv4Addr::new(198, 51, 100, 44),
        tcp_port: 4662,
        udp_port,
        obfuscation_options: Some(0x03),
        source_type: 1,
        buddy_id: None,
        buddy_ip: None,
        buddy_port: 0,
    }
}

#[test]
fn kad_high_id_source_preserves_nonzero_source_udp_port() {
    let source = kad_source_result_to_ed2k_found_source(kad_source(4672)).expect("mapped");

    assert!(!source.low_id);
    assert!(source.is_direct_dialable());
    assert_eq!(source.source_udp_port, Some(4672));
    assert_eq!(
        kad_source_result_to_ed2k_found_source(kad_source(0))
            .expect("mapped")
            .source_udp_port,
        None
    );
}

#[test]
fn kad_source_type_6_maps_to_direct_callback_only_and_gates_on_crypt_bit() {
    // Oracle KademliaSearchFile case 6: firewalled, reachable only by direct
    // UDP callback; dropped when the connect options lack bit 0x08.
    let mut result = kad_source(4672);
    result.source_type = 6;
    result.obfuscation_options = Some(0x0B);
    let source = kad_source_result_to_ed2k_found_source(result.clone()).expect("mapped");
    assert!(source.low_id, "type 6 must never be direct-dialed");
    assert!(!source.is_direct_dialable());
    assert!(!source.has_kad_buddy_reask_target());
    assert!(source.is_direct_callback_source());

    result.obfuscation_options = Some(0x03); // no direct-callback bit
    assert!(kad_source_result_to_ed2k_found_source(result).is_none());
}

#[test]
fn kad_source_route_types_exclude_missing_and_reserved_values() {
    for source_type in [0, 2, 7, u8::MAX] {
        let mut result = kad_source(4672);
        result.source_type = source_type;
        assert!(
            kad_source_result_to_ed2k_found_source(result).is_none(),
            "type {source_type}"
        );
    }

    for source_type in [1, 4] {
        let mut result = kad_source(4672);
        result.source_type = source_type;
        let source = kad_source_result_to_ed2k_found_source(result).unwrap();
        assert!(source.is_direct_dialable(), "type {source_type}");
    }

    for source_type in [3, 5] {
        let mut result = kad_source(4672);
        result.source_type = source_type;
        result.buddy_id = Some([0x33; 16]);
        result.buddy_ip = Some(Ipv4Addr::new(198, 51, 100, 45));
        result.buddy_port = 4673;
        let source = kad_source_result_to_ed2k_found_source(result).unwrap();
        assert!(!source.is_direct_dialable(), "type {source_type}");
        assert!(source.has_kad_buddy_reask_target(), "type {source_type}");
    }
}

#[tokio::test]
async fn active_kad_source_selection_admits_usable_same_endpoint_observation_in_both_orders() {
    let usable = kad_source(4672);
    let mut independent = usable.clone();
    independent.ip = Ipv4Addr::new(198, 51, 100, 45);
    let mut unsupported = usable.clone();
    unsupported.source_type = 2;
    let mut crypt_required_without_identity = usable.clone();
    crypt_required_without_identity.obfuscation_options = Some(0x07);
    crypt_required_without_identity.source_id = Ed2kHash::from_bytes([0; 16]);

    for unusable in [&unsupported, &crypt_required_without_identity] {
        for observations in [
            [unusable, &usable, &independent],
            [&usable, unusable, &independent],
        ] {
            let mut sources = Vec::new();
            for result in observations {
                admit_kad_download_source(&mut sources, result.clone()).await;
            }
            let candidates = direct_download_candidate_sources(&sources, &Default::default());
            assert_eq!(candidates, sources);
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].ip, usable.ip);
            assert_eq!(candidates[0].user_hash, Some(usable.source_id.0));
            assert_eq!(
                candidates[0].obfuscation_options,
                usable.obfuscation_options
            );
            assert_eq!(candidates[1].ip, independent.ip);
        }
    }

    let mut sources = Vec::new();
    admit_kad_download_source(&mut sources, unsupported).await;
    admit_kad_download_source(&mut sources, crypt_required_without_identity).await;
    assert!(sources.is_empty());
}

#[tokio::test]
async fn active_kad_source_selection_preserves_buddy_and_direct_udp_callback_routes() {
    let buddy_reask = anonymous_kad_buddy_source(4672);
    let mut findsource = buddy_reask.clone();
    findsource.source_id = Ed2kHash::from_bytes([0x53; 16]);
    findsource.buddy_ip = None;
    findsource.buddy_port = 0;
    let mut direct_callback = kad_source(4672);
    direct_callback.source_type = 6;
    direct_callback.obfuscation_options = Some(0x0b);
    let mut anonymous_callback = direct_callback.clone();
    anonymous_callback.source_id = Ed2kHash::from_bytes([0; 16]);

    let mut sources = Vec::new();
    for source in [anonymous_callback, buddy_reask, findsource, direct_callback] {
        admit_kad_download_source(&mut sources, source).await;
    }
    assert_eq!(sources.len(), 3);
    assert!(sources[0].has_kad_buddy_reask_target());
    assert!(crate::kad_callback_initiator::kad_callback_key(&sources[1]).is_some());
    assert!(sources[1].buddy_endpoint.is_none());
    assert!(sources[2].is_direct_callback_source());
}

#[test]
fn kad_source_entry_hash_is_optional_for_every_supported_route_type() {
    let mut marker_only = [0; 16];
    marker_only[5] = 14;
    marker_only[14] = 111;
    let real_hash = [0x32; 16];
    let buddy_ip = Ipv4Addr::new(198, 51, 100, 45);
    let buddy_id = [0x33; 16];

    for source_type in [1, 3, 4, 5, 6] {
        for (entry_hash, expected_hash) in [
            (real_hash, Some(real_hash)),
            ([0; 16], None),
            (marker_only, None),
        ] {
            let mut result = kad_source(4672);
            result.source_type = source_type;
            result.source_id = Ed2kHash::from_bytes(entry_hash);
            let buddy_relay = matches!(source_type, 3 | 5);
            let direct_callback = source_type == 6;
            let direct_tcp = matches!(source_type, 1 | 4);
            result.obfuscation_options = Some(if direct_callback { 0x0b } else { 0x07 });
            if buddy_relay {
                result.buddy_id = Some(buddy_id);
                result.buddy_ip = Some(buddy_ip);
                result.buddy_port = 4673;
            }

            let source = kad_source_result_to_ed2k_found_source(result.clone()).expect("mapped");
            assert_eq!(source.user_hash, expected_hash, "type {source_type}");
            assert_eq!(source.file_hash, result.file_hash);
            assert_eq!(source.ip, result.ip);
            assert_eq!(source.tcp_port, result.tcp_port);
            assert_eq!(source.source_udp_port, Some(4672));
            assert_eq!(source.obfuscation_options, result.obfuscation_options);
            assert_eq!(source.source_server, None);
            assert_eq!(source.low_id, !direct_tcp);
            assert_eq!(
                source.is_direct_dialable(),
                direct_tcp && expected_hash.is_some()
            );
            if direct_tcp {
                // Without required crypt, the same endpoint can be dialed anonymously.
                let mut result = result.clone();
                result.obfuscation_options = Some(0x03);
                let source = kad_source_result_to_ed2k_found_source(result).expect("mapped");
                assert!(source.is_direct_dialable());
            }
            assert_eq!(source.has_kad_buddy_reask_target(), buddy_relay);
            assert_eq!(source.buddy_id, buddy_relay.then_some(buddy_id));
            assert_eq!(
                source.buddy_endpoint,
                buddy_relay.then_some((buddy_ip, 4673))
            );
            // The route remains discoverable. The sender requires source.user_hash.
            assert_eq!(source.is_direct_callback_source(), direct_callback);
            if !direct_tcp {
                let expected_key = match expected_hash {
                    Some(user_hash) => Ed2kFoundSourceKey::HashedLowId { user_hash },
                    None if buddy_relay => Ed2kFoundSourceKey::AnonymousKadBuddy {
                        reply_endpoint: (result.ip, 4672),
                    },
                    None => Ed2kFoundSourceKey::UnscopedLowId {
                        client_id: u32::from(result.ip),
                        tcp_port: result.tcp_port,
                    },
                };
                assert_eq!(source.identity_key(), expected_key);
            }
        }
    }
}

fn anonymous_kad_buddy_source(udp_port: u16) -> SourceResult {
    let mut result = kad_source(udp_port);
    result.source_id = Ed2kHash::from_bytes([0; 16]);
    result.source_type = 3;
    result.buddy_id = Some([0x33; 16]);
    result.buddy_ip = Some(Ipv4Addr::new(198, 51, 100, 45));
    result.buddy_port = 4673;
    result
}

#[tokio::test]
async fn shared_tcp_endpoint_keeps_distinct_kad_routes_without_a_direct_dial() {
    let mut direct = kad_source(4672);
    let own = super::OwnSourceIdentity {
        user_hash: [0x41; 16],
        endpoints: vec![(direct.ip, direct.tcp_port)],
    };
    let tcp = kad_source_result_to_ed2k_found_source(direct.clone()).unwrap();
    direct.source_type = 6;
    direct.obfuscation_options = Some(0x0b);
    let udp = kad_source_result_to_ed2k_found_source(direct.clone()).unwrap();
    let mut buddy = anonymous_kad_buddy_source(4682);
    buddy.source_id = direct.source_id;
    for kind in [3, 5] {
        buddy.source_type = kind;
        let relay = kad_source_result_to_ed2k_found_source(buddy.clone()).unwrap();
        let mut neighbour = relay.clone();
        neighbour.user_hash = Some([0x43; 16]);
        neighbour.buddy_id = Some([0x45; 16]);
        for (first, second) in [(&udp, &relay), (&relay, &udp)] {
            let mut sources = Vec::new();
            for source in [first, &tcp, &neighbour, second, first, second] {
                merge_download_sources(&mut sources, vec![source.clone()]);
            }
            assert_eq!(super::drop_self_sources(&mut sources, &own), 1);
            assert_eq!(sources, [first.clone(), neighbour.clone(), second.clone()]);
            assert!(direct_download_candidate_sources(&sources, &Default::default()).is_empty());
            let routes = crate::download_preparation::kad_callback_routes(&sources);
            assert_eq!(routes, [(&udp, Some(&relay)), (&neighbour, None)]);
        }
    }
}

#[test]
fn shared_tcp_endpoint_never_exempts_own_or_incomplete_routes() {
    let mut result = anonymous_kad_buddy_source(4672);
    result.source_id = Ed2kHash::from_bytes([0x32; 16]);
    let own = super::OwnSourceIdentity {
        user_hash: [0x41; 16],
        endpoints: vec![(result.ip, result.tcp_port)],
    };
    let relay = kad_source_result_to_ed2k_found_source(result).unwrap();
    let mut udp = relay.clone();
    udp.buddy_id = None;
    udp.buddy_endpoint = None;
    udp.obfuscation_options = Some(0x08);
    for source in [&relay, &udp] {
        for hash in [None, Some([0; 16]), Some(own.user_hash)] {
            let mut untrusted = source.clone();
            untrusted.user_hash = hash;
            assert!(own.matches(&untrusted));
        }
        let mut moved = source.clone();
        moved.tcp_port += 1;
        assert!(!own.matches(&moved));
        moved.user_hash = Some(own.user_hash);
        assert!(own.matches(&moved));
        let mut server = source.clone();
        server.source_server = Some("192.0.2.1:4661".parse().unwrap());
        assert!(own.matches(&server));
        assert!(own.matches_endpoint(source.ip, source.tcp_port, source.user_hash.as_ref()));
    }
    let mut incomplete = relay.clone();
    incomplete.buddy_id = Some([0; 16]);
    assert!(own.matches(&incomplete));
    for endpoint in [
        None,
        Some((Ipv4Addr::UNSPECIFIED, 4673)),
        Some((relay.ip, 0)),
    ] {
        incomplete = relay.clone();
        incomplete.buddy_endpoint = endpoint;
        assert!(own.matches(&incomplete));
    }
    for port in [None, Some(0)] {
        udp.source_udp_port = port;
        assert!(own.matches(&udp));
    }
}

#[tokio::test]
async fn shared_tcp_endpoint_stream_rechecks_mapping_identity_and_bans() {
    use crate::{EmulebbCore, FileIndex};
    use emulebb_ed2k::reachability::NatPortGrant;
    use tokio_util::sync::CancellationToken;

    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let network = crate::tests::test_network_config_with_store(
        &crate::unique_runtime_dir("shared-tcp-endpoint"),
        Default::default(),
        Default::default(),
    );
    let lease = core.ed2k_reachability_authority.begin_runtime();
    let writer = lease.writer();
    let mut result = kad_source(4672);
    result.ip = Ipv4Addr::new(203, 0, 113, 7);
    writer.set_fallback_public_ip(result.ip);
    let hash = result.file_hash;
    let token = emulebb_metadata::JobToken {
        job_id: emulebb_metadata::JobId::new(1).unwrap(),
        generation: 1,
    };
    let _guard = core.download_attempts.try_prepare(token, hash).unwrap();
    let cancel = CancellationToken::new();
    let accept =
        |source| core.register_kad_source_observation(&network, &cancel, token, hash, source);
    for port in [network.listen_port, 5678] {
        if port != network.listen_port {
            writer.set_nat_mapped_ports(NatPortGrant::new(port, None), None);
        }
        result.tcp_port = port;
        result.source_type = 1;
        let tcp = kad_source_result_to_ed2k_found_source(result.clone()).unwrap();
        assert!(!accept(tcp).await);
        result.source_type = 6;
        result.obfuscation_options = Some(0x0b);
        let udp = kad_source_result_to_ed2k_found_source(result.clone()).unwrap();
        assert!(accept(udp.clone()).await);
        assert!(accept(udp).await);
        assert_eq!(
            core.state
                .lock()
                .await
                .download_source_registry
                .candidate_count_for_file(Instant::now(), hash),
            1
        );
    }
    let udp = kad_source_result_to_ed2k_found_source(result.clone()).unwrap();
    core.ed2k_transfers.ban_store().ban(Some(result.ip), None);
    assert!(!accept(udp).await);
}

#[test]
fn shared_tcp_endpoint_does_not_merge_conflicting_known_identities() {
    let hash = Ed2kHash::from_bytes([0x33; 16]);
    let direct = direct_source(hash, Ipv4Addr::new(198, 51, 100, 10), 4662);
    for mut first in [direct, low_id_source(hash, 17, "192.0.2.1:4661")] {
        first.user_hash = Some([0x21; 16]);
        let mut other = first.clone();
        other.user_hash = Some([0x22; 16]);
        other.obfuscated = true;
        other.obfuscation_options = Some(0x07);
        other.source_udp_port = Some(4672);
        if !other.low_id {
            other.source_server = Some("192.0.2.2:4661".parse().unwrap());
        }
        let mut merged = vec![first.clone()];
        merge_download_sources(&mut merged, vec![other.clone()]);
        assert_eq!(merged, [first.clone()]);
        other.user_hash = first.user_hash;
        merge_download_sources(&mut merged, vec![other.clone()]);
        assert_eq!(merged, [other]);
    }
}

#[tokio::test]
async fn alternate_kad_routes_keep_both_complete_offers_in_either_order() {
    let mut direct = kad_source(4672);
    direct.source_type = 6;
    direct.obfuscation_options = Some(0x0b);
    let mut buddy = anonymous_kad_buddy_source(4682);
    buddy.source_id = direct.source_id;
    buddy.ip = Ipv4Addr::new(198, 51, 100, 46);
    buddy.tcp_port = 4663;
    buddy.obfuscation_options = Some(0x07);
    let via_udp = kad_source_result_to_ed2k_found_source(direct.clone()).unwrap();
    for kind in [3, 5] {
        buddy.source_type = kind;
        let via_buddy = kad_source_result_to_ed2k_found_source(buddy.clone()).unwrap();
        assert_eq!(via_udp.identity_key(), via_buddy.identity_key());
        for (first, second) in [(&direct, &buddy), (&buddy, &direct)] {
            let mut sources = Vec::new();
            for report in [first, second, second, first] {
                admit_kad_download_source(&mut sources, report.clone()).await;
            }
            assert_eq!(
                sources.len(),
                2,
                "a peer has two independently learned Kad routes"
            );
            assert!(sources.contains(&via_udp));
            assert!(sources.contains(&via_buddy));
            assert!(sources.iter().all(|source| !source.is_direct_dialable()));

            // Repeated advertisements must not grow either route or silently
            // graft the new flags and return port onto a different observation.
            for port in 5000..5100 {
                let mut later = second.clone();
                later.udp_port = port;
                later.obfuscation_options = Some(0x0f);
                admit_kad_download_source(&mut sources, later).await;
            }
            assert_eq!(sources.len(), 2);
            assert!(sources.contains(&via_udp));
            assert!(sources.contains(&via_buddy));
        }
    }
}

#[tokio::test]
async fn alternate_kad_routes_never_invent_a_buddy_or_downgrade_a_complete_offer() {
    let mut first = anonymous_kad_buddy_source(0);
    first.source_id = kad_source(4672).source_id;
    first.buddy_ip = None;
    first.buddy_port = 0;
    let mut other = anonymous_kad_buddy_source(4682);
    other.source_id = first.source_id;
    other.buddy_id = Some([0x44; 16]);
    other.obfuscation_options = Some(0x07);
    let mut matching = other.clone();
    matching.buddy_id = first.buddy_id;
    let mut sources = Vec::new();
    admit_kad_download_source(&mut sources, first.clone()).await;
    let look_up = sources[0].clone();
    assert!(crate::kad_callback_initiator::kad_callback_key(&look_up).is_some());
    admit_kad_download_source(&mut sources, other.clone()).await;
    assert_eq!(
        sources,
        [look_up],
        "another Buddy cannot complete the first ID"
    );
    admit_kad_download_source(&mut sources, matching.clone()).await;
    admit_kad_download_source(&mut sources, first).await;
    admit_kad_download_source(&mut sources, other).await;
    let complete = kad_source_result_to_ed2k_found_source(matching).unwrap();
    assert_eq!(sources, [complete]);
}

#[test]
fn alternate_kad_routes_try_the_known_peer_before_the_next_deadline() {
    let mut direct = kad_source(4672);
    direct.source_type = 6;
    direct.obfuscation_options = Some(0x0b);
    let direct = kad_source_result_to_ed2k_found_source(direct).unwrap();
    let mut buddy =
        kad_source_result_to_ed2k_found_source(anonymous_kad_buddy_source(4682)).unwrap();
    let anonymous = buddy.clone();
    buddy.user_hash = direct.user_hash;
    let mut independent = buddy.clone();
    independent.user_hash = Some([0x63; 16]);

    for (first, last) in [(&direct, &buddy), (&buddy, &direct)] {
        let offers = [
            first.clone(),
            independent.clone(),
            anonymous.clone(),
            last.clone(),
        ];
        assert_eq!(
            crate::download_preparation::kad_callback_routes(&offers),
            [(&direct, Some(&buddy)), (&independent, None)]
        );
    }
}

#[test]
fn anonymous_kad_buddy_and_direct_callback_offers_stay_separate_in_both_orders() {
    let buddy = kad_source_result_to_ed2k_found_source(anonymous_kad_buddy_source(4682)).unwrap();
    let mut direct = kad_source(4672);
    direct.source_id = Ed2kHash::from_bytes([0; 16]);
    direct.source_type = 6;
    direct.obfuscation_options = Some(0x0b);
    let direct = kad_source_result_to_ed2k_found_source(direct).unwrap();

    for (first, second) in [(&direct, &buddy), (&buddy, &direct)] {
        let mut sources = vec![first.clone()];
        merge_download_sources(&mut sources, vec![second.clone()]);
        assert_eq!(sources, [first.clone(), second.clone()]);
    }
}

#[test]
fn anonymous_kad_buddy_offers_share_only_the_same_reply_endpoint() {
    let first = kad_source_result_to_ed2k_found_source(anonymous_kad_buddy_source(4672)).unwrap();
    let mut alias = anonymous_kad_buddy_source(4672);
    alias.source_type = 5;
    alias.tcp_port = 4692;
    alias.obfuscation_options = None;
    alias.buddy_id = Some([0x44; 16]);
    alias.buddy_ip = Some(Ipv4Addr::new(198, 51, 100, 46));
    alias.buddy_port = 4674;
    let same_port = kad_source_result_to_ed2k_found_source(alias.clone()).unwrap();
    alias.udp_port = 4682;
    alias.tcp_port = first.tcp_port;
    let different_port = kad_source_result_to_ed2k_found_source(alias).unwrap();

    for (first, alias) in [(&first, &same_port), (&same_port, &first)] {
        let mut sources = vec![first.clone()];
        merge_download_sources(&mut sources, vec![alias.clone(), different_port.clone()]);
        assert_eq!(sources, [first.clone(), different_port.clone()]);
    }
}

#[test]
fn incomplete_anonymous_kad_buddy_offers_do_not_form_a_new_route() {
    let mut id_only = anonymous_kad_buddy_source(4672);
    id_only.buddy_ip = None;
    let mut endpoint_only = anonymous_kad_buddy_source(4682);
    endpoint_only.buddy_id = None;
    let id_only = kad_source_result_to_ed2k_found_source(id_only).unwrap();
    let endpoint_only = kad_source_result_to_ed2k_found_source(endpoint_only).unwrap();

    for (first, second) in [(&id_only, &endpoint_only), (&endpoint_only, &id_only)] {
        let mut sources = vec![first.clone()];
        merge_download_sources(&mut sources, vec![second.clone()]);
        assert_eq!(sources.as_slice(), std::slice::from_ref(first));
        assert!(!sources[0].has_kad_buddy_reask_target());
    }
}

#[test]
fn global_udp_source_batch_attempts_cover_effective_server_list() {
    let mut config = Ed2kRuntimeConfig {
        source_server_attempt_budget: 1,
        server_endpoints: vec![
            "192.0.2.10:4661".to_string(),
            "192.0.2.20:4661".to_string(),
            "192.0.2.30:4661".to_string(),
        ],
        ..Ed2kRuntimeConfig::default()
    };

    assert_eq!(configured_server_attempts(&config), 3);
    assert_eq!(global_udp_source_batch_server_attempts(&config), 3);

    // Directory additions need not repeat the configured endpoints.
    config
        .server_entries
        .push(emulebb_ed2k::config::Ed2kServerEntry {
            host: "extra.example".into(),
            port: 4661,
            ..Default::default()
        });
    assert_eq!(global_udp_source_batch_server_attempts(&config), 4);
    assert_eq!(configured_server_attempts(&config), 3);

    config.server_endpoints.clear();
    assert_eq!(global_udp_source_batch_server_attempts(&config), 1);
}

#[test]
fn server_callback_claim_is_peer_scoped_for_a4af_and_uses_twenty_minute_gate() {
    let mut last_sent = HashMap::new();
    let now = Instant::now();
    let server_a = "192.0.2.1:4661".parse().unwrap();
    let server_b = "192.0.2.2:4661".parse().unwrap();

    let first =
        claim_ed2k_server_callback_request(&mut last_sent, server_a, 0x1234, None, now).unwrap();
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server_a,
            0x1234,
            None,
            now + Duration::from_secs(30)
        )
        .is_none()
    );
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server_b,
            0x1234,
            None,
            now + Duration::from_secs(30)
        )
        .is_some()
    );
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server_a,
            0x5678,
            None,
            now + Duration::from_secs(30)
        )
        .is_some()
    );
    let committed_at = now + Duration::from_secs(5 * 60);
    assert!(commit_ed2k_server_callback_request(
        &mut last_sent,
        first,
        None,
        committed_at,
    ));
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server_a,
            0x1234,
            None,
            now + ED2K_SERVER_CALLBACK_COOLDOWN
        )
        .is_none()
    );
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server_a,
            0x1234,
            None,
            committed_at + ED2K_SERVER_CALLBACK_COOLDOWN
        )
        .is_some()
    );
}

#[test]
fn server_callback_cooldown_cancel_releases_exact_linear_claim() {
    let mut last_sent = HashMap::new();
    let now = Instant::now();
    let server = "192.0.2.1:4661".parse().unwrap();
    let first =
        claim_ed2k_server_callback_request(&mut last_sent, server, 0x1234, None, now).unwrap();

    assert!(cancel_ed2k_server_callback_request(&mut last_sent, first));
    let replacement = claim_ed2k_server_callback_request(
        &mut last_sent,
        server,
        0x1234,
        None,
        now + Duration::from_secs(1),
    )
    .unwrap();
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server,
            0x1234,
            None,
            now + Duration::from_secs(2),
        )
        .is_none()
    );
    assert!(cancel_ed2k_server_callback_request(
        &mut last_sent,
        replacement
    ));
    assert!(
        claim_ed2k_server_callback_request(
            &mut last_sent,
            server,
            0x1234,
            None,
            now + Duration::from_secs(3),
        )
        .is_some()
    );
}

#[test]
fn server_callback_requires_self_high_id_and_a_source_server() {
    use std::net::SocketAddr;

    let connected: SocketAddr = "203.0.113.5:4661".parse().unwrap();
    let other: SocketAddr = "203.0.113.9:4661".parse().unwrap();

    // HighID (not firewalled) + source registered on our connected server:
    // CanDoCallback passes and TryToConnect reaches CCS_SERVERCALLBACK.
    assert!(ed2k_server_callback_permitted(
        false,
        Some(connected),
        Some(connected)
    ));
    // LowID self (firewalled): CanDoCallback forbids the same-server callback
    // ("breaks the protocol and will get us banned") -> no OP_CALLBACKREQUEST.
    assert!(!ed2k_server_callback_permitted(
        true,
        Some(connected),
        Some(connected)
    ));
    // A different source server uses the legacy global UDP callback lane.
    assert!(ed2k_server_callback_permitted(
        false,
        Some(other),
        Some(connected)
    ));
    // Global UDP does not require a current TCP server session.
    assert!(ed2k_server_callback_permitted(false, Some(connected), None));
    // Without source-server provenance neither relay can be addressed.
    assert!(!ed2k_server_callback_permitted(
        false,
        None,
        Some(connected)
    ));
}

fn direct_source(file_hash: Ed2kHash, ip: Ipv4Addr, tcp_port: u16) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash,
        ip,
        tcp_port,
        client_id: u32::from(ip),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

fn low_id_source(file_hash: Ed2kHash, client_id: u32, server: &str) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash,
        ip: Ipv4Addr::from(client_id.to_le_bytes()),
        tcp_port: 4662,
        client_id,
        low_id: true,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: Some(server.parse().unwrap()),
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

#[test]
fn download_source_merge_keeps_low_ids_from_different_servers() {
    let file_hash = Ed2kHash::from_bytes([0x34; 16]);
    let mut sources = vec![low_id_source(file_hash, 17, "192.0.2.1:4661")];

    merge_download_sources(
        &mut sources,
        vec![low_id_source(file_hash, 17, "192.0.2.2:4661")],
    );

    assert_eq!(sources.len(), 2);
}

#[test]
fn download_source_merge_deduplicates_high_ids_from_different_servers() {
    let file_hash = Ed2kHash::from_bytes([0x35; 16]);
    let mut first = direct_source(file_hash, Ipv4Addr::new(198, 51, 100, 10), 4662);
    first.source_server = Some("192.0.2.1:4661".parse().unwrap());
    let mut duplicate = first.clone();
    duplicate.source_server = Some("192.0.2.2:4661".parse().unwrap());
    let mut sources = vec![first];

    merge_download_sources(&mut sources, vec![duplicate]);

    assert_eq!(sources.len(), 1);
}

#[test]
fn remembered_sources_are_merged_with_non_empty_fresh_sources() {
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);
    let fresh = direct_source(file_hash, Ipv4Addr::new(198, 51, 100, 10), 4662);
    let remembered = direct_source(file_hash, Ipv4Addr::new(198, 51, 100, 20), 4662);
    let duplicate = fresh.clone();
    let mut sources = vec![fresh];

    let before = sources.len();
    merge_download_sources(&mut sources, vec![remembered, duplicate]);

    assert_eq!(sources.len() - before, 1);
    assert_eq!(sources.len(), 2);
    assert!(
        sources
            .iter()
            .any(|source| source.ip == Ipv4Addr::new(198, 51, 100, 10))
    );
    assert!(
        sources
            .iter()
            .any(|source| source.ip == Ipv4Addr::new(198, 51, 100, 20))
    );
}
