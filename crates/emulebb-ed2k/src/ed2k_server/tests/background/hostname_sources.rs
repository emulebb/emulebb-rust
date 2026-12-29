//! Source discovery before and after a hostname's first status response.
use super::*;
use crate::{
    config::{Ed2kRuntimeConfig, Ed2kServerEntry},
    ed2k_server::{
        Ed2kUdpSourceBatchSearchOptions, Ed2kUdpSourceBatchTarget, OP_GLOBSERVSTATREQ,
        configured_server_entries, resolve_server_entry, search_source_udp_server_batches,
        udp_runtime::{read_server_udp_packet, send_server_udp_status_request},
    },
    ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX,
    networking::EgressRoute,
};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Copy)]
enum Status {
    Delayed,
    Silent,
    VerifiedLegacy,
}

#[tokio::test]
async fn hostname_udp_source_discovery_preserves_unsent_large_files_and_paces_retries() {
    for status in [Status::Delayed, Status::Silent, Status::VerifiedLegacy] {
        tokio::time::timeout(Duration::from_secs(8), exercise(status))
            .await
            .unwrap_or_else(|_| panic!("hostname search stalled with {status:?} status"));
    }
}

async fn exercise(status: Status) {
    let (listener, server) = bind_status_poll_test_server().await;
    let port = listener.local_addr().unwrap().port();
    let mut config = Ed2kRuntimeConfig {
        egress_route: EgressRoute::DirectSystemRoute,
        server_endpoints: vec![format!("localhost:{port}")],
        obfuscation_enabled: false,
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let ip = crate::test_bind_ip();
    let row = configured_server_entries(&config).unwrap().remove(0);
    let mut resolved = resolve_server_entry(&row, ip, &config).await.unwrap();
    assert_eq!(resolved.base_endpoint(), listener.local_addr().unwrap());
    let client = UdpSocket::bind((ip, 0)).await.unwrap();
    let challenge = send_server_udp_status_request(&client, &resolved)
        .await
        .unwrap();
    let mut request = [0; 32];
    let (count, peer) = server.recv_from(&mut request).await.unwrap();
    assert_eq!(count, 6);
    assert_eq!(request[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
    assert_eq!(request[2..count], challenge.to_le_bytes());

    let large = Ed2kUdpSourceBatchTarget {
        file_hash: Ed2kHash([0x41; 16]),
        file_size: ED2K_LEGACY_FILE_SIZE_MAX + 1,
    };
    let mut previous = None;
    for round in 0..2 {
        let upgraded = matches!(status, Status::Delayed) && round == 1;
        if upgraded || (matches!(status, Status::VerifiedLegacy) && round == 0) {
            let flags = if upgraded {
                SERVER_UDP_FLAG_EXT_GETSOURCES
                    | SERVER_UDP_FLAG_EXT_GETSOURCES2
                    | SERVER_UDP_FLAG_LARGEFILES
            } else {
                0
            };
            let (endpoint, udp_flags) =
                accepted_status(&server, &client, peer, &mut resolved, challenge, flags).await;
            assert_eq!(endpoint, config.server_endpoints[0]);
            assert_eq!(udp_flags, flags);
            // Model Core publishing the accepted flags for the next immutable walk.
            config.server_entries.push(Ed2kServerEntry {
                host: row.host.clone(),
                port,
                udp_flags,
                ..Default::default()
            });
        }

        // Put the large file first. An unknown or legacy row must still send
        // the next ordinary hash and leave the skipped file off the cooldown.
        let small = Ed2kUdpSourceBatchTarget {
            file_hash: Ed2kHash([0x42 + round; 16]),
            file_size: 1024,
        };
        let cancel = CancellationToken::new();
        // End each round at the first dispatch, carrying the actual send time
        // into the next round without waiting out the final receive window.
        let mut sent = Vec::new();
        let replies = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip: ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &[large, small],
                last_sent_at: previous,
                timeout: Duration::from_secs(5),
                cancel: &cancel,
            },
            |hashes, time| {
                sent.push((hashes.to_vec(), time));
                cancel.cancel();
            },
        )
        .await
        .unwrap();
        assert!(replies.is_empty());
        let [(hashes, at)] = sent.as_slice() else {
            panic!("expected exactly one datagram")
        };
        if let Some(last) = previous {
            assert!(at.duration_since(last) >= Duration::from_secs(1));
        }
        previous = Some(*at);
        eprintln!(
            "{status:?} round {round} start to send {:?}, hashes {}",
            at.duration_since(started),
            hashes.len()
        );

        check_datagram(&server, hashes, large, small, upgraded).await;
    }
}

async fn accepted_status(
    server: &UdpSocket,
    client: &UdpSocket,
    peer: SocketAddr,
    resolved: &mut ResolvedServerEntry,
    challenge: u32,
    flags: u32,
) -> (String, u32) {
    let mut outstanding = Some(challenge);
    let mut reply = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
    reply.extend(server_status_payload(challenge, 42, 1, Some(flags)));
    server.send_to(&reply, peer).await.unwrap();
    let packet = read_server_udp_packet(client, resolved)
        .await
        .unwrap()
        .unwrap();
    let (events, mut inbox) = ed2k_server_list_event_channel();
    handle_background_udp_packet(
        resolved,
        &packet,
        &mut Ed2kServerState::default(),
        &mut outstanding,
        None,
        1,
        Some(&events),
    );
    let Ed2kServerListEvent::StatusUpdated {
        endpoint,
        udp_flags,
        udp_evidence: Some(_),
        ..
    } = inbox.try_recv().unwrap()
    else {
        panic!("expected matched UDP status")
    };
    assert_eq!(outstanding, None);

    (endpoint, udp_flags)
}

async fn check_datagram(
    server: &UdpSocket,
    hashes: &[Ed2kHash],
    large: Ed2kUdpSourceBatchTarget,
    small: Ed2kUdpSourceBatchTarget,
    upgraded: bool,
) {
    let mut bytes = [0; 64];
    let (len, _) = server.recv_from(&mut bytes).await.unwrap();
    if upgraded {
        assert_eq!(hashes, [large.file_hash, small.file_hash]);
        assert_eq!(len, 50);
        assert_eq!(bytes[..2], [OP_EDONKEYPROT, OP_GLOBGETSOURCES2]);
        assert_eq!(bytes[2..18], large.file_hash.0);
        assert_eq!(bytes[18..22], [0; 4]);
        assert_eq!(bytes[22..30], large.file_size.to_le_bytes());
        assert_eq!(bytes[30..46], small.file_hash.0);
        assert_eq!(bytes[46..len], 1024_u32.to_le_bytes());
    } else {
        assert_eq!(hashes, [small.file_hash]);
        assert_eq!(bytes[..2], [OP_EDONKEYPROT, OP_GLOBGETSOURCES]);
        assert_eq!(bytes[2..len], small.file_hash.0);
    }
}
