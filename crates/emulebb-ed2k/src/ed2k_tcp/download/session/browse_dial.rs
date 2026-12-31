//! A browse-only outbound connection with the usual transport admission and peer HELLO.
use std::net::SocketAddrV4;

use crate::ed2k_tcp::{
    Ed2kPeerConnectionOrigin, Ed2kTransport, PeerBrowseDial, PeerBrowseStatus,
    PeerHelloUdpReachability, browse::requests::IDLE_TIMEOUT,
    encode_hello_request_with_share_policy,
};
use crate::ed2k_transfer::Ed2kSourceConnectionAdmission;
use crate::networking::EgressBinding;

use super::*;

const FLOW: &str = "peer_browse";
// Large native listings can take several successful request/response rounds.
// Limit the whole connection separately from the 90-second wait for progress.
const MAX_BROWSE_DURATION: Duration = Duration::from_secs(5 * 60);

/// Route and identity options for a known directly dialable peer.
pub struct PeerBrowseDialOptions<'a> {
    pub binding: EgressBinding,
    pub endpoint: SocketAddrV4,
    pub expected_hash: Option<[u8; 16]>,
    pub peer_connect_options: Option<u8>,
    pub hello: Ed2kHelloIdentity,
    pub hello_udp_reachability: Option<PeerHelloUdpReachability>,
    pub server_state:
        Option<std::sync::Arc<tokio::sync::RwLock<crate::ed2k_server::Ed2kServerState>>>,
    pub secure_ident: &'a Ed2kSecureIdent,
    pub runtime: &'a Ed2kTransferRuntime,
    pub connect_timeout: Duration,
}

/// Resolve an admitted browse into its existing result page without opening a
/// download job or entering the peer's upload queue.
pub async fn browse_disconnected_peer(
    mut dial: PeerBrowseDial,
    mut options: PeerBrowseDialOptions<'_>,
) {
    options.expected_hash = options.expected_hash.filter(|hash| *hash != [0; 16]);
    if options
        .runtime
        .is_client_banned(Some(*options.endpoint.ip()), options.expected_hash.as_ref())
    {
        dial.finish(PeerBrowseStatus::Denied);
        return;
    }
    if !dial.pending() {
        return;
    }
    let Ed2kSourceConnectionAdmission::Admitted {
        permit: _permit, ..
    } = options.runtime.try_admit_source_connection()
    else {
        dial.finish(PeerBrowseStatus::Limit);
        return;
    };
    let result = drive_browse(&mut dial, &options).await;
    if let Err(error) = result {
        dial.finish(if error.is::<tokio::time::error::Elapsed>() {
            PeerBrowseStatus::Timeout
        } else {
            PeerBrowseStatus::Disconnected
        });
        tracing::debug!(%error, "Outbound shared-file browse ended");
    }
}

async fn drive_browse(
    dial: &mut PeerBrowseDial,
    options: &PeerBrowseDialOptions<'_>,
) -> Result<()> {
    let remote = SocketAddr::V4(options.endpoint);
    let runtime = options.runtime;
    let _endpoint = runtime.track_peer_endpoint(remote);
    let needs_hello = async {
        let transport = Ed2kTransport::connect_outgoing(
            FLOW,
            options.binding.clone(),
            remote,
            options.hello.connect_options,
            options.expected_hash,
            options.peer_connect_options,
            options.connect_timeout,
        )
        .await?;
        let mut dispatcher = Ed2kPeerDispatcher::new(
            transport,
            remote,
            Ed2kPeerConnectionOrigin::OutboundEstablished,
        )
        .with_hello_udp_reachability(options.hello_udp_reachability.clone());
        let connected = runtime.register_peer_connection(remote.ip());
        runtime.mark_connection_established();
        let wire_identity = dispatcher.current_hello_identity(&options.hello).await;
        let hello = encode_hello_request_with_share_policy(
            &wire_identity,
            !runtime.advertises_shared_files(),
        );
        dispatcher
            .write_all_diagnostic(FLOW, remote, "hello", &hello)
            .await?;
        Ok::<_, anyhow::Error>((dispatcher, connected))
    };
    let deadline = tokio::time::Instant::now() + options.connect_timeout;
    let (mut dispatcher, _connected) = tokio::time::timeout_at(deadline, needs_hello).await??;
    // Bound writes as well as reads while holding the source permit. Record a
    // timeout before the dispatcher drops its session and marks it disconnected.
    let exchange = exchange_browse(dial, options, &mut dispatcher, deadline);
    match tokio::time::timeout_at(deadline + MAX_BROWSE_DURATION, exchange).await {
        Ok(result) => result,
        Err(_) => {
            dial.finish(PeerBrowseStatus::Timeout);
            Ok(())
        }
    }
}

async fn exchange_browse(
    dial: &mut PeerBrowseDial,
    options: &PeerBrowseDialOptions<'_>,
    dispatcher: &mut Ed2kPeerDispatcher,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let remote = SocketAddr::V4(options.endpoint);
    let runtime = options.runtime;
    let mut session = DownloadSessionState::new(
        false,
        false,
        false,
        options.expected_hash,
        options.peer_connect_options,
        None,
    );
    session.peer_secure_ident.server_state = options.server_state.clone();
    while dial.pending() {
        let remaining = if session.hello_complete {
            IDLE_TIMEOUT
        } else {
            deadline.saturating_duration_since(tokio::time::Instant::now())
        };
        let input = read_peer_or_browse(
            dispatcher,
            remaining,
            FLOW,
            remote,
            None,
            std::future::pending(),
        )
        .await;
        if runtime.is_client_banned(
            Some(*options.endpoint.ip()),
            session.peer_user_hash.as_ref(),
        ) {
            dial.finish(PeerBrowseStatus::Denied);
            return Ok(());
        }
        let packet = match input {
            PeerOrBrowse::Packet(Err(_)) => {
                dial.finish(PeerBrowseStatus::Timeout);
                return Ok(());
            }
            PeerOrBrowse::Packet(Ok(packet)) => match packet {
                Err(error) if error.is::<tokio::time::error::Elapsed>() => {
                    dial.finish(PeerBrowseStatus::Timeout);
                    return Ok(());
                }
                result => result?.context("browse peer closed connection")?,
            },
            PeerOrBrowse::Browse(frame) => {
                dispatcher
                    .write_all_diagnostic(FLOW, remote, "browse_request", &frame)
                    .await?;
                continue;
            }
            PeerOrBrowse::Upload => unreachable!("browse-only peers have no upload slot"),
            PeerOrBrowse::LocalWork => unreachable!("browse-only peers have no download work"),
        };
        match (packet.protocol, packet.opcode) {
            (OP_EDONKEYPROT, OP_HELLO | OP_HELLOANSWER) => {
                let profile = if packet.opcode == OP_HELLO {
                    decode_hello_profile(&packet.payload)?
                } else {
                    decode_hello_answer_profile(&packet.payload)?
                };
                let hash = profile.identity.user_hash;
                if hash == options.hello.user_hash
                    || options
                        .expected_hash
                        .is_some_and(|expected| expected != hash)
                    || session.hello_complete && session.peer_user_hash != Some(hash)
                    || runtime.is_client_banned(Some(*options.endpoint.ip()), Some(&hash))
                {
                    dial.finish(PeerBrowseStatus::Denied);
                    return Ok(());
                }
                if packet.opcode == OP_HELLO {
                    let wire_identity = dispatcher.current_hello_identity(&options.hello).await;
                    for reply in build_hello_responses_with_share_policy(
                        &packet.payload,
                        &wire_identity,
                        !runtime.advertises_shared_files(),
                    )? {
                        dispatcher
                            .write_all_diagnostic(FLOW, remote, "hello_reply", &reply)
                            .await?;
                    }
                }
                session.peer_user_hash = Some(hash);
                session.peer_secure_ident.peer_sec_ident = profile.misc_options1.secure_ident;
                session.remote_supports_secure_ident = profile.supports_secure_ident;
                session.hello_complete = true;
                let peer = dispatcher.browse.negotiate_hello(&profile);
                if let Some(browse) = &dispatcher.browse.session {
                    peer.update(browse);
                } else {
                    // WHY: the requested endpoint is the verified TCP destination.
                    // A peer's advertised listen port does not redirect this browse.
                    let Some(browse) = peer.register(runtime, hash, remote) else {
                        dial.finish(PeerBrowseStatus::Limit);
                        return Ok(());
                    };
                    dial.attach(&browse)?;
                    browse.observe_connected(!peer.requires_obfuscation);
                    dispatcher.browse.session = Some(browse);
                }
                session.browse_peer = Some(peer);
            }
            (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER) => {
                let profile = decode_emule_info_profile(&packet.payload)?;
                dispatcher
                    .browse
                    .observe_emule_info(&profile, session.browse_peer.as_mut());
                apply_emule_info_profile(&mut session, profile);
                if packet.opcode == OP_EMULEINFO {
                    let udp_port = dispatcher
                        .current_hello_udp_port(options.hello.udp_port)
                        .await;
                    let reply = encode_emule_info_answer(udp_port);
                    dispatcher
                        .write_all_diagnostic(FLOW, remote, "emule_info_answer", &reply)
                        .await?;
                }
            }
            (OP_EMULEPROT, OP_PUBLICIP_REQ) if session.hello_complete => {
                let reply = encode_public_ip_answer(*options.endpoint.ip());
                dispatcher
                    .write_all_diagnostic(FLOW, remote, "public_ip_answer", &reply)
                    .await?;
            }
            (OP_EMULEPROT, OP_SECIDENTSTATE) if session.hello_complete => {
                secure_ident::handle_secident_state(
                    dispatcher,
                    remote,
                    options.secure_ident,
                    &mut session,
                    runtime,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_PUBLICKEY) if session.hello_complete => {
                secure_ident::handle_public_key(
                    dispatcher,
                    remote,
                    options.secure_ident,
                    &mut session,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_SIGNATURE) if session.hello_complete => {
                secure_ident::handle_signature(
                    dispatcher,
                    remote,
                    options.secure_ident,
                    &mut session,
                    runtime,
                    &packet.payload,
                )
                .await;
            }
            (OP_EDONKEYPROT, OP_ASKSHAREDFILES | OP_ASKSHAREDDIRS | OP_ASKSHAREDFILESDIR) => {
                if let Some(peer) = session.browse_peer {
                    let frame = dispatcher
                        .browse
                        .serving
                        .reply(
                            runtime,
                            packet.opcode,
                            &packet.payload,
                            peer,
                            &options.hello,
                            BrowseIdentity {
                                user_hash: session.peer_user_hash,
                                secure_ident: &session.peer_secure_ident,
                            },
                        )
                        .await?;
                    dispatcher
                        .write_all_diagnostic(FLOW, remote, "browse_reply", &frame)
                        .await?;
                }
            }
            (
                OP_EDONKEYPROT,
                OP_ASKSHAREDFILESANSWER
                | OP_ASKSHAREDDIRSANS
                | OP_ASKSHAREDFILESDIRANS
                | OP_ASKSHAREDDENIEDANS,
            ) => {
                if let Some(browse) = &dispatcher.browse.session
                    && let Some(frame) = browse
                        .handle_reply_async(packet.opcode, packet.payload)
                        .await
                {
                    dispatcher
                        .write_all_diagnostic(FLOW, remote, "browse_request", &frame)
                        .await?;
                }
            }
            _ => {}
        }
        if session.hello_complete
            && session.remote_supports_secure_ident
            && session.peer_secure_ident.challenge_for.is_none()
        {
            let challenge = begin_persisted_secure_ident_probe(
                &mut session.peer_secure_ident,
                runtime,
                session.peer_user_hash,
            );
            dispatcher
                .write_all_diagnostic(FLOW, remote, "secure_ident_probe", &challenge)
                .await?;
            session.secure_ident_started = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ed2k_string::Ed2kStringEncoding,
        ed2k_tcp::{
            EMULE_PROTOCOL_VERSION, OP_ASKSHAREDFILESDIR, PeerBrowseFile,
            codec::encode_packet,
            codec::shared_browse::{PeerBrowseEncoding, encode_browse_dirs, encode_browse_files},
            decode_public_ip_answer_payload,
            hello::encode_hello_answer,
        },
        networking::EgressRoute,
    };
    use tokio::net::TcpListener;

    const PUBLISHER_HASH: [u8; 16] = [0x35; 16];
    const REQUESTER_HASH: [u8; 16] = [0x58; 16];

    fn hello(user_hash: [u8; 16]) -> Ed2kHelloIdentity {
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash,
            client_id: 0,
            // Keep the actual destination port distinct from the advertised one.
            tcp_port: 4662,
            udp_port: 4672,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        }
    }

    async fn listener() -> (TcpListener, SocketAddrV4) {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let SocketAddr::V4(endpoint) = listener.local_addr().unwrap() else {
            unreachable!("test bind address is IPv4");
        };
        (listener, endpoint)
    }

    fn options<'a>(
        endpoint: SocketAddrV4,
        runtime: &'a Ed2kTransferRuntime,
        secure_ident: &'a Ed2kSecureIdent,
    ) -> PeerBrowseDialOptions<'a> {
        PeerBrowseDialOptions {
            hello_udp_reachability: None,
            binding: EgressBinding::new(crate::test_bind_ip(), EgressRoute::DirectSystemRoute),
            endpoint,
            expected_hash: Some(PUBLISHER_HASH),
            peer_connect_options: None,
            hello: hello(REQUESTER_HASH),
            server_state: None,
            secure_ident,
            runtime,
            connect_timeout: Duration::from_secs(3),
        }
    }

    #[tokio::test]
    async fn disconnected_browse_refreshes_advertised_udp_port_after_live_ip_changes() {
        use crate::ed2k_tcp::hello::{ExtendedRequestNegotiation, encode_hello_request};
        use crate::kad_firewall::{FirewallUdpPacketOutcome, KadFirewallState};
        use crate::reachability::{NatPortGrant, ReachabilityRuntimeAuthority};
        use emulebb_kad_dht::{DhtConfig, DhtNode};
        use std::{net::Ipv4Addr, sync::Arc};
        use time::OffsetDateTime;
        use tokio::sync::Mutex;

        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(local).await.unwrap();
        let SocketAddr::V4(endpoint) = listener.local_addr().unwrap() else {
            unreachable!("localhost is IPv4");
        };
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(local),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let dht_task = dht.start();
        let public_ip = Ipv4Addr::new(192, 0, 2, 10);
        dht.set_public_ip_for_udp_keys(Some(public_ip)).await;
        let binding = dht.udp_probe_binding();
        let bound_port = dht.bind_addr().unwrap().port();
        let translated_port = if bound_port == 53_000 { 53_001 } else { 53_000 };
        let gateway_port = if bound_port == 45_000 { 45_001 } else { 45_000 };

        let authority = ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let writer = lease.writer();
        writer.set_fallback_public_ip(public_ip);
        writer.set_nat_mapped_ports(None, NatPortGrant::new(gateway_port, None));
        writer.set_peer_confirmed_udp_port(translated_port);
        let now = OffsetDateTime::now_utc();
        let mut firewall = KadFirewallState::default();
        let helper = "203.0.113.10".parse().unwrap();
        assert!(firewall.begin_udp_check_for_binding(
            [helper],
            [bound_port, translated_port],
            now,
            binding,
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
        assert!(matches!(
            firewall.record_firewall_udp_packet(helper, 0, translated_port, now),
            FirewallUdpPacketOutcome::Open(_)
        ));

        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let secure_ident = Ed2kSecureIdent::generate().unwrap();
        let registry = runtime.peer_browse_registry();
        let (_, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), endpoint.into(), true)
            .unwrap();
        let dial = dial.expect("the disconnected browse needs a dial");
        let mut options = options(endpoint, &runtime, &secure_ident);
        options.binding = EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute);
        options.hello_udp_reachability = Some(PeerHelloUdpReachability::new(
            dht.clone(),
            authority.reader(),
            Arc::new(Mutex::new(firewall)),
            bound_port,
        ));

        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut transport = Ed2kTransport::accept(socket, Some(PUBLISHER_HASH))
                .await
                .unwrap();
            let request = transport.read_packet().await.unwrap().unwrap();
            assert_eq!(request.opcode, OP_HELLO);
            assert_eq!(
                decode_hello_profile(&request.payload)
                    .unwrap()
                    .identity
                    .udp_port,
                translated_port,
            );

            writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 11));
            assert_eq!(dht.udp_probe_binding(), binding);
            assert_eq!(
                authority.reader().advertised_udp_port(bound_port),
                gateway_port
            );
            assert!(!authority.reader().udp_port_is_peer_confirmed());
            let mut packets = encode_hello_request(&hello(PUBLISHER_HASH));
            packets.extend(encode_packet(
                OP_EMULEPROT,
                OP_EMULEINFO,
                &[0x28, EMULE_PROTOCOL_VERSION, 0, 0, 0, 0],
            ));
            transport.write_all(&packets).await.unwrap();

            let mut saw_hello_answer = false;
            loop {
                let reply = transport.read_packet().await.unwrap().unwrap();
                match (reply.protocol, reply.opcode) {
                    (OP_EDONKEYPROT, OP_HELLOANSWER) => {
                        let profile = decode_hello_answer_profile(&reply.payload).unwrap();
                        assert_eq!(profile.identity.udp_port, gateway_port);
                        saw_hello_answer = true;
                    }
                    (OP_EMULEPROT, OP_EMULEINFOANSWER) => {
                        let profile = decode_emule_info_profile(&reply.payload).unwrap();
                        let mut requests = ExtendedRequestNegotiation::default();
                        requests.apply_info(&profile);
                        assert_eq!(profile.udp_port_update(requests), Some(gateway_port));
                        assert!(saw_hello_answer);
                        break;
                    }
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(browse_disconnected_peer(dial, options), peer);
        })
        .await
        .unwrap();
        dht_task.abort();
    }

    async fn accept_browse_fixture(
        listener: TcpListener,
        hash: [u8; 16],
    ) -> (Ed2kTransport, std::net::SocketAddr) {
        let (socket, remote) = listener.accept().await.unwrap();
        let mut transport = Ed2kTransport::accept(socket, Some(hash)).await.unwrap();
        let request = transport
            .read_packet_diagnostic(FLOW, remote, "fixture")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (request.protocol, request.opcode),
            (OP_EDONKEYPROT, OP_HELLO)
        );
        assert_eq!(
            decode_hello_profile(&request.payload)
                .unwrap()
                .identity
                .user_hash,
            REQUESTER_HASH
        );
        transport
            .write_all_diagnostic(FLOW, remote, "fixture", &encode_hello_answer(&hello(hash)))
            .await
            .unwrap();
        (transport, remote)
    }

    async fn paced_directory_browse(delays: &[u64], expected: PeerBrowseStatus) {
        let (listener, endpoint) = listener().await;
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let secure_ident = Ed2kSecureIdent::generate().unwrap();
        let registry = runtime.peer_browse_registry();
        let (start, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), endpoint.into(), true)
            .unwrap();
        let peer = async {
            let (mut transport, remote) = accept_browse_fixture(listener, PUBLISHER_HASH).await;
            let labels: Vec<_> = (0..delays.len() - 1)
                .map(|n| format!("Page {n}").into_bytes())
                .collect();
            for (index, &seconds) in delays.iter().enumerate() {
                let request = loop {
                    let packet = transport
                        .read_packet_diagnostic(FLOW, remote, "paced-publisher")
                        .await
                        .unwrap()
                        .unwrap();
                    if packet.opcode != OP_SECIDENTSTATE {
                        break packet;
                    }
                };
                let answer = if index == 0 {
                    assert_eq!(request.opcode, OP_ASKSHAREDDIRS);
                    encode_browse_dirs(&labels).unwrap()
                } else {
                    assert_eq!(request.opcode, OP_ASKSHAREDFILESDIR);
                    let label = &labels[index - 1];
                    assert_eq!(
                        crate::ed2k_tcp::codec::shared_browse::split_browse_directory(
                            &request.payload
                        )
                        .unwrap()
                        .0,
                        *label
                    );
                    let mut answer = request.payload.clone();
                    answer.extend(0u32.to_le_bytes());
                    encode_packet(
                        OP_EDONKEYPROT,
                        crate::ed2k_tcp::OP_ASKSHAREDFILESDIRANS,
                        &answer,
                    )
                };
                // Advance only while a request is outstanding. Pausing during
                // socket I/O would let Tokio skip ahead to unrelated deadlines.
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(seconds)).await;
                tokio::time::resume();
                if expected == PeerBrowseStatus::Timeout && index + 1 == delays.len() {
                    assert!(
                        tokio::time::timeout(
                            Duration::from_secs(5),
                            transport.read_packet_diagnostic(FLOW, remote, "paced-publisher")
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .is_none()
                    );
                    return;
                }
                transport
                    .write_all_diagnostic(FLOW, remote, "paced-publisher", &answer)
                    .await
                    .unwrap();
            }
        };
        tokio::join!(
            browse_disconnected_peer(dial.unwrap(), options(endpoint, &runtime, &secure_ident)),
            peer,
        );
        let page = registry.page(start.search_id, 0, 1).unwrap();
        assert_eq!(page.status, expected, "directory reply delays {delays:?}");
        assert!(!registry.peer_state(Some(PUBLISHER_HASH), endpoint.into()).1);
    }

    #[tokio::test]
    async fn disconnected_browse_allows_progress_but_bounds_silence_and_total_lifetime() {
        paced_directory_browse(&[60, 60], PeerBrowseStatus::Complete).await;
        paced_directory_browse(&[5, 92], PeerBrowseStatus::Timeout).await;
        paced_directory_browse(&[78, 78, 78, 78], PeerBrowseStatus::Timeout).await;
    }

    async fn fixture_publisher(
        listener: TcpListener,
        hash: [u8; 16],
        files: Option<Vec<PeerBrowseFile>>,
    ) {
        let (mut transport, remote) = accept_browse_fixture(listener, hash).await;
        let Some(files) = files else {
            assert!(
                transport
                    .read_packet_diagnostic(FLOW, remote, "fixture")
                    .await
                    .unwrap()
                    .is_none()
            );
            return;
        };
        let encoding = PeerBrowseEncoding {
            strings: Ed2kStringEncoding::Utf8,
            compact_tags: true,
            integer_media_length: true,
            numeric_media_tags: false,
            emule_family: true,
            supports_large_files: true,
            local_endpoint: None,
        };
        let label = b"Shared";
        let public_ip_request = encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]);
        transport
            .write_all_diagnostic(FLOW, remote, "fixture", &public_ip_request)
            .await
            .unwrap();
        let mut public_ip_answered = false;
        let mut listing = None;
        loop {
            let request = transport
                .read_packet_diagnostic(FLOW, remote, "fixture")
                .await
                .unwrap()
                .unwrap();
            let answer = match request.opcode {
                OP_PUBLICIP_ANSWER => {
                    assert_eq!(request.protocol, OP_EMULEPROT);
                    assert_eq!(
                        decode_public_ip_answer_payload(&request.payload).unwrap(),
                        remote.ip()
                    );
                    public_ip_answered = true;
                    if let Some(listing) = listing.take() {
                        listing
                    } else {
                        continue;
                    }
                }
                OP_SECIDENTSTATE => continue,
                OP_ASKSHAREDDIRS => encode_browse_dirs(&[label.to_vec()]).unwrap(),
                OP_ASKSHAREDFILESDIR => {
                    let (asked, _) = crate::ed2k_tcp::codec::shared_browse::split_browse_directory(
                        &request.payload,
                    )
                    .unwrap();
                    assert_eq!(asked, label);
                    encode_browse_files(&files, Some(label), encoding).unwrap()
                }
                OP_ASKSHAREDFILES => encode_browse_files(&files, None, encoding).unwrap(),
                opcode => panic!("browse-only peer asked for unexpected opcode {opcode:#x}"),
            };
            let complete = request.opcode != OP_ASKSHAREDDIRS;
            if complete && !public_ip_answered {
                listing = Some(answer);
                continue;
            }
            transport
                .write_all_diagnostic(FLOW, remote, "fixture", &answer)
                .await
                .unwrap();
            if complete {
                return;
            }
        }
    }

    #[tokio::test]
    async fn disconnected_browse_keeps_one_pending_id_and_lists_the_exact_canary() {
        for hash in [PUBLISHER_HASH, [0; 16]] {
            browse_exact_canary_from_endpoint(Some(hash)).await;
        }
    }

    async fn browse_exact_canary_from_endpoint(expected_hash: Option<[u8; 16]>) {
        let (listener, endpoint) = listener().await;
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let secure_ident = Ed2kSecureIdent::generate().unwrap();
        let registry = runtime.peer_browse_registry();
        let (start, dial) = registry
            .start_or_dial(expected_hash, endpoint.into(), true)
            .unwrap();
        assert_eq!(
            registry.peer_state(expected_hash, endpoint.into()),
            (false, true)
        );
        let (duplicate, second_dial) = registry
            .start_or_dial(expected_hash, endpoint.into(), true)
            .unwrap();
        assert!(duplicate.already_pending && second_dial.is_none());
        assert_eq!(duplicate.search_id, start.search_id);
        let canary = PeerBrowseFile {
            display_name: "Sample.bin".into(),
            file_hash: Ed2kHash([0x67; 16]),
            file_size: 4096,
            metadata: None,
        };
        let mut options = options(endpoint, &runtime, &secure_ident);
        options.expected_hash = expected_hash;
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                browse_disconnected_peer(dial.unwrap(), options),
                fixture_publisher(listener, PUBLISHER_HASH, Some(vec![canary.clone()])),
            );
        })
        .await
        .unwrap();
        let page = registry
            .page_for_peer(expected_hash, endpoint.into(), start.search_id, 0, 10)
            .unwrap();
        assert_eq!(page.status, PeerBrowseStatus::Complete);
        assert_eq!(page.total, 1);
        assert_eq!(page.files[0].file, canary);
        assert!(!registry.peer_state(expected_hash, endpoint.into()).1);
    }

    #[tokio::test]
    async fn legacy_browse_uses_directories_and_preserves_raw_labels_and_denial() {
        use crate::ed2k_tcp::EMULE_PROTOCOL_VERSION;
        use emulebb_settings::product::SharedFilesVisibility;

        for hybrid in [false, true] {
            for denied in [false, true] {
                let mut peer_hash = PUBLISHER_HASH;
                if !hybrid {
                    // Stock hash markers identify a legacy eMule peer whose
                    // HELLO has no modern version tag.
                    peer_hash[5] = 14;
                    peer_hash[14] = 111;
                }
                let (listener, endpoint) = listener().await;
                let root = tempfile::tempdir().unwrap();
                let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
                if denied {
                    runtime.set_shared_files_visibility(SharedFilesVisibility::Off);
                }
                let secure_ident = Ed2kSecureIdent::generate().unwrap();
                let registry = runtime.peer_browse_registry();
                let (start, dial) = registry
                    .start_or_dial(Some(peer_hash), endpoint.into(), true)
                    .unwrap();
                let canary = PeerBrowseFile {
                    display_name: "Legacy.bin".into(),
                    file_hash: Ed2kHash([0x17; 16]),
                    file_size: 4096,
                    metadata: None,
                };
                let peer = async {
                    let (socket, remote) = listener.accept().await.unwrap();
                    let mut transport = Ed2kTransport::accept(socket, Some(peer_hash))
                        .await
                        .unwrap();
                    let request = transport
                        .read_packet_diagnostic(FLOW, remote, "fixture")
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        (request.protocol, request.opcode),
                        (OP_EDONKEYPROT, OP_HELLO)
                    );
                    let mut answer = peer_hash.to_vec();
                    answer.extend_from_slice(&0u32.to_le_bytes());
                    answer.extend_from_slice(&4662u16.to_le_bytes());
                    answer.extend_from_slice(&0u32.to_le_bytes());
                    answer.extend_from_slice(&[0; 6]);
                    if hybrid {
                        answer.extend_from_slice(&[0; 4]);
                    }
                    let mut hello = encode_packet(OP_EDONKEYPROT, OP_HELLOANSWER, &answer);
                    if !hybrid {
                        hello.extend(encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]));
                    }
                    if denied {
                        hello.extend(encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDIRS, &[]));
                    }
                    transport
                        .write_all_diagnostic(FLOW, remote, "fixture", &hello)
                        .await
                        .unwrap();
                    let label = b"Shared \xe9";
                    let mut requested_dirs = false;
                    let mut reverse_denial = false;
                    let mut info_sent = false;
                    loop {
                        let request = transport
                            .read_packet_diagnostic(FLOW, remote, "fixture")
                            .await
                            .unwrap()
                            .expect("legacy session should finish the browse");
                        let reply = match (request.protocol, request.opcode) {
                            (OP_EMULEPROT, OP_PUBLICIP_ANSWER) if !hybrid => {
                                assert!(!requested_dirs);
                                info_sent = true;
                                Some(encode_packet(
                                    OP_EMULEPROT,
                                    OP_EMULEINFO,
                                    &[0x28, EMULE_PROTOCOL_VERSION, 0, 0, 0, 0],
                                ))
                            }
                            (
                                OP_EMULEPROT,
                                OP_EMULEINFO | OP_EMULEINFOANSWER | OP_SECIDENTSTATE,
                            ) => None,
                            (OP_EDONKEYPROT, OP_ASKSHAREDDENIEDANS) if denied => {
                                assert!(request.payload.is_empty());
                                reverse_denial = true;
                                None
                            }
                            (OP_EDONKEYPROT, OP_ASKSHAREDDIRS) => {
                                assert!(hybrid || info_sent);
                                assert!(!requested_dirs && request.payload.is_empty());
                                requested_dirs = true;
                                (!denied).then(|| encode_browse_dirs(&[label.to_vec()]).unwrap())
                            }
                            (OP_EDONKEYPROT, OP_ASKSHAREDFILESDIR) if !denied => {
                                assert!(requested_dirs);
                                let (asked, _) =
                                    crate::ed2k_tcp::codec::shared_browse::split_browse_directory(
                                        &request.payload,
                                    )
                                    .unwrap();
                                assert_eq!(asked, label);
                                let encoding = PeerBrowseEncoding {
                                    strings: Ed2kStringEncoding::Utf8,
                                    compact_tags: false,
                                    integer_media_length: false,
                                    numeric_media_tags: false,
                                    emule_family: false,
                                    supports_large_files: false,
                                    local_endpoint: None,
                                };
                                let files = encode_browse_files(
                                    std::slice::from_ref(&canary),
                                    Some(label),
                                    encoding,
                                )
                                .unwrap();
                                transport
                                    .write_all_diagnostic(FLOW, remote, "fixture", &files)
                                    .await
                                    .unwrap();
                                return;
                            }
                            other => panic!("unexpected legacy browse request {other:?}"),
                        };
                        if let Some(reply) = reply {
                            transport
                                .write_all_diagnostic(FLOW, remote, "fixture", &reply)
                                .await
                                .unwrap();
                        }
                        if denied && requested_dirs && reverse_denial {
                            let denial = encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDENIEDANS, &[]);
                            transport
                                .write_all_diagnostic(FLOW, remote, "fixture", &denial)
                                .await
                                .unwrap();
                            return;
                        }
                    }
                };
                let mut options = options(endpoint, &runtime, &secure_ident);
                options.expected_hash = Some(peer_hash);
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(browse_disconnected_peer(dial.unwrap(), options), peer,);
                })
                .await
                .unwrap();
                let page = registry
                    .page_for_peer(Some(peer_hash), endpoint.into(), start.search_id, 0, 10)
                    .unwrap();
                if denied {
                    assert_eq!(page.status, PeerBrowseStatus::Denied);
                    assert_eq!(page.total, 0);
                } else {
                    assert_eq!(page.status, PeerBrowseStatus::Complete);
                    assert_eq!(page.total, 1);
                    assert_eq!(page.files[0].file, canary);
                }
            }
        }
    }

    #[tokio::test]
    async fn disconnected_browse_denies_changed_identity_without_sending_a_browse_request() {
        let (listener, endpoint) = listener().await;
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let secure_ident = Ed2kSecureIdent::generate().unwrap();
        let registry = runtime.peer_browse_registry();
        let (start, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), endpoint.into(), true)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                browse_disconnected_peer(dial.unwrap(), options(endpoint, &runtime, &secure_ident)),
                fixture_publisher(listener, [0x31; 16], None),
            );
        })
        .await
        .unwrap();
        assert_eq!(
            registry.page(start.search_id, 0, 1).unwrap().status,
            PeerBrowseStatus::Denied
        );
    }

    #[tokio::test]
    async fn disconnected_browse_settles_banned_refused_and_silent_peers() {
        let (silent_listener, silent_endpoint) = listener().await;
        let (refused_listener, refused_endpoint) = listener().await;
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let secure_ident = Ed2kSecureIdent::generate().unwrap();
        let registry = runtime.peer_browse_registry();
        drop(refused_listener);

        runtime.ban_client(None, Some(PUBLISHER_HASH));
        let (banned, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), silent_endpoint.into(), true)
            .unwrap();
        browse_disconnected_peer(
            dial.unwrap(),
            options(silent_endpoint, &runtime, &secure_ident),
        )
        .await;
        assert_eq!(
            registry.page(banned.search_id, 0, 1).unwrap().status,
            PeerBrowseStatus::Denied
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), silent_listener.accept())
                .await
                .is_err()
        );
        runtime.ban_store().unban(None, Some(&PUBLISHER_HASH));

        let (refused, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), refused_endpoint.into(), true)
            .unwrap();
        browse_disconnected_peer(
            dial.unwrap(),
            options(refused_endpoint, &runtime, &secure_ident),
        )
        .await;
        assert_eq!(
            registry.page(refused.search_id, 0, 1).unwrap().status,
            PeerBrowseStatus::Disconnected
        );

        let (silent, dial) = registry
            .start_or_dial(Some(PUBLISHER_HASH), silent_endpoint.into(), true)
            .unwrap();
        let mut stalled = options(silent_endpoint, &runtime, &secure_ident);
        stalled.connect_timeout = Duration::from_millis(100);
        let ((), accepted) = tokio::join!(
            browse_disconnected_peer(dial.unwrap(), stalled),
            silent_listener.accept(),
        );
        drop(accepted.unwrap());
        assert_eq!(
            registry.page(silent.search_id, 0, 1).unwrap().status,
            PeerBrowseStatus::Timeout
        );
    }
}
