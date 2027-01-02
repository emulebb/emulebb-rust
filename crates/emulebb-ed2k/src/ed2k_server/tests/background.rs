use super::*;

mod firewall_recheck;
mod hostname_sources;
mod offer_limits;
mod ownership;

#[tokio::test]
async fn cancelled_queued_keyword_request_cannot_keep_its_result_stream_open() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let (result_sink, mut observations) = tokio::sync::mpsc::channel(1);
    let cancel = CancellationToken::new();
    let search = search_keyword_via_background_session(
        &handle,
        "sample query",
        Default::default(),
        Duration::from_secs(1),
        &cancel,
        Some(result_sink),
    );
    let queued = async {
        let request = inbox.receiver.recv().await.unwrap();
        cancel.cancel();
        request
    };
    let (outcome, request) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(search, queued)
    })
    .await
    .unwrap();
    assert_eq!(
        outcome.unwrap(),
        Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
    );
    // Retain the queued request as a disconnected runtime would, without
    // retaining the caller's result channel or allowing a later upgrade.
    let BackgroundServerSearchRequest::Keyword { result_sink, .. } = request else {
        panic!("expected keyword request");
    };
    assert!(result_sink.unwrap().upgrade().is_none());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), observations.recv())
            .await
            .unwrap()
            .is_none()
    );
}
use std::collections::HashSet;
use tokio::{net::TcpStream, sync::oneshot, time::Instant as TokioInstant};

use crate::ed2k_server::{
    Ed2kServerSearchInbox, OP_CALLBACK_FAIL, OP_CALLBACKREQUEST, OP_SERVERLIST, ProbeSearchState,
    background::{
        BackgroundServerSearchContext, SourceBatchProgress, start_background_server_search,
    },
    server_entry::TcpServerCandidates,
};

fn test_server_udp_packet(opcode: u8, payload: Vec<u8>, peer: SocketAddr) -> ServerUdpPacket {
    ServerUdpPacket {
        opcode,
        payload,
        evidence: Ed2kServerUdpEvidence::new(1, Ed2kServerUdpTransport::Plaintext, peer),
    }
}

struct BackgroundTestContext {
    session: ServerSessionContext,
    reachability_authority: ReachabilityRuntimeAuthority,
}

impl std::ops::Deref for BackgroundTestContext {
    type Target = ServerSessionContext;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

async fn connected_background_test_session() -> (ServerSession, TcpStream) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = TcpStream::connect(addr).await.unwrap();
    let (stream, peer_addr) = listener.accept().await.unwrap();
    (ServerSession::from_stream_for_test(stream, peer_addr), peer)
}

async fn mark_background_session_connected(
    session: &mut ServerSession,
    endpoint: SocketAddr,
    generation: u64,
    our_client_id: u32,
) {
    session.login_accepted = true;
    session.assigned_client_id = Some(our_client_id);
    *session.state.write().await = Ed2kServerState {
        endpoint: Some(endpoint),
        client_id: session.assigned_client_id,
        connected: true,
        session_generation: generation,
        ..Ed2kServerState::default()
    };
}

async fn read_source_request_frame(peer: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 6];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], OP_EDONKEYPROT);
    let frame_len = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; frame_len - 1];
    peer.read_exact(&mut payload).await.unwrap();
    (header[5], payload)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum CallbackOverlap {
    Same,
    UnknownHash,
    ChangedHash,
    ChangedPort,
    Returned,
    ClaimedWhileQueued,
    Retired,
    Unidentified,
}

#[tokio::test]
async fn late_hello_owns_the_download_before_a_queued_server_write() {
    check_shared_callback(false, CallbackOverlap::ClaimedWhileQueued).await;
}

#[tokio::test]
async fn shared_background_callback_delivers_one_frame_and_both_refusals() {
    for upload_first in [false, true] {
        check_shared_callback(upload_first, CallbackOverlap::Same).await;
    }
}

#[tokio::test]
async fn shared_background_callback_needs_two_matching_live_owners() {
    for case in [
        CallbackOverlap::UnknownHash,
        CallbackOverlap::ChangedHash,
        CallbackOverlap::ChangedPort,
        CallbackOverlap::Returned,
        CallbackOverlap::Retired,
        CallbackOverlap::Unidentified,
    ] {
        check_shared_callback(case == CallbackOverlap::Retired, case).await;
    }
}

async fn check_shared_callback(upload_first: bool, case: CallbackOverlap) {
    use crate::ed2k_server::Ed2kBackgroundCallbackTarget;
    use crate::ed2k_server::{
        Ed2kBackgroundCallbackDispatchOutcome, request_callback_via_background_session,
    };
    use crate::ed2k_transfer::{
        Ed2kCallbackDownload, Ed2kCallbackReservation, Ed2kCallbackTicketRequest, Ed2kSourceHint,
        Ed2kTransferRuntime, test_support::admit_download_job,
    };

    let live_endpoint = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
    let generation = 7;
    let id = 0x0012_3456_u32;
    let user_hash = [0x58; 16];
    let (mut session, mut wire) = connected_background_test_session().await;
    mark_background_session_connected(
        &mut session,
        live_endpoint,
        generation,
        u32::from_le_bytes([198, 51, 100, 2]),
    )
    .await;
    let server = background_test_server(live_endpoint);
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::default()));
    let root = crate::paths::unique_test_dir("ed2k-same-server-callback");
    let transfers = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let file_hash = Ed2kHash::from_bytes([0x7a; 16]);
    let job = admit_download_job(&transfers, file_hash, "callback.bin".into(), 4096);
    let request = Ed2kCallbackTicketRequest::server(
        live_endpoint,
        id,
        Some(user_hash),
        4662,
        Ed2kCallbackDownload {
            preparation_id: None,
            job_token: job.token,
            file_hash,
            display_name: "callback.bin".into(),
            file_size: 4096,
            source: Ed2kSourceHint {
                ip: "192.0.2.4".into(),
                tcp_port: 4662,
                user_hash: Some(hex::encode(user_hash)),
                connect_options: None,
                file_comment: String::new(),
                file_rating: 0,
            },
        },
        Duration::from_secs(30),
    )
    .unwrap();
    let Ed2kCallbackReservation::Dispatch(permit) =
        transfers.reserve_callback_ticket(request).await.unwrap()
    else {
        panic!("missing server dispatch")
    };
    let mut download = Some(transfers.begin_callback_ticket_dispatch(permit).unwrap());
    let upload = CancellationToken::new();
    let fetch = CancellationToken::new();
    let (handle, mut inbox) = new_ed2k_server_search_channel(2);
    let mut receipts = Vec::new();
    for sending_upload in [upload_first, !upload_first] {
        let cancel = if sending_upload { &upload } else { &fetch };
        let target = if case == CallbackOverlap::Unidentified {
            id.into()
        } else if sending_upload {
            let hash = match case {
                CallbackOverlap::UnknownHash => None,
                CallbackOverlap::ChangedHash => Some([0x59; 16]),
                _ => Some(user_hash),
            };
            let tcp = if case == CallbackOverlap::ChangedPort {
                4663
            } else {
                4662
            };
            Ed2kBackgroundCallbackTarget::upload(id, hash, tcp, cancel)
        } else {
            Ed2kBackgroundCallbackTarget::download(
                id,
                &transfers,
                download.as_ref().unwrap().ticket_id(),
            )
        };
        let request = request_callback_via_background_session(
            &handle,
            live_endpoint,
            generation,
            target,
            std::time::Instant::now() + Duration::from_secs(10),
            cancel,
        );
        let write = async {
            let command = inbox.recv(false).await.unwrap();
            if case == CallbackOverlap::ClaimedWhileQueued {
                assert!(!sending_upload);
                let claim = transfers
                    .lease_callback_tickets(crate::ed2k_transfer::Ed2kCallbackHelloIdentity {
                        user_hash,
                        client_id: id,
                        server_endpoint: Some(live_endpoint),
                        peer_ip: None,
                        tcp_port: 4662,
                    })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(claim.downloads.len(), 1);
                assert_eq!(claim.downloads[0].file_hash, file_hash);
                // Even a short lease released before dispatch is evidence of contact.
                transfers
                    .release_callback_claim(&claim.token)
                    .await
                    .unwrap();
            }
            let pending = start_background_server_search(
                &mut session,
                BackgroundServerSearchContext {
                    server: &server,
                    pending_deadline: None,
                    connect_options: 0,
                    shared_catalog: &shared_catalog,
                    bind_ip: crate::test_bind_ip(),
                    tcp_port: 4662,
                },
                command,
            )
            .await
            .unwrap();
            assert!(pending.is_none());
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(request, write)
        })
        .await
        .unwrap();
        if case == CallbackOverlap::ClaimedWhileQueued {
            assert!(matches!(
                result.unwrap(),
                Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
            ));
            assert!(download.take().unwrap().cancel());
            session
                .socket_for_test()
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
            let mut frames = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), wire.read_to_end(&mut frames))
                .await
                .unwrap()
                .unwrap();
            assert!(frames.is_empty());
            return;
        }
        let Ed2kBackgroundCallbackDispatchOutcome::Sent { refusal } = result.unwrap() else {
            panic!("missing callback confirmation")
        };
        receipts.push(refusal);
        if !sending_upload {
            download.take().unwrap().mark_dispatched();
            if case == CallbackOverlap::Returned {
                let claimed = transfers
                    .lease_callback_tickets(crate::ed2k_transfer::Ed2kCallbackHelloIdentity {
                        user_hash,
                        client_id: id,
                        server_endpoint: Some(live_endpoint),
                        peer_ip: None,
                        tcp_port: 4662,
                    })
                    .await
                    .unwrap();
                assert!(claimed.is_some());
            }
        } else if case == CallbackOverlap::Retired {
            upload.cancel();
        }
    }
    assert_eq!(
        read_source_request_frame(&mut wire).await,
        (OP_CALLBACKREQUEST, id.to_le_bytes().to_vec())
    );
    session
        .socket_for_test()
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    let mut following = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), wire.read_to_end(&mut following))
        .await
        .unwrap()
        .unwrap();
    if case != CallbackOverlap::Same {
        // A real second request must keep refusal attribution ambiguous.
        assert_eq!(following.len(), 10, "{case:?}");
        assert_eq!(following[5], OP_CALLBACKREQUEST);
        assert_eq!(&following[6..], &id.to_le_bytes());
    } else {
        assert!(
            following.is_empty(),
            "one live login sent a second callback to the same identified waiter"
        );
    }
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));
    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_CALLBACK_FAIL,
            payload: if upload_first {
                vec![0x56, 0x34, 0x12, 0, 5]
            } else {
                Vec::new()
            },
        },
        &context,
        false,
    )
    .await
    .unwrap();
    for mut refusal in receipts {
        if case == CallbackOverlap::Same {
            assert_eq!(refusal.try_recv(), Ok(()));
        } else {
            assert_eq!(
                refusal.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            );
        }
    }
}

#[tokio::test]
async fn background_callback_writes_only_on_the_expected_server_generation() {
    assert_background_callback_refused(Vec::new()).await;
}

#[tokio::test]
async fn background_callback_honors_named_refusal() {
    for reason in [5, 7, 8] {
        assert_background_callback_refused(vec![0x56, 0x34, 0x12, 0x00, reason]).await;
    }
}

async fn assert_background_callback_refused(refusal_payload: Vec<u8>) {
    let live_endpoint = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
    let generation = 7;
    let target_low_id = 0x0012_3456;
    let (mut session, mut peer) = connected_background_test_session().await;
    mark_background_session_connected(
        &mut session,
        live_endpoint,
        generation,
        u32::from_le_bytes([198, 51, 100, 2]),
    )
    .await;
    let server = background_test_server(live_endpoint);
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::default()));
    let (response, receive_response) = oneshot::channel();

    let (started, mut dispatch) = oneshot::channel();
    let pending = start_background_server_search(
        &mut session,
        BackgroundServerSearchContext {
            server: &server,
            pending_deadline: None,
            connect_options: 0,
            shared_catalog: &shared_catalog,
            bind_ip: crate::test_bind_ip(),
            tcp_port: 4662,
        },
        BackgroundServerSearchRequest::Callback {
            started,
            expected_server_endpoint: live_endpoint,
            expected_session_generation: generation,
            target: target_low_id.into(),
            deadline: TokioInstant::now() + Duration::from_secs(1),
            cancel: CancellationToken::new(),
            response,
        },
    )
    .await
    .unwrap();

    assert!(pending.is_none());
    dispatch.try_recv().unwrap();
    let mut refusal = receive_response.await.unwrap().unwrap();
    let (opcode, payload) = read_source_request_frame(&mut peer).await;
    assert_eq!(opcode, OP_CALLBACKREQUEST);
    assert_eq!(payload, target_low_id.to_le_bytes());
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));
    // A well-formed refusal for another target or an unknown reason for
    // this target must leave the matching callback waiter available.
    for payload in [
        vec![1],
        vec![0x57, 0x34, 0x12, 0x00, 5],
        vec![0x57, 0x34, 0x12, 0x00, 7],
        vec![0x57, 0x34, 0x12, 0x00, 8],
        vec![0x56, 0x34, 0x12, 0x00, 6],
    ] {
        handle_test_server_packet(
            &mut session,
            Ed2kPacket {
                opcode: OP_CALLBACK_FAIL,
                payload,
            },
            &context,
            false,
        )
        .await
        .unwrap();
        assert_eq!(refusal.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    }
    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_CALLBACK_FAIL,
            payload: refusal_payload,
        },
        &context,
        false,
    )
    .await
    .unwrap();
    assert_eq!(refusal.try_recv(), Ok(()));
}

#[tokio::test]
async fn background_callback_rejects_a_stale_or_ineligible_route_without_writing() {
    let live_endpoint = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
    let other_endpoint = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 11), 4661));
    let high_id = u32::from_le_bytes([198, 51, 100, 2]);
    for (label, expected_endpoint, expected_generation, our_client_id) in [
        ("generation", live_endpoint, 7, high_id),
        ("endpoint", other_endpoint, 8, high_id),
        ("our-lowid", live_endpoint, 8, 0x0000_1234),
    ] {
        let (mut session, peer) = connected_background_test_session().await;
        mark_background_session_connected(&mut session, live_endpoint, 8, our_client_id).await;
        let server = background_test_server(live_endpoint);
        let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::default()));
        let (response, receive_response) = oneshot::channel();

        let pending = start_background_server_search(
            &mut session,
            BackgroundServerSearchContext {
                server: &server,
                pending_deadline: None,
                connect_options: 0,
                shared_catalog: &shared_catalog,
                bind_ip: crate::test_bind_ip(),
                tcp_port: 4662,
            },
            BackgroundServerSearchRequest::Callback {
                started: oneshot::channel().0,
                expected_server_endpoint: expected_endpoint,
                expected_session_generation: expected_generation,
                target: 0x0012_3456u32.into(),
                deadline: TokioInstant::now() + Duration::from_secs(1),
                cancel: CancellationToken::new(),
                response,
            },
        )
        .await
        .unwrap();

        assert!(pending.is_none(), "{label}");
        assert!(receive_response.await.unwrap().is_err(), "{label}");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), peer.readable())
                .await
                .is_err(),
            "{label} mismatch wrote a callback frame"
        );
    }
}

#[tokio::test]
async fn background_source_batch_sends_one_complete_frame_per_target() {
    use crate::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX;

    let small = Ed2kServerSourceBatchTarget {
        file_hash: Ed2kHash([0x31; 16]),
        file_size: ED2K_LEGACY_FILE_SIZE_MAX,
    };
    let large = Ed2kServerSourceBatchTarget {
        file_hash: Ed2kHash([0x32; 16]),
        file_size: ED2K_LEGACY_FILE_SIZE_MAX + 1,
    };

    for (connect_options, server_flags, expected_opcode, targets, sent_targets) in [
        (0, None, OP_GETSOURCES, vec![large], vec![]),
        (0, Some(0), OP_GETSOURCES, vec![small, large], vec![small]),
        (
            0,
            Some(SERVER_TCP_FLAG_LARGEFILES),
            OP_GETSOURCES,
            vec![small, large],
            vec![small, large],
        ),
        (
            0x01,
            Some(SERVER_TCP_FLAG_TCPOBFUSCATION | SERVER_TCP_FLAG_LARGEFILES),
            OP_GETSOURCES_OBFU,
            vec![small, large],
            vec![small, large],
        ),
    ] {
        let (mut session, mut peer) = connected_background_test_session().await;
        session.server_flags = server_flags;

        let (progress, mut writes) = tokio::sync::mpsc::channel(targets.len());
        let (opcode, pending_hashes) = send_source_request_batch(
            &mut session,
            &targets,
            connect_options,
            &progress,
            &super::super::background::source_batch::SourceBatchAdmission::WireFixture,
            &CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(opcode, expected_opcode);
        assert_eq!(pending_hashes.len(), sent_targets.len());
        for target in sent_targets {
            assert!(pending_hashes.contains(&target.file_hash));
            assert!(matches!(
                writes.try_recv().unwrap(),
                SourceBatchProgress::Writing(hash) if hash == target.file_hash
            ));
            let (wire_opcode, payload) = read_source_request_frame(&mut peer).await;
            assert_eq!(wire_opcode, expected_opcode);
            assert_eq!(
                payload,
                encode_source_request(target.file_hash, target.file_size)
            );
        }
    }
}

#[tokio::test]
async fn source_request_decoder_recovers_fragmented_coalesced_frames() {
    let first_payload = encode_source_request(Ed2kHash([0x41; 16]), 42);
    let second_payload = encode_source_request(Ed2kHash([0x42; 16]), u64::from(u32::MAX) + 1);
    let mut wire = encode_packet(OP_GETSOURCES_OBFU, &first_payload, false).unwrap();
    wire.extend_from_slice(&encode_packet(OP_GETSOURCES_OBFU, &second_payload, false).unwrap());
    let (mut session, mut peer) = connected_background_test_session().await;

    let writer = tokio::spawn(async move {
        for chunk in wire.chunks(3) {
            peer.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let first = session.read_packet().await.unwrap().unwrap();
    let second = session.read_packet().await.unwrap().unwrap();
    assert_eq!(first.opcode, OP_GETSOURCES_OBFU);
    assert_eq!(first.payload, first_payload);
    assert_eq!(second.opcode, OP_GETSOURCES_OBFU);
    assert_eq!(second.payload, second_payload);
    writer.await.unwrap();
}

#[tokio::test]
async fn background_search_channel_round_trips_results() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let cancel = CancellationToken::new();
    let expected = Ed2kSearchFile {
        file_hash: Ed2kHash([0x44; 16]),
        client_id: 0,
        client_port: 0,
        file_name: Some("ubuntu.iso".to_string()),
        file_size: Some(123),
        file_type: Some("Doc".to_string()),
        media_artist: None,
        media_album: None,
        media_title: None,
        media_length_seconds: None,
        media_bitrate_kbps: None,
        media_codec: None,
        source_count: Some(7),
        complete_source_count: Some(3),
        rating: None,
        aich_hash: None,
        directory: None,
    };
    let expected_for_task = expected.clone();

    let responder = tokio::spawn(async move {
        let request = inbox.receiver.recv().await.unwrap();
        match request {
            BackgroundServerSearchRequest::Keyword {
                query, response, ..
            } => {
                assert_eq!(query, "ubuntu linux");
                let _ = response.send(Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(vec![
                    expected_for_task,
                ])));
            }
            other => panic!("unexpected background request: {other:?}"),
        }
    });

    let results = search_keyword_via_background_session(
        &handle,
        "ubuntu linux",
        Default::default(),
        Duration::from_secs(1),
        &cancel,
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        results,
        Ed2kBackgroundKeywordSearchOutcome::Replied(vec![expected])
    );
    responder.await.unwrap();
}

#[tokio::test]
async fn cancelled_background_keyword_search_is_not_dispatched() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let results = search_keyword_via_background_session(
        &handle,
        "cancelled query",
        Default::default(),
        Duration::from_secs(1),
        &cancel,
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        results,
        Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
    );
    assert!(matches!(
        inbox.receiver.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn background_keyword_wrapper_waits_for_the_session_owned_deadline() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let search = tokio::spawn(async move {
        search_keyword_via_background_session(
            &handle,
            "delayed dispatch",
            Default::default(),
            Duration::from_millis(10),
            &CancellationToken::new(),
            None,
        )
        .await
    });
    let request = inbox.receiver.recv().await.unwrap();
    let BackgroundServerSearchRequest::Keyword {
        timeout, response, ..
    } = request
    else {
        panic!("expected keyword search command")
    };
    assert_eq!(timeout, Duration::from_millis(10));
    tokio::time::sleep(Duration::from_millis(30)).await;
    response
        .send(Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())))
        .unwrap();

    assert_eq!(
        search.await.unwrap().unwrap(),
        Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
    );
}

#[tokio::test]
async fn background_source_search_channel_round_trips_results() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let cancel = CancellationToken::new();
    let file_hash = Ed2kHash([0x51; 16]);
    let expected = Ed2kFoundSource {
        file_hash,
        ip: Ipv4Addr::new(10, 20, 30, 40),
        tcp_port: 4662,
        client_id: u32::from_le_bytes([10, 20, 30, 40]),
        low_id: false,
        obfuscated: true,
        obfuscation_options: Some(0x03),
        user_hash: Some([0x61; 16]),
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    };
    let expected_for_task = expected.clone();

    let responder = tokio::spawn(async move {
        let request = inbox.receiver.recv().await.unwrap();
        match request {
            BackgroundServerSearchRequest::Source {
                file_hash: requested_hash,
                file_size,
                response,
                ..
            } => {
                assert_eq!(requested_hash, file_hash);
                assert_eq!(file_size, 42);
                let _ = response.send(Ok(vec![expected_for_task]));
            }
            other => panic!("unexpected background request: {other:?}"),
        }
    });

    let results = search_source_via_background_session(
        &handle,
        file_hash,
        42,
        Duration::from_secs(1),
        &cancel,
    )
    .await
    .unwrap();

    assert_eq!(results, vec![expected]);
    responder.await.unwrap();
}

#[tokio::test]
async fn background_source_batch_search_channel_round_trips_results_by_hash() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let cancel = CancellationToken::new();
    let file_hash_a = Ed2kHash([0x54; 16]);
    let file_hash_b = Ed2kHash([0x55; 16]);
    let expected = Ed2kFoundSource {
        file_hash: file_hash_b,
        ip: Ipv4Addr::new(10, 20, 30, 41),
        tcp_port: 4662,
        client_id: u32::from_le_bytes([10, 20, 30, 41]),
        low_id: false,
        obfuscated: true,
        obfuscation_options: Some(0x03),
        user_hash: Some([0x62; 16]),
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    };
    let expected_for_task = expected.clone();

    let responder = tokio::spawn(async move {
        let request = inbox.receiver.recv().await.unwrap();
        match request {
            BackgroundServerSearchRequest::SourceBatch {
                targets,
                progress,
                response,
                ..
            } => {
                assert_eq!(
                    targets,
                    vec![
                        Ed2kServerSourceBatchTarget {
                            file_hash: file_hash_a,
                            file_size: 42,
                        },
                        Ed2kServerSourceBatchTarget {
                            file_hash: file_hash_b,
                            file_size: 84,
                        },
                    ]
                );
                for hash in [file_hash_a, file_hash_b] {
                    progress
                        .try_send(SourceBatchProgress::Writing(hash))
                        .unwrap();
                }
                progress
                    .try_send(SourceBatchProgress::Replied(
                        file_hash_b,
                        Ed2kServerSourceSearchResult {
                            server_endpoint: SocketAddr::from(([127, 0, 0, 1], 4661)),
                            trace_id: 7,
                            transport_mode: "plaintext",
                            response_opcode: OP_FOUNDSOURCES,
                            sources: vec![expected_for_task],
                        },
                    ))
                    .unwrap();
                response.send(Ok(())).unwrap();
            }
            other => panic!("unexpected background request: {other:?}"),
        }
    });

    let results = search_source_batch_via_background_session(
        &handle,
        &[
            Ed2kServerSourceBatchTarget {
                file_hash: file_hash_a,
                file_size: 42,
            },
            Ed2kServerSourceBatchTarget {
                file_hash: file_hash_b,
                file_size: 84,
            },
        ],
        Duration::from_secs(1),
        &cancel,
        &mut Vec::new(),
    )
    .await
    .unwrap();

    let result = results.get(&file_hash_b).unwrap();
    assert_eq!(result.trace_id, 7);
    assert_eq!(result.response_opcode, OP_FOUNDSOURCES);
    assert_eq!(result.sources, vec![expected]);
    responder.await.unwrap();
}

#[tokio::test]
async fn background_source_search_waits_while_queued_before_dispatch() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let file_hash = Ed2kHash([0x52; 16]);
    let queued_handle = handle.clone();
    let search = tokio::spawn(async move {
        let cancel = CancellationToken::new();
        search_source_via_background_session(
            &queued_handle,
            file_hash,
            42,
            Duration::from_millis(20),
            &cancel,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    let request = inbox.receiver.recv().await.unwrap();
    match request {
        BackgroundServerSearchRequest::Source {
            file_hash: requested_hash,
            timeout,
            response,
            ..
        } => {
            assert_eq!(requested_hash, file_hash);
            assert_eq!(timeout, Duration::from_millis(20));
            let _ = response.send(Ok(Vec::new()));
        }
        other => panic!("unexpected background request: {other:?}"),
    }

    assert_eq!(search.await.unwrap().unwrap(), Vec::new());
}

#[tokio::test]
async fn background_source_search_cancel_stops_queued_wait() {
    let (handle, _inbox) = new_ed2k_server_search_channel(1);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let results = search_source_via_background_session(
        &handle,
        Ed2kHash([0x53; 16]),
        42,
        Duration::from_secs(60),
        &cancel,
    )
    .await
    .unwrap();

    assert!(results.is_empty());
}

fn server_status_payload(
    challenge: u32,
    users: u32,
    files: u32,
    udp_flags: Option<u32>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&challenge.to_le_bytes());
    payload.extend_from_slice(&users.to_le_bytes());
    payload.extend_from_slice(&files.to_le_bytes());
    if let Some(flags) = udp_flags {
        payload.extend_from_slice(&0u32.to_le_bytes()); // maxusers@12
        payload.extend_from_slice(&0u32.to_le_bytes()); // softfiles@16
        payload.extend_from_slice(&0u32.to_le_bytes()); // hardfiles@20
        payload.extend_from_slice(&flags.to_le_bytes()); // udpflags@24
    }
    payload
}

fn extended_server_status_payload(challenge: u32, udp_flags: u32, udp_key: u32) -> Vec<u8> {
    let mut payload = server_status_payload(challenge, 4242, 99000, Some(udp_flags));
    payload[12..16].copy_from_slice(&5000u32.to_le_bytes()); // max users@12
    payload[16..20].copy_from_slice(&200u32.to_le_bytes()); // soft files@16
    payload[20..24].copy_from_slice(&300u32.to_le_bytes()); // hard files@20
    payload.extend_from_slice(&25u32.to_le_bytes()); // lowid users@28
    payload.extend_from_slice(&4675u16.to_le_bytes()); // obfuscated UDP port@32
    payload.extend_from_slice(&4665u16.to_le_bytes()); // obfuscated TCP port@34
    payload.extend_from_slice(&udp_key.to_le_bytes()); // server UDP key@36
    payload
}

#[tokio::test]
async fn server_status_matching_challenge_records_users_files_and_udp_flags() {
    let mut server = test_udp_obfuscated_server();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let challenge = 0x55AA_BEEF;
    let mut outstanding = Some(challenge);
    let response_port = server.entry.port;

    handle_background_udp_packet(
        &mut server,
        &test_server_udp_packet(
            OP_GLOBSERVSTATRES,
            server_status_payload(challenge, 4242, 99000, Some(0x0000_0331)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, response_port)),
        ),
        &mut *state.write().await,
        &mut outstanding,
        Some(u32::from_le_bytes([198, 51, 100, 9])),
        41,
        None,
    );

    let guard = state.read().await;
    assert_eq!(guard.server_users, Some(4242));
    assert_eq!(guard.server_files, Some(99000));
    assert_eq!(guard.server_ping_ms, Some(41));
    assert_eq!(guard.server_udp_flags, Some(0x0000_0331));
    // The challenge is consumed so a replayed reply is ignored.
    assert_eq!(outstanding, None);
}

#[tokio::test]
async fn server_status_mismatched_challenge_is_discarded() {
    let mut server = test_udp_obfuscated_server();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut outstanding = Some(0x55AA_0001);
    let response_port = server.entry.port;
    let (events, mut event_inbox) = ed2k_server_list_event_channel();

    handle_background_udp_packet(
        &mut server,
        &test_server_udp_packet(
            OP_GLOBSERVSTATRES,
            // Echoes a different challenge than the one we issued.
            server_status_payload(0x55AA_0002, 5, 6, None),
            SocketAddr::from((Ipv4Addr::LOCALHOST, response_port)),
        ),
        &mut *state.write().await,
        &mut outstanding,
        None,
        0,
        Some(&events),
    );

    let guard = state.read().await;
    assert_eq!(guard.server_users, None);
    assert_eq!(guard.server_files, None);
    // The outstanding challenge stays armed until the right reply arrives.
    assert_eq!(outstanding, Some(0x55AA_0001));
    assert!(
        event_inbox.try_recv().is_err(),
        "a rejected status reply must not reach the authoritative mutation consumer"
    );
}

#[test]
fn server_status_tcp_hints_require_tcp_support_across_preferred_sweeps() {
    use crate::ed2k_server::obfuscation::ServerTcpHistory;
    use ServerTransportMode::{Obfuscated, Plaintext};

    const BASE: u16 = 4661;
    const OTHER: u16 = 5565;
    const KEY: u32 = 0x1122_3344;
    let challenge = 0x1357_2468;
    for (tcp_flag, hint, expected_hint) in [
        (false, OTHER, None),
        (false, 0, None),
        (true, OTHER, Some(OTHER)),
        (true, 0, Some(BASE)),
    ] {
        let flags = SERVER_UDP_FLAG_UDPOBFUSCATION
            | if tcp_flag {
                SERVER_UDP_FLAG_TCPOBFUSCATION
            } else {
                0
            };
        let mut payload = extended_server_status_payload(challenge, flags, KEY);
        payload[34..36].copy_from_slice(&hint.to_le_bytes());
        for (known, tried) in [
            (None, false),
            (None, true),
            (Some(BASE), true),
            (Some(4777), true),
        ] {
            let mut server = test_server(known.unwrap_or(0), 0);
            let key = server.entry.base_endpoint_text();
            let history = ServerTcpHistory::default();
            if let Some(port) = known {
                history.record_accepted(&key, port);
            } else if tried {
                history.record_dial(&key);
            }
            let (events, mut inbox) = ed2k_server_list_event_channel();
            let mut state = Ed2kServerState {
                server_obfuscation_port_tcp: known,
                ..Default::default()
            };
            let mut pending = Some(challenge);
            handle_background_udp_packet(
                &mut server,
                &test_server_udp_packet(
                    OP_GLOBSERVSTATRES,
                    payload.clone(),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, BASE)),
                ),
                &mut state,
                &mut pending,
                Some(u32::from_le_bytes([198, 51, 100, 9])),
                15,
                Some(&events),
            );
            assert_eq!(pending, None);
            let Ed2kServerListEvent::StatusUpdated {
                obfuscation_port_tcp,
                udp_flags,
                udp_key,
                obfuscation_port_udp,
                ..
            } = inbox.try_recv().unwrap()
            else {
                panic!("matched status event")
            };
            assert_eq!(
                (udp_flags, udp_key, obfuscation_port_udp),
                (flags, KEY, 4675)
            );
            let expected = expected_hint.or(known);
            assert_eq!(server.entry.obfuscation_port_tcp, expected.unwrap_or(0));
            assert_eq!(state.server_obfuscation_port_tcp, expected);
            assert_eq!(obfuscation_port_tcp, expected_hint);

            // Rebuild each sweep from the directory. An unflagged UDP port
            // cannot undo a failed probe or redirect a proven connection.
            for sweep in 0..2 {
                let mut candidate = test_server(obfuscation_port_tcp.unwrap_or(0), flags);
                history.apply(std::slice::from_mut(&mut candidate.entry));
                assert_eq!(
                    candidate.transport_endpoint(true).port(),
                    expected.unwrap_or(BASE)
                );
                let preferred = if expected.is_some() || (!tried && sweep == 0) {
                    vec![Obfuscated, Plaintext]
                } else {
                    vec![Plaintext]
                };
                assert_eq!(server_transport_attempts(0x03, &candidate), preferred);
                assert_eq!(
                    server_transport_attempts(0x07, &candidate),
                    vec![Obfuscated]
                );
                assert_eq!(server_transport_attempts(0, &candidate), vec![Plaintext]);
                if preferred[0] == Obfuscated {
                    history.record_dial(&key);
                }
            }
        }
    }
}

#[test]
fn matched_short_status_selects_the_stock_tcp_port_only_with_support() {
    const TCP: u32 = SERVER_UDP_FLAG_TCPOBFUSCATION;
    const BASE: u16 = 4661;
    let mut server = test_server(0, 0);
    let mut state = Ed2kServerState::default();
    let (events, mut inbox) = ed2k_server_list_event_channel();

    // A 12-byte reply has no flags. Stock eMule uses the base TCP port
    // when a short reply does contain the support flag but lacks ports.
    for (challenge, length, flags, hint, update, effective) in [
        (1, 40, TCP, 5565_u16, Some(5565), 5565),
        (2, 12, 0, 0, None, 5565),
        (3, 32, 0, 0, None, 5565),
        (4, 32, TCP, 0, Some(BASE), BASE),
        (5, 40, TCP, 5566, Some(5566), 5566),
        (6, 40, TCP, 0, Some(BASE), BASE),
    ] {
        let mut payload = extended_server_status_payload(challenge, flags, 0);
        payload[34..36].copy_from_slice(&hint.to_le_bytes());
        payload.truncate(length);
        let mut pending = Some(challenge);
        handle_background_udp_packet(
            &mut server,
            &test_server_udp_packet(
                OP_GLOBSERVSTATRES,
                payload,
                SocketAddr::from((Ipv4Addr::LOCALHOST, BASE)),
            ),
            &mut state,
            &mut pending,
            None,
            15,
            Some(&events),
        );
        assert_eq!(pending, None);
        let Ed2kServerListEvent::StatusUpdated {
            obfuscation_port_tcp,
            ..
        } = inbox.try_recv().unwrap()
        else {
            panic!("matched status event")
        };
        assert_eq!(obfuscation_port_tcp, update);
        assert_eq!(state.server_obfuscation_port_tcp, Some(effective));
        assert_eq!(server.entry.obfuscation_port_tcp, effective);
        assert_eq!(server.transport_endpoint(true).port(), effective);
        assert_eq!(server.transport_endpoint(false).port(), BASE);
    }
}

#[test]
fn server_status_trailer_is_not_public_address_evidence() {
    for known_ip in [None, Some(u32::from_le_bytes([198, 51, 100, 9]))] {
        let mut server = test_server(0, 0);
        let mut state = Ed2kServerState::default();
        let challenge = 0x55aa_1357;
        let mut outstanding = Some(challenge);
        let mut payload =
            extended_server_status_payload(challenge, SERVER_UDP_FLAG_UDPOBFUSCATION, 42);
        assert_eq!(payload.len(), 40);
        // Some servers append their own IPv4 address. No trailer meaning is negotiated.
        payload.extend_from_slice(&[203, 0, 113, 12]);
        let response = test_server_udp_packet(
            OP_GLOBSERVSTATRES,
            payload,
            SocketAddr::from((Ipv4Addr::LOCALHOST, server.entry.port)),
        );
        handle_background_udp_packet(
            &mut server,
            &response,
            &mut state,
            &mut outstanding,
            known_ip,
            37,
            None,
        );
        assert_eq!(outstanding, None);
        assert_eq!(state.server_udp_key, Some(42));
        assert_eq!(state.server_udp_key_ip, known_ip);
        assert_eq!(server.entry.udp_key_ip, known_ip.unwrap_or_default());
    }
}

#[tokio::test]
async fn server_status_refreshes_key_binding_ports_and_persistence_event() {
    let mut server = test_server(0, 0);
    // DNS can resolve a named server to the same address as a numeric row.
    // The UDP peer authenticates the reply, the configured key owns the event.
    server.entry.host = "pool.example".into();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let challenge = 0x1357_2468;
    let public_client_id = u32::from_le_bytes([198, 51, 100, 9]);
    let udp_flags = SERVER_UDP_FLAG_UDPOBFUSCATION | SERVER_UDP_FLAG_TCPOBFUSCATION;
    let udp_key = 0xAABB_CCDD;
    let mut outstanding = Some(challenge);
    let response_port = server.entry.port;
    let (events, mut event_inbox) = ed2k_server_list_event_channel();

    handle_background_udp_packet(
        &mut server,
        &test_server_udp_packet(
            OP_GLOBSERVSTATRES,
            extended_server_status_payload(challenge, udp_flags, udp_key),
            SocketAddr::from((Ipv4Addr::LOCALHOST, response_port)),
        ),
        &mut *state.write().await,
        &mut outstanding,
        Some(public_client_id),
        37,
        Some(&events),
    );

    assert_eq!(server.entry.udp_flags, udp_flags);
    assert_eq!(server.entry.udp_key, udp_key);
    assert_eq!(server.entry.udp_key_ip, public_client_id);
    assert_eq!(server.entry.obfuscation_port_tcp, 4665);
    assert_eq!(server.entry.obfuscation_port_udp, 4675);
    let guard = state.read().await;
    assert_eq!(guard.server_udp_key, Some(udp_key));
    assert_eq!(guard.server_udp_key_ip, Some(public_client_id));
    assert_eq!(guard.server_max_users, Some(5000));
    assert_eq!(guard.server_low_id_users, Some(25));
    assert_eq!(guard.server_ping_ms, Some(37));
    assert_eq!(guard.server_obfuscation_port_tcp, Some(4665));
    assert_eq!(guard.server_obfuscation_port_udp, Some(4675));
    drop(guard);
    assert_eq!(
        event_inbox.try_recv().unwrap(),
        Ed2kServerListEvent::StatusUpdated {
            endpoint: format!("pool.example:{response_port}"),
            udp_evidence: Some(Ed2kServerUdpStatusEvidence::new(
                Ed2kServerUdpEvidence::new(
                    1,
                    Ed2kServerUdpTransport::Plaintext,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, response_port)),
                ),
                challenge,
            )),
            users: 4242,
            files: 99000,
            max_users: 5000,
            low_id_users: 25,
            ping_ms: 37,
            soft_files: 200,
            hard_files: 300,
            udp_flags,
            udp_key,
            udp_key_ip: public_client_id,
            obfuscation_port_tcp: Some(4665),
            obfuscation_port_udp: 4675,
        }
    );
}

#[tokio::test]
async fn server_obfuscation_handshake_encrypts_login_request() {
    use crate::ed2k_server::session::ServerSessionTarget;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let base_endpoint = SocketAddr::new(
        endpoint.ip(),
        if endpoint.port() == 4661 { 4662 } else { 4661 },
    );
    let directory_key = format!("server.example:{}", base_endpoint.port());
    let hello_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x11; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    };
    let login_payload = encode_login_request(
        &hello_identity,
        HELLO_NICKNAME,
        ServerSessionRole::KeywordSearch,
    );
    let expected_login = encode_packet(OP_LOGINREQUEST, &login_payload, false).unwrap();
    let expected_login_for_server = expected_login.clone();

    let server = tokio::spawn(async move {
        let (mut stream, mut send_cipher, mut receive_cipher, login) =
            super::accept_obfuscated_login(listener).await;
        assert_eq!(login, expected_login_for_server);

        let mut id_change = encode_packet(OP_IDCHANGE, &[0x10, 0x20, 0x30, 0x40], false).unwrap();
        send_cipher.apply(&mut id_change);
        stream.write_all(&id_change).await.unwrap();

        let mut ident = vec![0; 22];
        ident.extend_from_slice(&2u32.to_le_bytes());
        super::super::tag_codec::push_short_string_tag(
            &mut ident,
            ST_SERVERNAME,
            "Named café",
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
        );
        super::super::tag_codec::push_short_string_tag(
            &mut ident,
            ST_DESCRIPTION,
            "Unicode café",
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
        );
        let mut frame = encode_packet(OP_SERVERIDENT, &ident, false).unwrap();
        send_cipher.apply(&mut frame);
        stream.write_all(&frame).await.unwrap();

        let expected_request =
            encode_packet(super::OP_GETSOURCES_OBFU, &[0x55; 16], false).unwrap();
        let mut request = vec![0; expected_request.len()];
        stream.read_exact(&mut request).await.unwrap();
        receive_cipher.apply(&mut request);
        assert_eq!(request, expected_request);
    });

    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    // Bind the client socket to the same loopback address as the listener.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut session = ServerSession::connect_until_with_trace_id(
        crate::networking::EgressBinding::new(
            crate::test_bind_ip(),
            crate::networking::EgressRoute::StrictInterface,
        ),
        ServerSessionTarget {
            transport: endpoint,
            base: base_endpoint,
            directory_key: directory_key.clone(),
            tcp_probe: None,
            connect_deadline: deadline,
        },
        Arc::clone(&state),
        "background",
        "obfuscated",
        deadline,
        ServerSession::next_trace_id(),
    )
    .await
    .unwrap();
    session
        .negotiate_obfuscation_and_send(OP_LOGINREQUEST, &login_payload, || None)
        .await
        .unwrap();

    let packet = session.read_packet().await.unwrap().unwrap();
    assert_eq!(packet.opcode, OP_IDCHANGE);
    assert_eq!(packet.payload, [0x10, 0x20, 0x30, 0x40]);
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    let (sender, mut events) = ed2k_server_list_event_channel();
    context.session.server_list_events = Some(sender);
    handle_test_server_packet(&mut session, packet, &context, false)
        .await
        .unwrap();
    assert_eq!(state.read().await.endpoint, Some(base_endpoint));
    assert_eq!(
        events.try_recv().unwrap(),
        Ed2kServerListEvent::ConnectSucceeded {
            endpoint: directory_key.clone(),
            obfuscation_tcp_port: Some(endpoint.port()),
        }
    );
    let ident = session.read_packet().await.unwrap().unwrap();
    handle_test_server_packet(&mut session, ident, &context, false)
        .await
        .unwrap();
    assert!(matches!(
        events.try_recv().unwrap(),
        Ed2kServerListEvent::MetadataUpdated { endpoint, name: Some(name), description: Some(description), .. }
            if endpoint == directory_key && name == "Named café" && description == "Unicode café"
    ));
    session
        .send_packet(
            source_request_opcode(hello_identity.connect_options, session.server_flags),
            &[0x55; 16],
        )
        .await
        .unwrap();

    server.await.unwrap();
}

fn background_test_context(
    state: Arc<RwLock<Ed2kServerState>>,
    connect_timeout: Duration,
) -> BackgroundTestContext {
    let (callback_sessions, _callback_session_inbox) =
        crate::ed2k_tcp::ed2k_callback_session_channel();
    let reachability_authority = ReachabilityRuntimeAuthority::new();
    let session = ServerSessionContext {
        egress_route: crate::networking::EgressRoute::StrictInterface,
        probes: Arc::default(),
        bind_ip: crate::test_bind_ip(),
        nat: Arc::new(NatManager::default()),
        hello_identity: Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        },
        nickname: HELLO_NICKNAME.to_string(),
        last_client_id: Arc::new(AtomicU32::new(0)),
        smart_id: Arc::default(),
        tcp_history: Arc::default(),
        probe_search_term: None,
        shared_catalog: Arc::new(RwLock::new(IndexedSharedCatalog::default())),
        state,
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        keepalive_interval: None,
        connect_timeout,
        rotation_interval: None,
        callback_relogin_after: None,
        reconnect_plan: None,
        shutdown: Arc::new(AtomicBool::new(false)),
        session_cancel: CancellationToken::new(),
        public_ip: reachability_authority.reader(),
        udp_poll_schedule: Arc::default(),
        poll_sessions: tokio::sync::watch::Sender::new(None),
        udp_status_interval: super::super::session_driver::SERVER_UDP_STATUS_TICK,
        activation: super::super::types::ServerSessionActivation::active(),
        server_list_events: None,
        add_servers_from_server: false,
        offer_files_capability_enabled: true,
        callback_sessions,
    };
    BackgroundTestContext {
        session,
        reachability_authority,
    }
}

async fn run_test_server_session(
    server: &ResolvedServerEntry,
    context: &BackgroundTestContext,
    inbox: &Arc<Mutex<Ed2kServerSearchInbox>>,
) -> anyhow::Result<ServerSessionExit> {
    let reachability = active_server_reachability(&context.reachability_authority);
    let candidates = background_tcp_candidates(server, context);
    run_one_server_session(&candidates, context, inbox, &reachability.writer, None).await
}

fn background_tcp_candidates(
    server: &ResolvedServerEntry,
    context: &BackgroundTestContext,
) -> TcpServerCandidates {
    TcpServerCandidates {
        primary: server.clone(),
        alternate_ips: Vec::new(),
        binding: crate::networking::EgressBinding::new(
            context.bind_ip,
            context.egress_route.clone(),
        ),
        dns_cancel: None,
    }
}

fn hostname_tcp_candidates(
    endpoint: SocketAddr,
    context: &BackgroundTestContext,
) -> TcpServerCandidates {
    let mut primary = background_test_server(endpoint);
    primary.entry.host = "server.example".to_string();
    primary.ip = Ipv4Addr::new(127, 0, 0, 2);
    TcpServerCandidates {
        primary,
        alternate_ips: vec![crate::test_bind_ip()],
        binding: crate::networking::EgressBinding::new(
            context.bind_ip,
            context.egress_route.clone(),
        ),
        dns_cancel: Some(CancellationToken::new()),
    }
}

#[tokio::test]
async fn hostname_tcp_failover_uses_alternate_and_preserves_server_row() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(2));
    let (sender, mut events) = ed2k_server_list_event_channel();
    context.session.server_list_events = Some(sender);
    let reachability = active_server_reachability(&context.reachability_authority);
    let candidates = hostname_tcp_candidates(endpoint, &context);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let session = run_one_server_session(&candidates, &context, &inbox, &reachability.writer, None);
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            events.recv().await.unwrap(),
            Ed2kServerListEvent::ConnectSucceeded { endpoint, .. }
                if endpoint == candidates.primary.entry.base_endpoint_text()
        ));
        assert_eq!(state.read().await.endpoint, Some(endpoint));
        context.session_cancel.cancel();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(session, peer)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), ServerSessionExit::ContinueOrder);
}

#[tokio::test]
async fn hostname_tcp_failover_does_not_use_unbound_route() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(state, Duration::from_secs(2));
    context.session.egress_route = crate::networking::EgressRoute::UnavailableInterface;
    let candidates = hostname_tcp_candidates(listener.local_addr().unwrap(), &context);
    let reachability = active_server_reachability(&context.reachability_authority);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let error = run_one_server_session(
        &candidates,
        &context,
        &Arc::new(Mutex::new(inbox)),
        &reachability.writer,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(
        Ed2kServerFailure::from_session_error(&error, false).reason,
        Ed2kServerFailureReason::LocalBindInterface,
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(75), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cancelled_server_candidate_without_tcp_dial_preserves_the_first_probe() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(30));
    context.session.hello_identity.connect_options = 0x03;
    let candidates = hostname_tcp_candidates(listener.local_addr().unwrap(), &context);
    let reachability = active_server_reachability(&context.reachability_authority);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    context.session_cancel.cancel();
    let result = run_one_server_session(
        &candidates,
        &context,
        &inbox,
        &reachability.writer,
        Some(ServerTransportMode::Obfuscated),
    )
    .await;
    assert_eq!(result.unwrap(), ServerSessionExit::ContinueOrder);
    let mut fresh = candidates.primary.clone();
    context
        .tcp_history
        .apply(std::slice::from_mut(&mut fresh.entry));
    assert!(!fresh.entry.tried_tcp_obfuscation);
    assert!(should_use_server_obfuscation(
        context.hello_identity.connect_options,
        &fresh
    ));
    assert!(state.read().await.endpoint.is_none());
}

#[tokio::test]
async fn hostname_tcp_failover_cancels_pending_login_for_retired_resolver() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(30));
    let candidates = hostname_tcp_candidates(listener.local_addr().unwrap(), &context);
    let reachability = active_server_reachability(&context.reachability_authority);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let session = run_one_server_session(&candidates, &context, &inbox, &reachability.writer, None);
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        candidates.dns_cancel.as_ref().unwrap().cancel();
        assert_eq!(stream.read(&mut [0_u8]).await.unwrap(), 0);
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(session, peer)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), ServerSessionExit::ContinueOrder);
    assert!(state.read().await.endpoint.is_none());
}

#[tokio::test]
async fn hostname_tcp_failover_retirement_preempts_ready_id_and_interrupts_queued_work() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(30));
    let (sender, mut events) = ed2k_server_list_event_channel();
    context.session.server_list_events = Some(sender);
    let candidates = hostname_tcp_candidates(listener.local_addr().unwrap(), &context);
    let reachability = active_server_reachability(&context.reachability_authority);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let cancel = CancellationToken::new();
    let publish = super::super::publish_shared_catalog_via_background_session(
        &handle,
        Duration::from_secs(5),
        &cancel,
    );
    tokio::pin!(publish);
    tokio::select! {
        biased;
        _ = &mut publish => panic!("publish completed before login"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(inbox.lock().await.receiver.len(), 1);
    let session = run_one_server_session(&candidates, &context, &inbox, &reachability.writer, None);
    tokio::pin!(session);
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut stream = tokio::select! {
            biased;
            result = &mut session => panic!("session ended before login: {result:?}"),
            stream = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_login_request(&mut stream).await;
                while !inbox.lock().await.receiver.is_empty() {
                    tokio::task::yield_now().await;
                }
                stream
            } => stream,
        };
        // Hold the session unpolled until the reply and cancellation are queued.
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        candidates.dns_cancel.as_ref().unwrap().cancel();
        assert_eq!(session.await.unwrap(), ServerSessionExit::ContinueOrder);
        assert!(
            publish
                .await
                .unwrap_err()
                .is::<super::super::Ed2kBackgroundSearchInterrupted>()
        );
    })
    .await
    .unwrap();
    assert!(events.try_recv().is_err());
    assert!(state.read().await.endpoint.is_none());
    assert_eq!(
        context
            .last_client_id
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(!context.smart_id.prefers_high_id());
}

async fn handle_test_server_packet(
    session: &mut ServerSession,
    packet: Ed2kPacket,
    context: &BackgroundTestContext,
    allow_probe_search: bool,
) -> anyhow::Result<()> {
    let reachability = active_server_reachability(&context.reachability_authority);
    handle_server_packet(
        session,
        packet,
        context,
        &reachability.writer,
        allow_probe_search,
    )
    .await
}

fn background_test_server(endpoint: SocketAddr) -> ResolvedServerEntry {
    let SocketAddr::V4(endpoint_v4) = endpoint else {
        panic!("ED2K test server must use IPv4");
    };
    let mut server = test_server(0, 0);
    server.udp_obfuscation_enabled = false;
    server.entry.host = endpoint_v4.ip().to_string();
    server.entry.port = endpoint_v4.port();
    server.ip = *endpoint_v4.ip();
    server
}

async fn read_client_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; TCP_PACKET_HEADER_LEN];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], OP_EDONKEYPROT);
    let payload_len =
        u32::from_le_bytes(header[1..5].try_into().unwrap()).saturating_sub(1) as usize;
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.unwrap();
    (header[5], payload)
}

async fn read_login_request_payload(stream: &mut TcpStream) -> Vec<u8> {
    let (opcode, payload) = read_client_frame(stream).await;
    assert_eq!(opcode, OP_LOGINREQUEST);
    payload
}

async fn read_login_request(stream: &mut TcpStream) {
    let _ = read_login_request_payload(stream).await;
}

fn push_server_ident_named_u32(payload: &mut Vec<u8>, name: &str, value: u32) {
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(&value.to_le_bytes());
}

fn push_server_ident_numeric_u32(payload: &mut Vec<u8>, name: u8, value: u32) {
    payload.push(TAG_SHORT_NAME_MASK | TAGTYPE_UINT32);
    payload.push(name);
    payload.extend_from_slice(&value.to_le_bytes());
}

fn offer_files_v1_server_ident() -> Vec<u8> {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&5u32.to_le_bytes());
    push_server_ident_named_u32(&mut payload, "offerfiles_v", OFFER_FILES_CAPABILITY_VERSION);
    push_server_ident_named_u32(&mut payload, "offerfiles_batch_max", 25);
    push_server_ident_named_u32(&mut payload, "offerfiles_min_interval_ms", 10);
    push_server_ident_numeric_u32(&mut payload, ST_SOFTFILES, 1_000);
    push_server_ident_numeric_u32(&mut payload, ST_HARDFILES, 26);
    payload
}

fn background_offer_file() -> Ed2kSharedEntry {
    Ed2kSharedEntry {
        file_hash: "00112233445566778899aabbccddeeff".to_string(),
        display_name: "offerfiles-v1.bin".to_string(),
        file_size: 1_234,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    }
}

#[tokio::test]
async fn cached_offer_batch_does_not_publish_withdrawn_content() {
    let root = crate::paths::unique_test_dir("cached-offer-withdrawal");
    let runtime = crate::ed2k_transfer::Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let catalog = runtime.shared_catalog();
    catalog.write().await.push(background_offer_file());
    let (mut session, mut peer) = connected_background_test_session().await;
    session.configure_offer_files_capability(false);
    session.offer_files_ranked_catalog = {
        let catalog = catalog.read().await;
        crate::ed2k_server::startup::ranked_offer_files(&catalog, true)
    };
    session.offer_files_refresh_catalog = false;
    assert_eq!(session.offer_files_ranked_catalog.len(), 1);
    let mutation = runtime.begin_category_root_mutation().await.unwrap();
    drop(mutation);
    let result = crate::ed2k_server::startup::send_offer_files_advertisement(
        &mut session,
        &catalog,
        Ipv4Addr::LOCALHOST,
        4662,
    )
    .await
    .unwrap();
    assert_eq!(result.entries_sent, 0);
    assert!(session.offer_files_published_hashes.is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_client_frame(&mut peer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_offer_batch_preserves_a_copy_in_another_root() {
    let root = crate::paths::unique_test_dir("cached-offer-independent-root");
    let old_root = root.join("old");
    let other_root = root.join("other");
    std::fs::create_dir_all(&old_root).unwrap();
    std::fs::create_dir_all(&other_root).unwrap();
    let only_old = old_root.join("only-old.bin");
    let old_copy = old_root.join("both.bin");
    let other_copy = other_root.join("both.bin");
    std::fs::write(&only_old, b"only old root").unwrap();
    std::fs::write(&old_copy, b"independent copy").unwrap();
    std::fs::write(&other_copy, b"independent copy").unwrap();
    let mut metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
    metadata
        .replace_shared_directory_roots(
            &[&old_root, &other_root]
                .into_iter()
                .map(|path| emulebb_metadata::MetadataSharedDirectoryRoot {
                    path: path.to_path_buf(),
                    watch_enabled: false,
                    monitor_owned: false,
                    shareable: true,
                    accessible: true,
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let runtime = crate::ed2k_transfer::Ed2kTransferRuntime::load_or_create_with_metadata(
        &root,
        metadata.clone(),
    )
    .unwrap();
    runtime
        .ingest_local_file(&only_old, "only-old.bin")
        .await
        .unwrap();
    let shared = runtime
        .ingest_local_file(&old_copy, "both.bin")
        .await
        .unwrap();
    runtime
        .ingest_local_file(&other_copy, "both.bin")
        .await
        .unwrap();
    for (base, path) in [
        (&old_root, &only_old),
        (&old_root, &old_copy),
        (&other_root, &other_copy),
    ] {
        let native_path = crate::long_path::long_path(path);
        let fingerprint = metadata
            .local_file_instance(&native_path)
            .unwrap()
            .unwrap()
            .verified_fingerprint;
        let relative = native_path
            .strip_prefix(crate::long_path::long_path(base))
            .unwrap();
        assert!(
            metadata
                .admit_local_path_to_root(base, &native_path, relative, &fingerprint)
                .unwrap()
        );
    }
    runtime.refresh_complete_shared_catalog().await.unwrap();
    let catalog = runtime.shared_catalog();
    let (mut session, mut peer) = connected_background_test_session().await;
    session.configure_offer_files_capability(false);
    session.offer_files_ranked_catalog = {
        let catalog = catalog.read().await;
        crate::ed2k_server::startup::ranked_offer_files(&catalog, true)
    };
    session.offer_files_refresh_catalog = false;
    assert_eq!(session.offer_files_ranked_catalog.len(), 2);
    let mutation = runtime.begin_category_root_mutation().await.unwrap();
    metadata
        .set_shared_root_accessible(&old_root, false)
        .unwrap();
    drop(mutation);
    let sent = crate::ed2k_server::startup::send_offer_files_advertisement(
        &mut session,
        &catalog,
        Ipv4Addr::LOCALHOST,
        4662,
    )
    .await
    .unwrap();
    assert_eq!(sent.entries_sent, 1);
    let (opcode, payload) = read_client_frame(&mut peer).await;
    assert_eq!(opcode, OP_OFFERFILES);
    assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 1);
    assert_eq!(&payload[4..20], hex::decode(shared.file_hash).unwrap());
}

#[tokio::test]
async fn cached_complete_offer_uses_live_partial_fields_after_withdrawal() {
    use crate::ed2k_transfer::ED2K_PART_SIZE;
    let root = crate::paths::unique_test_dir("cached-offer-partial-fallback");
    let source_dir = root.join("library");
    std::fs::create_dir_all(&source_dir).unwrap();
    let path = source_dir.join("complete-name.bin");
    let payload = vec![0x41; ED2K_PART_SIZE as usize + 32];
    std::fs::write(&path, &payload).unwrap();
    let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
    let runtime = crate::ed2k_transfer::Ed2kTransferRuntime::load_or_create_with_metadata(
        &root,
        metadata.clone(),
    )
    .unwrap();
    let shared = runtime
        .ingest_local_file(&path, "complete-name.bin")
        .await
        .unwrap();
    crate::ed2k_transfer::test_support::admit_local_share(&runtime, &source_dir, &path).await;
    let complete = runtime.serving_view(&shared.file_hash).await.unwrap();
    let hashes = complete
        .md4_hashset
        .iter()
        .map(|hash| hex::decode(hash).unwrap().try_into().unwrap())
        .collect();
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        shared.file_hash.parse().unwrap(),
        "partial-name.m4b".into(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime.store_md4_hashset(job.token, hashes).await.unwrap();
    runtime
        .append_piece_block(
            job.token,
            0,
            0,
            ED2K_PART_SIZE,
            &payload[..ED2K_PART_SIZE as usize],
        )
        .await
        .unwrap();
    let catalog = runtime.shared_catalog();
    let (mut session, mut peer) = connected_background_test_session().await;
    session.configure_offer_files_capability(false);
    session.server_flags = Some(SERVER_TCP_FLAG_COMPRESSION);
    session.offer_files_ranked_catalog = {
        let catalog = catalog.read().await;
        crate::ed2k_server::startup::ranked_offer_files(&catalog, true)
    };
    session.offer_files_refresh_catalog = false;
    assert_eq!(session.offer_files_ranked_catalog.len(), 1);
    let mutation = runtime.begin_category_root_mutation().await.unwrap();
    metadata
        .withdraw_local_file_path(&crate::long_path::long_path(&path))
        .unwrap();
    drop(mutation);
    let sent = crate::ed2k_server::startup::send_offer_files_advertisement(
        &mut session,
        &catalog,
        Ipv4Addr::LOCALHOST,
        4662,
    )
    .await
    .unwrap();
    assert_eq!(sent.entries_sent, 1);
    let mut header = [0u8; TCP_PACKET_HEADER_LEN];
    peer.read_exact(&mut header).await.unwrap();
    let mut body = vec![0; u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize - 1];
    peer.read_exact(&mut body).await.unwrap();
    let body = decode_server_payload(header[0], body).unwrap();
    assert_eq!(header[5], OP_OFFERFILES);
    assert_eq!(u32::from_le_bytes(body[..4].try_into().unwrap()), 1);
    assert_eq!(
        u32::from_le_bytes(body[20..24].try_into().unwrap()),
        super::super::OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_ID
    );
    // The cached .bin was Pro. The same hash now advertises the live partial's Audio type.
    assert_eq!(
        &body[4..20],
        &shared.file_hash.parse::<Ed2kHash>().unwrap().0
    );
    assert_eq!(u32::from_le_bytes(body[26..30].try_into().unwrap()), 3);
    assert!(
        body.windows(b"partial-name.m4b".len())
            .any(|window| window == b"partial-name.m4b")
    );
    assert!(body.ends_with(b"\x02\x01\x00\x03\x05\x00Audio"));
    assert!(
        !body
            .windows(b"complete-name.bin".len())
            .any(|window| window == b"complete-name.bin")
    );
}

#[tokio::test]
async fn classic_high_id_offers_follow_the_login_port_across_grant_changes() {
    use crate::reachability::NatPortGrant;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let mut context = background_test_context(Arc::default(), Duration::from_secs(5));
    context.session.offer_files_capability_enabled = false;
    context
        .shared_catalog
        .write()
        .await
        .push(background_offer_file());
    let candidates = background_tcp_candidates(&server, &context);
    let (_handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let runtime = context.reachability_authority.begin_runtime();
    let writer = runtime.writer();
    let bound = context.hello_identity.tcp_port;
    let mapped = NatPortGrant::new(42001, None);
    writer.set_nat_mapped_ports(mapped, None);

    for (expected, next) in [
        (42001, NatPortGrant::new(42002, None)),
        (42002, None),
        (bound, mapped),
    ] {
        let mut lease = writer.begin_server_session().unwrap();
        lease.activate();
        let route = lease.writer();
        let session = run_one_server_session(&candidates, &context, &inbox, &route, None);
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let login = read_login_request_payload(&mut stream).await;
            let port = u16::from_le_bytes(login[20..22].try_into().unwrap());
            assert_eq!(port, expected);

            // Without compression support a HighID offer carries the actual endpoint.
            let high_id = [192, 0, 2, 1];
            stream
                .write_all(&encode_packet(OP_IDCHANGE, &high_id, false).unwrap())
                .await
                .unwrap();
            let (opcode, offer) = read_client_frame(&mut stream).await;
            assert_eq!(opcode, OP_OFFERFILES);
            assert_eq!(u32::from_le_bytes(offer[..4].try_into().unwrap()), 1);
            assert_eq!(offer[20..24], high_id);
            assert_eq!(u16::from_le_bytes(offer[24..26].try_into().unwrap()), port);

            writer.set_nat_mapped_ports(next, None);
            if next.is_none() {
                // A lost lease alone says nothing about the new bound port.
                writer.record_tcp_verification(&context.public_ip.callback_endpoint(bound), true);
            }
            // Keep the socket open so only the grant change can trigger relogin.
            stream
        };
        let (result, _stream) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(session, peer)
        })
        .await
        .expect("classic offer and callback port change");
        assert_eq!(result.unwrap(), ServerSessionExit::CallbackPortChanged);
    }
}

#[tokio::test]
async fn background_offer_files_v1_waits_for_server_ident_before_first_batch() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let login = read_login_request_payload(&mut stream).await;
        assert_eq!(u32::from_le_bytes(login[22..26].try_into().unwrap()), 5);
        let mut capability_tag = vec![TAGTYPE_UINT32, 12, 0];
        capability_tag.extend_from_slice(b"offerfiles_v");
        capability_tag.extend_from_slice(&OFFER_FILES_CAPABILITY_VERSION.to_le_bytes());
        assert!(login.ends_with(&capability_tag));

        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), read_client_frame(&mut stream))
                .await
                .is_err(),
            "v1 publication must wait for the first server identity snapshot"
        );

        stream
            .write_all(
                &encode_packet(OP_SERVERIDENT, &offer_files_v1_server_ident(), false).unwrap(),
            )
            .await
            .unwrap();
        let (opcode, payload) =
            tokio::time::timeout(Duration::from_secs(1), read_client_frame(&mut stream))
                .await
                .expect("negotiated first offer should be sent after server identity");
        assert_eq!(opcode, OP_OFFERFILES);
        assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 1);
    });

    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(2));
    context
        .shared_catalog
        .write()
        .await
        .push(background_offer_file());
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let server = background_test_server(endpoint);
    let inbox = Arc::new(Mutex::new(inbox));
    let session = run_test_server_session(&server, &context, &inbox);

    let (session_result, server_result) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(session, server_task)
    })
    .await
    .expect("background v1 handshake should complete promptly");
    server_result.unwrap();
    assert!(
        session_result.is_err(),
        "mock server closes after the assertion"
    );
}

#[tokio::test]
async fn malformed_post_login_offer_snapshot_keeps_one_classic_session() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    context
        .shared_catalog
        .write()
        .await
        .push(background_offer_file());
    let cancel = context.session_cancel.clone();
    let (_handle, inbox) = new_ed2k_server_search_channel(1);
    let task = tokio::spawn(async move {
        run_test_server_session(&server, &context, &Arc::new(Mutex::new(inbox))).await
    });
    let (mut peer, _) = listener.accept().await.unwrap();
    read_login_request(&mut peer).await;

    // An otherwise valid advertisement before IDCHANGE is metadata only.
    let valid = encode_packet(OP_SERVERIDENT, &offer_files_v1_server_ident(), false).unwrap();
    let mut invalid = offer_files_v1_server_ident();
    invalid[22..26].copy_from_slice(&6u32.to_le_bytes());
    invalid.extend_from_slice(&[
        TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 3),
        ST_SERVERNAME,
    ]);
    invalid.extend_from_slice(b"test");
    invalid.push(0);
    let frames = [
        valid.clone(),
        encode_packet(OP_IDCHANGE, &0x070200c0u32.to_le_bytes(), false).unwrap(),
        encode_packet(OP_SERVERIDENT, &invalid, false).unwrap(),
        valid,
        encode_packet(OP_SERVERSTATUS, &[42, 0, 0, 0, 1, 0, 0, 0], false).unwrap(),
    ]
    .concat();
    peer.write_all(&frames).await.unwrap();
    let (opcode, payload) =
        tokio::time::timeout(Duration::from_secs(3), read_client_frame(&mut peer))
            .await
            .expect("immediate classic fallback");
    assert_eq!(opcode, OP_OFFERFILES);
    assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 1);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = state.read().await;
            if snapshot.server_users == Some(42) {
                assert!(snapshot.connected);
                assert_eq!(snapshot.server_name.as_deref(), Some("test"));
                assert_eq!(snapshot.offer_files_mode.as_deref(), Some("legacy"));
                assert!(
                    snapshot
                        .offer_files_fallback_reason
                        .as_deref()
                        .unwrap()
                        .contains("trailing")
                );
                break;
            }
            drop(snapshot);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("status after a repeated IDENT on the original connection");
    cancel.cancel();
    assert_eq!(
        task.await.unwrap().unwrap(),
        ServerSessionExit::ContinueOrder
    );
}

#[tokio::test]
async fn negotiated_offer_batch_obeys_only_correlated_live_limits() {
    let (listener, status) = bind_status_poll_test_server().await;
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    context.session.udp_status_interval = Duration::from_millis(100);
    let shared = Arc::clone(&context.shared_catalog);
    let cancel = context.session_cancel.clone();
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let task = tokio::spawn(async move {
        run_test_server_session(&server, &context, &Arc::new(Mutex::new(inbox))).await
    });
    let (mut peer, _) = listener.accept().await.unwrap();
    read_login_request(&mut peer).await;
    peer.write_all(&encode_packet(OP_IDCHANGE, &0x070200c0u32.to_le_bytes(), false).unwrap())
        .await
        .unwrap();
    peer.write_all(&encode_packet(OP_SERVERIDENT, &offer_files_v1_server_ident(), false).unwrap())
        .await
        .unwrap();

    let mut request = [0; 32];
    let (len, to) = tokio::time::timeout(Duration::from_secs(4), status.recv_from(&mut request))
        .await
        .expect("session status request")
        .unwrap();
    assert_eq!(len, 6);
    let challenge = u32::from_le_bytes(request[2..6].try_into().unwrap());
    let reply = |token, hard: u32| {
        let mut frame = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
        let mut payload = server_status_payload(token, 42, 1, Some(0));
        payload[16..20].copy_from_slice(&10u32.to_le_bytes());
        payload[20..24].copy_from_slice(&hard.to_le_bytes());
        frame.extend_from_slice(&payload);
        frame
    };
    let other = tokio::net::UdpSocket::bind((crate::test_bind_ip(), 0))
        .await
        .unwrap();
    other.send_to(&reply(challenge, 1), to).await.unwrap();
    status.send_to(&reply(challenge ^ 1, 1), to).await.unwrap();
    status.send_to(&reply(challenge, 4), to).await.unwrap();
    status.send_to(&reply(challenge, 1), to).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = state.read().await;
            if snapshot.server_users == Some(42) && snapshot.offer_files_batch_max == Some(3) {
                assert_eq!(snapshot.offer_files_mode.as_deref(), Some("negotiatedV1"));
                break;
            }
            drop(snapshot);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("matched UDP limits narrowed v1 on the same server");
    {
        let mut catalog = shared.write().await;
        for i in 1..=10 {
            let mut entry = background_offer_file();
            entry.file_hash = format!("{i:032x}");
            catalog.push(entry);
        }
    }
    super::super::publish_shared_catalog_via_background_session(
        &handle,
        Duration::from_secs(5),
        &cancel,
    )
    .await
    .unwrap();
    let (opcode, payload) =
        tokio::time::timeout(Duration::from_secs(4), read_client_frame(&mut peer))
            .await
            .expect("restricted batch");
    assert_eq!(opcode, OP_OFFERFILES);
    assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 3);
    cancel.cancel();
    assert_eq!(
        task.await.unwrap().unwrap(),
        ServerSessionExit::ContinueOrder
    );
}

#[tokio::test]
async fn background_offer_files_v1_timeout_publishes_legacy_on_same_connection() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let (fallback_offer_sent, fallback_offer_observed) = oneshot::channel();
    let (fallback_state_asserted, fallback_state_release) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let (mut advertised_stream, _) = listener.accept().await.unwrap();
        let advertised_login = read_login_request_payload(&mut advertised_stream).await;
        assert_eq!(
            u32::from_le_bytes(advertised_login[22..26].try_into().unwrap()),
            5
        );
        assert!(
            advertised_login
                .windows("offerfiles_v".len())
                .any(|window| window == b"offerfiles_v")
        );

        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        advertised_stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();

        let (opcode, payload) = tokio::time::timeout(
            Duration::from_secs(6),
            read_client_frame(&mut advertised_stream),
        )
        .await
        .expect("legacy offer should be sent on the advertised connection");
        assert_eq!(opcode, OP_OFFERFILES);
        assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 1);
        fallback_offer_sent.send(()).unwrap();
        fallback_state_release.await.unwrap();
    });

    let context = background_test_context(Arc::clone(&state), Duration::from_secs(7));
    context
        .shared_catalog
        .write()
        .await
        .push(background_offer_file());
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let server = background_test_server(endpoint);
    let inbox = Arc::new(Mutex::new(inbox));
    let session = run_test_server_session(&server, &context, &inbox);
    let observe_fallback_state = async {
        fallback_offer_observed.await.unwrap();
        let snapshot = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let snapshot = state.read().await.clone();
                if snapshot.offer_files_progress.published_entries == 1 {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fallback publication diagnostics should become visible");
        assert_eq!(snapshot.offer_files_mode.as_deref(), Some("legacy"));
        assert_eq!(snapshot.offer_files_batch_max, Some(200));
        assert_eq!(snapshot.offer_files_progress.pending_entries, 0);
        assert_eq!(
            snapshot.offer_files_fallback_reason.as_deref(),
            Some("OP_SERVERIDENT capability timeout")
        );
        fallback_state_asserted.send(()).unwrap();
    };

    let (session_result, server_result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(session, server_task, observe_fallback_state)
    })
    .await
    .expect("background fallback handshake should complete promptly");
    server_result.unwrap();
    assert!(
        session_result.is_err(),
        "mock server closes after the assertion"
    );
}

#[tokio::test]
async fn background_login_stall_expires_the_whole_pending_attempt() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_millis(75));
    let (_, inbox) = new_ed2k_server_search_channel(1);

    let error = run_test_server_session(
        &background_test_server(endpoint),
        &context,
        &Arc::new(Mutex::new(inbox)),
    )
    .await
    .expect_err("a server that never assigns an ID must time out");

    let failure = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Ed2kServerFailure>())
        .expect("login timeout should retain its classified failure");
    assert_eq!(failure.phase, Ed2kServerFailurePhase::Connect);
    assert_eq!(failure.reason, Ed2kServerFailureReason::TimeoutUnreachable);
    assert!(!failure.counts_toward_dead_server());
    let state = state.read().await;
    assert!(!state.connecting);
    assert!(!state.connected);
    assert_eq!(state.endpoint, None);
    server_task.abort();
}

#[tokio::test]
async fn zero_id_stays_connecting_until_the_pending_attempt_times_out() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (zero_sent, zero_observed) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &0u32.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        let _ = zero_sent.send(());
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_millis(150));
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);

    let observe_pending = async {
        zero_observed.await.unwrap();
        tokio::time::timeout(Duration::from_millis(75), async {
            loop {
                let snapshot = state.read().await.clone();
                if snapshot.connecting && !snapshot.connected && snapshot.client_id.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("zero ID should leave the session visibly pending");
    };
    let (result, ()) = tokio::join!(
        run_test_server_session(&server, &context, &inbox),
        observe_pending
    );

    let error = result.expect_err("zero ID must not accept the login");
    let failure = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Ed2kServerFailure>())
        .expect("zero-ID timeout should retain its classified failure");
    assert_eq!(failure.reason, Ed2kServerFailureReason::TimeoutUnreachable);
    let state = state.read().await;
    assert!(!state.connecting);
    assert!(!state.connected);
    assert_eq!(state.client_id, None);
    assert_eq!(
        context
            .last_client_id
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a zero ID on a fresh runtime must leave successful-ID history empty"
    );
    server_task.abort();
}

#[tokio::test]
async fn valid_id_after_zero_accepts_the_still_pending_login() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &0u32.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_millis(500));
    let shutdown = Arc::clone(&context.shutdown);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);

    let observe_connected = async {
        let snapshot = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                let snapshot = state.read().await.clone();
                if snapshot.connected {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a valid ID after zero should accept the pending login");
        assert_eq!(snapshot.tcp_firewalled(), Some(false));
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        snapshot
    };
    let (result, snapshot) = tokio::join!(
        run_test_server_session(&server, &context, &inbox),
        observe_connected
    );

    assert_eq!(result.unwrap(), ServerSessionExit::IntentionalShutdown);
    assert!(!snapshot.connecting);
    assert!(snapshot.connected);
    assert_eq!(
        snapshot.client_id,
        Some(u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]))
    );
    // The test session has released its runtime lease. A saved identity
    // still describes that session, but it cannot vouch for the next one.
    assert_eq!(snapshot.assigned_low_id(), Some(false));
    assert_eq!(snapshot.tcp_firewalled(), None);
    server_task.abort();
}

#[tokio::test]
async fn zero_id_after_login_preserves_the_session_and_correlated_search() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let public_ip = [192, 0, 2, 10];
    let high_id = u32::from_le_bytes(public_ip);
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let mut frames = encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap();
        let mut zero_with_flags = 0u32.to_le_bytes().to_vec();
        zero_with_flags.extend_from_slice(&SERVER_TCP_FLAG_LARGEFILES.to_le_bytes());
        frames.extend(encode_packet(OP_IDCHANGE, &zero_with_flags, false).unwrap());
        frames.extend(encode_packet(OP_IDCHANGE, &0u32.to_le_bytes(), false).unwrap());
        let mut status = 42u32.to_le_bytes().to_vec();
        status.extend_from_slice(&100u32.to_le_bytes());
        frames.extend(encode_packet(OP_SERVERSTATUS, &status, false).unwrap());
        stream.write_all(&frames).await.unwrap();
        while read_client_frame(&mut stream).await.0 != OP_SEARCHREQUEST {}
        stream
            .write_all(&encode_packet(OP_SEARCHRESULT, &0u32.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let cancel = CancellationToken::new();

    let search = async {
        let snapshot = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snapshot = state.read().await.clone();
                if snapshot.server_users == Some(42) {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(snapshot.connected);
        assert!(!snapshot.connecting);
        assert_eq!(snapshot.client_id, Some(high_id));
        assert_eq!(snapshot.server_flags, Some(SERVER_TCP_FLAG_LARGEFILES));
        assert_eq!(
            context.public_ip.get(),
            Some(std::net::Ipv4Addr::from(public_ip))
        );
        let result = search_keyword_via_background_session(
            &handle,
            "sample query",
            Default::default(),
            Duration::from_secs(1),
            &cancel,
            None,
        )
        .await;
        context
            .shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        result
    };
    let (session_result, search_result) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), search);
    assert_eq!(
        session_result.unwrap(),
        ServerSessionExit::IntentionalShutdown
    );
    assert_eq!(
        search_result.unwrap(),
        Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
    );
    server_task.abort();
}

#[tokio::test]
async fn shutdown_preempts_a_silent_pending_login() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (login_sent, login_seen) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let _ = login_sent.send(());
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    let shutdown = Arc::clone(&context.shutdown);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);

    let request_shutdown = async {
        login_seen.await.unwrap();
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    let (result, ()) = tokio::join!(
        run_test_server_session(&server, &context, &inbox),
        request_shutdown
    );

    assert_eq!(result.unwrap(), ServerSessionExit::IntentionalShutdown);
    let state = state.read().await;
    assert!(!state.connecting);
    assert!(!state.connected);
    server_task.abort();
}

#[tokio::test]
async fn reject_before_id_change_does_not_abort_login() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        stream
            .write_all(&encode_packet(OP_REJECT, &[], false).unwrap())
            .await
            .unwrap();
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let shutdown = Arc::clone(&context.shutdown);
    let (_, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);

    let observe_connected = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if state.read().await.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("OP_REJECT must leave the login attempt awaiting OP_IDCHANGE");
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    let (result, ()) = tokio::join!(
        run_test_server_session(&server, &context, &inbox),
        observe_connected
    );

    assert_eq!(result.unwrap(), ServerSessionExit::IntentionalShutdown);
    server_task.abort();
}

#[tokio::test]
async fn reject_does_not_complete_or_disconnect_pending_background_search() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        loop {
            let (opcode, _) = read_client_frame(&mut stream).await;
            if opcode == OP_SEARCHREQUEST {
                break;
            }
        }
        let mut replies = encode_packet(OP_REJECT, &[0xAA, 0x55], false).unwrap();
        replies.extend_from_slice(
            &encode_packet(OP_SEARCHRESULT, &0u32.to_le_bytes(), false).unwrap(),
        );
        stream.write_all(&replies).await.unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let shutdown = Arc::clone(&context.shutdown);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let cancel = CancellationToken::new();

    let search = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if state.read().await.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background session should accept login");
        let result = search_keyword_via_background_session(
            &handle,
            "reject followed by result",
            Default::default(),
            Duration::from_secs(1),
            &cancel,
            None,
        )
        .await;
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        result
    };
    let (session_result, search_result) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), search);

    assert_eq!(
        session_result.unwrap(),
        ServerSessionExit::IntentionalShutdown
    );
    assert_eq!(
        search_result.unwrap(),
        Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
    );
    server_task.abort();
}

#[tokio::test]
async fn silent_server_returns_timed_out_and_keeps_the_session_connected() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        loop {
            let (opcode, _) = read_client_frame(&mut stream).await;
            if opcode == OP_SEARCHREQUEST {
                break;
            }
        }
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let shutdown = Arc::clone(&context.shutdown);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let cancel = CancellationToken::new();

    let search = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if state.read().await.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background session should accept login");
        let result = search_keyword_via_background_session(
            &handle,
            "silent server",
            Default::default(),
            Duration::from_millis(50),
            &cancel,
            None,
        )
        .await
        .unwrap();
        assert!(state.read().await.connected);
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        result
    };
    let (session_result, search_result) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), search);

    assert_eq!(
        session_result.unwrap(),
        ServerSessionExit::IntentionalShutdown
    );
    assert_eq!(search_result, Ed2kBackgroundKeywordSearchOutcome::TimedOut);
    server_task.abort();
}

#[tokio::test]
async fn connected_udp_status_is_due_during_regular_command_traffic() {
    assert_connected_udp_status_with_keepalive(None).await;
}

#[tokio::test]
async fn long_tcp_keepalive_timeout_does_not_delay_the_first_udp_status_request() {
    assert_connected_udp_status_with_keepalive(Some(Duration::from_secs(600))).await;
}

async fn assert_connected_udp_status_with_keepalive(keepalive: Option<Duration>) {
    let (listener, status_socket) = bind_status_poll_test_server().await;
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    context.session.offer_files_capability_enabled = false;
    context.session.keepalive_interval = keepalive;
    let cancel = context.session_cancel.clone();
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let task = tokio::spawn(async move {
        run_test_server_session(&server, &context, &Arc::new(Mutex::new(inbox))).await
    });
    let (mut peer, _) = listener.accept().await.unwrap();
    read_login_request(&mut peer).await;
    let client_id = u32::from_le_bytes([192, 0, 2, 7]);
    peer.write_all(&encode_packet(OP_IDCHANGE, &client_id.to_le_bytes(), false).unwrap())
        .await
        .unwrap();

    let refresh = || {
        super::super::publish_shared_catalog_via_background_session(
            &handle,
            Duration::from_secs(5),
            &cancel,
        )
    };
    refresh().await.unwrap();
    assert!(state.read().await.connected);
    tokio::time::pause();

    // Stock checks its never-pinged server on the first eligible status tick.
    // Allow the Rust status wake interval plus one command interval, even
    // though each acknowledged refresh interrupts the session's idle wait.
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(20)).await;
        refresh().await.unwrap();
    }
    let mut packet = [0; 32];
    // WHY: the cadence uses virtual time, but this datagram arrives on a real
    // socket. The paused clock can advance its timeout before the OS wakes us.
    tokio::time::resume();
    let received = tokio::time::timeout(Duration::from_secs(5), status_socket.recv(&mut packet))
        .await
        .expect("connected server did not receive its first UDP status request during commands")
        .unwrap();
    tokio::time::pause();
    assert_eq!(received, 6);
    assert_eq!(
        packet[..2],
        [OP_EDONKEYPROT, super::super::OP_GLOBSERVSTATREQ]
    );

    tokio::time::advance(Duration::from_secs(80)).await;
    refresh().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), status_socket.recv(&mut packet))
            .await
            .is_err(),
        "ordinary commands must not retrigger status before the reask interval"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), peer.read(&mut packet))
            .await
            .is_err(),
        "TCP keepalive must remain quiet before its deadline"
    );
    cancel.cancel();
    assert_eq!(
        task.await.unwrap().unwrap(),
        ServerSessionExit::ContinueOrder
    );
}

#[tokio::test]
async fn tcp_keepalive_deadline_follows_the_last_received_packet_during_commands() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), Duration::from_secs(5));
    context.session.offer_files_capability_enabled = false;
    context.session.keepalive_interval = Some(Duration::from_secs(60));
    let cancel = context.session_cancel.clone();
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let task = tokio::spawn(async move {
        run_test_server_session(&server, &context, &Arc::new(Mutex::new(inbox))).await
    });
    let (mut peer, _) = listener.accept().await.unwrap();
    read_login_request(&mut peer).await;
    peer.write_all(&encode_packet(OP_IDCHANGE, &0x070200c0u32.to_le_bytes(), false).unwrap())
        .await
        .unwrap();
    let refresh = || {
        super::super::publish_shared_catalog_via_background_session(
            &handle,
            Duration::from_secs(5),
            &cancel,
        )
    };
    refresh().await.unwrap();
    assert!(state.read().await.connected);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(40)).await;

    let mut server_status = 42u32.to_le_bytes().to_vec();
    server_status.extend_from_slice(&1u32.to_le_bytes());
    peer.write_all(&encode_packet(OP_SERVERSTATUS, &server_status, false).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if state.read().await.server_users == Some(42) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let received_at = tokio::time::Instant::now();

    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(15)).await;
        refresh().await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(1), peer.read_u8())
            .await
            .is_err(),
        "the inbound server packet must reset the TCP idle deadline"
    );
    tokio::time::advance(
        (received_at + Duration::from_secs(61))
            .saturating_duration_since(tokio::time::Instant::now()),
    )
    .await;
    refresh().await.unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(2), read_client_frame(&mut peer))
        .await
        .expect("TCP keepalive was starved by the commands");
    assert_eq!(frame, (OP_OFFERFILES, 0u32.to_le_bytes().to_vec()));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), peer.read_u8())
            .await
            .is_err()
    );
    cancel.cancel();
    assert_eq!(
        task.await.unwrap().unwrap(),
        ServerSessionExit::ContinueOrder
    );
}

#[tokio::test]
async fn uncorrelated_reject_does_not_downgrade_negotiated_offer_pacing() {
    let (mut session, _peer) = connected_background_test_session().await;
    let policy = OfferFilesPolicy::validate(1, 25, 10, 1_000, 1_001).unwrap();
    session.login_accepted = true;
    session.offer_files_pacing = OfferFilesPacingMode::Negotiated(policy);
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_REJECT,
            payload: Vec::new(),
        },
        &context,
        false,
    )
    .await
    .unwrap();

    assert_eq!(
        session.offer_files_pacing,
        OfferFilesPacingMode::Negotiated(policy)
    );
}

#[tokio::test]
async fn malformed_uncorrelated_search_result_is_packet_local() {
    let (mut session, _peer) = connected_background_test_session().await;
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SEARCHRESULT,
            payload: vec![0x01],
        },
        &context,
        false,
    )
    .await
    .unwrap();

    let mut status = 123u32.to_le_bytes().to_vec();
    status.extend_from_slice(&456u32.to_le_bytes());
    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SERVERSTATUS,
            payload: status,
        },
        &context,
        false,
    )
    .await
    .unwrap();

    let state = session.state.read().await;
    assert_eq!(state.server_users, Some(123));
    assert_eq!(state.server_files, Some(456));
}

fn empty_search_result_page(more_results_available: bool) -> Vec<u8> {
    let mut payload = 0u32.to_le_bytes().to_vec();
    payload.push(u8::from(more_results_available));
    payload
}

#[tokio::test]
async fn uncorrelated_search_result_cannot_advance_server_paging() {
    let (mut session, mut peer) = connected_background_test_session().await;
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));
    session.phase = ServerSessionPhase::TimedOut;

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SEARCHRESULT,
            payload: empty_search_result_page(true),
        },
        &context,
        false,
    )
    .await
    .unwrap();

    assert_eq!(session.probe_search_state, ProbeSearchState::NotStarted);
    assert_eq!(session.phase, ServerSessionPhase::TimedOut);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_client_frame(&mut peer))
            .await
            .is_err(),
        "a late or unsolicited result must not emit OP_QUERY_MORE_RESULT"
    );
}

#[tokio::test]
async fn active_probe_pages_until_final_result_then_rejects_late_pages() {
    let (mut session, mut peer) = connected_background_test_session().await;
    let mut context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));
    context.session.probe_search_term = Some("probe ownership".to_string());
    session.login_accepted = true;

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SERVERLIST,
            payload: Vec::new(),
        },
        &context,
        true,
    )
    .await
    .unwrap();
    let (opcode, _payload) = read_client_frame(&mut peer).await;
    assert_eq!(opcode, OP_SEARCHREQUEST);
    assert_eq!(
        session.probe_search_state,
        ProbeSearchState::Active { received_pages: 0 }
    );
    assert_eq!(session.phase, ServerSessionPhase::SearchActive);

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SEARCHRESULT,
            payload: empty_search_result_page(true),
        },
        &context,
        true,
    )
    .await
    .unwrap();
    let (opcode, payload) = read_client_frame(&mut peer).await;
    assert_eq!(opcode, OP_QUERY_MORE_RESULT);
    assert!(payload.is_empty());
    assert_eq!(
        session.probe_search_state,
        ProbeSearchState::Active { received_pages: 1 }
    );
    assert_eq!(session.phase, ServerSessionPhase::AwaitingMore);

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SEARCHRESULT,
            payload: empty_search_result_page(false),
        },
        &context,
        true,
    )
    .await
    .unwrap();
    assert_eq!(session.probe_search_state, ProbeSearchState::Completed);
    assert_eq!(session.phase, ServerSessionPhase::Completed);

    handle_test_server_packet(
        &mut session,
        Ed2kPacket {
            opcode: OP_SEARCHRESULT,
            payload: empty_search_result_page(true),
        },
        &context,
        true,
    )
    .await
    .unwrap();
    assert_eq!(session.probe_search_state, ProbeSearchState::Completed);
    assert_eq!(session.phase, ServerSessionPhase::Completed);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read_client_frame(&mut peer))
            .await
            .is_err(),
        "a late page must not restart a completed probe"
    );
}

#[tokio::test]
async fn probe_keyword_search_sends_only_five_more_requests() {
    let (mut session, mut peer) = connected_background_test_session().await;
    let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(1));
    session.probe_search_state = ProbeSearchState::Active { received_pages: 0 };
    for page in 1..=6 {
        handle_test_server_packet(
            &mut session,
            Ed2kPacket {
                opcode: OP_SEARCHRESULT,
                payload: empty_search_result_page(true),
            },
            &context,
            true,
        )
        .await
        .unwrap();
        if page < 6 {
            assert_eq!(
                read_client_frame(&mut peer).await,
                (OP_QUERY_MORE_RESULT, Vec::new())
            );
        }
    }
    assert_eq!(session.probe_search_state, ProbeSearchState::Completed);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), peer.read_u8())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn connected_keyword_search_keeps_six_pages_and_requests_more_only_five_times() {
    for more_on_last in [true, false] {
        verify_connected_page_limit(more_on_last).await;
    }
}

async fn verify_connected_page_limit(more_on_last: bool) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &0x40302010u32.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
        loop {
            let (opcode, _) = read_client_frame(&mut stream).await;
            if opcode == OP_SEARCHREQUEST {
                break;
            }
        }
        for page in 1..=6 {
            stream
                .write_all(&encode_packet(OP_SEARCHRESULT, &[1], false).unwrap())
                .await
                .unwrap();
            let reply = encode_packet(
                OP_SEARCHRESULT,
                &search_result_page_fixture(page, page < 6 || more_on_last),
                false,
            )
            .unwrap();
            stream.write_all(&reply).await.unwrap();
            if page < 6 {
                assert_eq!(
                    read_client_frame(&mut stream).await,
                    (OP_QUERY_MORE_RESULT, Vec::new())
                );
            }
        }
        assert!(
            !matches!(
                tokio::time::timeout(Duration::from_millis(100), stream.read_u8()).await,
                Ok(Ok(_))
            ),
            "search sent a sixth More request"
        );
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let timeout = Duration::from_secs(3);
    let context = background_test_context(Arc::clone(&state), timeout);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let search = async {
        tokio::time::timeout(timeout, async {
            while !state.read().await.connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let result = search_keyword_via_background_session(
            &handle,
            "six pages",
            Default::default(),
            timeout,
            &CancellationToken::new(),
            None,
        )
        .await;
        context
            .shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        result
    };
    let (_, result) = tokio::join!(run_test_server_session(&server, &context, &inbox), search);
    let rows = match (more_on_last, result.unwrap()) {
        (true, Ed2kBackgroundKeywordSearchOutcome::PageLimitReached(rows))
        | (false, Ed2kBackgroundKeywordSearchOutcome::Replied(rows)) => rows,
        other => panic!("unexpected terminal page outcome {other:?}"),
    };
    assert_eq!(
        rows.into_iter()
            .map(|row| row.file_hash.0[0])
            .collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6]
    );
    tokio::time::timeout(timeout, server_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn malformed_typed_replies_preserve_pending_request_and_session() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let file_hash = Ed2kHash([0x61; 16]);
    let stale_hash = Ed2kHash([0x62; 16]);
    let result_hash = Ed2kHash([0x63; 16]);
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();

        loop {
            let (opcode, _) = read_client_frame(&mut stream).await;
            if opcode == OP_SEARCHREQUEST {
                break;
            }
        }
        let mut first_page = 1u32.to_le_bytes().to_vec();
        first_page.extend_from_slice(&result_hash.0);
        first_page.extend_from_slice(&0u32.to_le_bytes());
        first_page.extend_from_slice(&4662u16.to_le_bytes());
        first_page.extend_from_slice(&0u32.to_le_bytes());
        first_page.push(1);
        stream
            .write_all(&encode_packet(OP_SEARCHRESULT, &first_page, false).unwrap())
            .await
            .unwrap();

        let (opcode, payload) = read_client_frame(&mut stream).await;
        assert_eq!(opcode, OP_QUERY_MORE_RESULT);
        assert!(payload.is_empty());

        let mut keyword_replies = encode_packet(OP_SEARCHRESULT, &[0x01], false).unwrap();
        keyword_replies.extend_from_slice(
            &encode_packet(OP_SEARCHRESULT, &0u32.to_le_bytes(), false).unwrap(),
        );
        stream.write_all(&keyword_replies).await.unwrap();

        loop {
            let (opcode, payload) = read_client_frame(&mut stream).await;
            if matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU) {
                assert_eq!(&payload[..16], &file_hash.0);
                break;
            }
        }
        stream
            .write_all(&encode_packet(OP_FOUNDSOURCES, &file_hash.0, false).unwrap())
            .await
            .unwrap();

        let mut stale_response = stale_hash.0.to_vec();
        stale_response.push(0);
        let mut valid_response = file_hash.0.to_vec();
        valid_response.push(0);
        valid_response.extend_from_slice(&[0xAA, 0xBB]);
        let mut replies = encode_packet(OP_FOUNDSOURCES, &file_hash.0, false).unwrap();
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &stale_response, false).unwrap());
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &valid_response, false).unwrap());
        stream.write_all(&replies).await.unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let shutdown = Arc::clone(&context.shutdown);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let cancel = CancellationToken::new();

    let requests = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if state.read().await.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background session should accept login");

        let (result_sink, mut observations) = tokio::sync::mpsc::channel(1);
        let keyword_results = search_keyword_via_background_session(
            &handle,
            "malformed result",
            Default::default(),
            Duration::from_secs(1),
            &cancel,
            Some(result_sink),
        )
        .await
        .expect("valid final page must complete the original keyword request");
        let Ed2kBackgroundKeywordSearchOutcome::Replied(keyword_results) = keyword_results else {
            panic!("valid final page must be a server reply");
        };
        assert_eq!(keyword_results.len(), 1);
        assert_eq!(keyword_results[0].file_hash, result_hash);
        let observed = observations.try_recv().unwrap();
        assert_eq!(observed.server_endpoint, endpoint);
        assert_eq!(observed.file.file_hash, result_hash);
        assert!(observations.try_recv().is_err());

        let results = search_source_via_background_session(
            &handle,
            file_hash,
            123,
            Duration::from_secs(1),
            &cancel,
        )
        .await
        .expect("valid matching reply must complete the original source request");
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        results
    };
    let (session_result, results) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), requests);

    assert_eq!(
        session_result.unwrap(),
        ServerSessionExit::IntentionalShutdown
    );
    assert!(results.is_empty());
    server_task.abort();
}

#[tokio::test]
async fn malformed_batch_reply_preserves_partial_results_and_pending_hashes() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let file_hash_a = Ed2kHash([0x71; 16]);
    let file_hash_b = Ed2kHash([0x72; 16]);
    let stale_hash = Ed2kHash([0x73; 16]);
    let large_hash = Ed2kHash([0x74; 16]);
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();

        let mut requested = HashSet::new();
        while requested.len() < 2 {
            let (opcode, payload) = read_client_frame(&mut stream).await;
            if matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU) {
                let hash = Ed2kHash(payload[..16].try_into().unwrap());
                assert_ne!(hash, large_hash);
                requested.insert(hash);
            }
        }
        assert_eq!(requested, HashSet::from([file_hash_a, file_hash_b]));

        let mut valid_a = file_hash_a.0.to_vec();
        valid_a.push(0);
        let mut stale = stale_hash.0.to_vec();
        stale.push(0);
        let mut valid_b = file_hash_b.0.to_vec();
        valid_b.push(0);
        valid_b.push(0xAA);
        let mut replies = encode_packet(OP_FOUNDSOURCES, &[0x01; 8], false).unwrap();
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &valid_a, false).unwrap());
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &file_hash_b.0, false).unwrap());
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &stale, false).unwrap());
        replies.extend_from_slice(&encode_packet(OP_FOUNDSOURCES, &valid_b, false).unwrap());
        stream.write_all(&replies).await.unwrap();
        std::future::pending::<()>().await;
    });
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let context = background_test_context(Arc::clone(&state), Duration::from_secs(1));
    let shutdown = Arc::clone(&context.shutdown);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let server = background_test_server(endpoint);
    let cancel = CancellationToken::new();

    let request = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if state.read().await.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background session should accept login");

        let mut capability_skipped = Vec::new();
        let results = search_source_batch_via_background_session(
            &handle,
            &[
                Ed2kServerSourceBatchTarget {
                    file_hash: file_hash_a,
                    file_size: 123,
                },
                Ed2kServerSourceBatchTarget {
                    file_hash: file_hash_b,
                    file_size: 456,
                },
                Ed2kServerSourceBatchTarget {
                    file_hash: large_hash,
                    file_size: crate::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX + 1,
                },
            ],
            Duration::from_secs(1),
            &cancel,
            &mut capability_skipped,
        )
        .await
        .expect("valid replies must complete the original batch");
        assert_eq!(capability_skipped, [large_hash]);
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        results
    };
    let (session_result, results) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), request);

    assert_eq!(
        session_result.unwrap(),
        ServerSessionExit::IntentionalShutdown
    );
    assert_eq!(results.len(), 2);
    let result_a = results.get(&file_hash_a).unwrap();
    let result_b = results.get(&file_hash_b).unwrap();
    assert!(result_a.sources.is_empty());
    assert!(result_b.sources.is_empty());
    assert_eq!(result_a.trace_id, result_b.trace_id);
    assert_eq!(result_a.server_endpoint, result_b.server_endpoint);
    server_task.abort();
}
