mod delivery;

use super::*;
use crate::ed2k_server::{
    Ed2kBackgroundCallbackDispatchOutcome, Ed2kBackgroundSearchInterrupted, Ed2kServerSearchHandle,
    request_callback_via_background_session,
};

const BUDGET: Duration = Duration::from_secs(5);

async fn login(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    read_login_request(&mut stream).await;
    stream
        .write_all(&encode_packet(OP_IDCHANGE, &0x40302010u32.to_le_bytes(), false).unwrap())
        .await
        .unwrap();
    stream
}

async fn next_command(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    loop {
        let frame = read_client_frame(stream).await;
        if !matches!(frame.0, OP_OFFERFILES | OP_GETSERVERLIST) {
            return frame;
        }
    }
}

async fn send_page(stream: &mut TcpStream, hash: u8, more: bool) {
    stream
        .write_all(
            &encode_packet(
                OP_SEARCHRESULT,
                &search_result_page_fixture(hash, more),
                false,
            )
            .unwrap(),
        )
        .await
        .unwrap();
}

#[derive(Clone, Copy)]
enum LatePage {
    Row { more: bool },
    Empty,
}

async fn test_late_page(cancel_first: bool, continuation: bool, late: Option<LatePage>) {
    // Advance most of the original on-wire budget before page one.
    // A fresh deadline for page two would exceed the outer test budget.
    const WINDOW: Duration = Duration::from_secs(30);
    let expire_continuation = continuation && !cancel_first;
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let context = background_test_context(Arc::default(), BUDGET);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let (first_sink, mut first_observations) = tokio::sync::mpsc::channel(2);
        let first = search_keyword_via_background_session(
            &handle,
            "sample alpha",
            Default::default(),
            if cancel_first {
                BUDGET
            } else if expire_continuation {
                WINDOW
            } else {
                Duration::from_millis(200)
            },
            &cancel,
            Some(first_sink),
        );
        let reply = async {
            assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
            if continuation {
                if expire_continuation {
                    tokio::time::pause();
                    tokio::time::advance(WINDOW - Duration::from_secs(1)).await;
                    tokio::time::resume();
                }
                send_page(&mut stream, 1, true).await;
                assert_eq!(
                    next_command(&mut stream).await,
                    (OP_QUERY_MORE_RESULT, Vec::new())
                );
                if expire_continuation {
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(1)).await;
                    tokio::time::resume();
                }
            }
            if cancel_first {
                cancel.cancel();
            }
        };
        let (first, ()) = tokio::join!(first, reply);
        if continuation {
            let first_row = first_observations.try_recv().unwrap();
            assert_eq!(first_row.file.file_hash, Ed2kHash([1; 16]));
        }
        assert!(first_observations.try_recv().is_err());
        if cancel_first {
            assert_eq!(
                first.unwrap(),
                Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
            );
        } else if continuation {
            let Ed2kBackgroundKeywordSearchOutcome::ContinuationTimedOut(files) = first.unwrap()
            else {
                panic!("timeout discarded completed pages");
            };
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].file_hash, Ed2kHash([1; 16]));
        } else {
            assert_eq!(first.unwrap(), Ed2kBackgroundKeywordSearchOutcome::TimedOut);
        }
        assert!(context.state.read().await.connected);

        let (sink, mut observations) = tokio::sync::mpsc::channel(4);
        let second_cancel = CancellationToken::new();
        let second = search_keyword_via_background_session(
            &handle,
            "sample beta",
            Default::default(),
            BUDGET,
            &second_cancel,
            Some(sink),
        );
        let reply = async {
            if let Some(page) = late {
                // Neither a status packet nor malformed data consumes A's page.
                stream
                    .write_all(&encode_packet(OP_SEARCHRESULT, &[1], false).unwrap())
                    .await
                    .unwrap();
                stream
                    .write_all(&encode_packet(OP_SERVERSTATUS, &[0; 8], false).unwrap())
                    .await
                    .unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), stream.read_u8())
                        .await
                        .is_err()
                );
                let paged = matches!(page, LatePage::Empty);
                let answered_at = TokioInstant::now();
                match page {
                    LatePage::Row { more } => send_page(&mut stream, 2, more).await,
                    LatePage::Empty => {
                        let empty = empty_search_result_page(false);
                        stream
                            .write_all(&encode_packet(OP_SEARCHRESULT, &empty, false).unwrap())
                            .await
                            .unwrap();
                    }
                }
                assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
                assert!(
                    answered_at.elapsed() >= Duration::from_secs(1),
                    "the drained reply must also pace the next search"
                );
                send_page(&mut stream, 3, paged).await;
                if paged {
                    assert_eq!(
                        next_command(&mut stream).await,
                        (OP_QUERY_MORE_RESULT, Vec::new())
                    );
                    if continuation {
                        let empty = empty_search_result_page(false);
                        stream
                            .write_all(&encode_packet(OP_SEARCHRESULT, &empty, false).unwrap())
                            .await
                            .unwrap();
                    } else {
                        send_page(&mut stream, 4, false).await;
                    }
                }
            }
        };
        let (result, ()) = tokio::join!(second, reply);
        if let Some(page) = late {
            let Ed2kBackgroundKeywordSearchOutcome::Replied(files) = result.unwrap() else {
                panic!("second query did not receive its own reply");
            };
            let expected: &[u8] = match page {
                LatePage::Empty if !continuation => &[3, 4],
                _ => &[3],
            };
            assert_eq!(files.len(), expected.len());
            for (file, &marker) in files.iter().zip(expected) {
                let hash = Ed2kHash([marker; 16]);
                assert_eq!(file.file_hash, hash);
                assert_eq!(observations.try_recv().unwrap().file.file_hash, hash);
            }
            context.session_cancel.cancel();
        } else {
            assert!(result.unwrap_err().is::<Ed2kBackgroundSearchInterrupted>());
            assert!(!context.state.read().await.connected);
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(observations.try_recv().is_err());
        stream
    };
    let budget = if expire_continuation {
        WINDOW + BUDGET
    } else {
        BUDGET
    };
    let (exit, _stream) = tokio::time::timeout(budget, async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), client)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}

#[tokio::test]
async fn late_page_cannot_complete_or_page_the_next_query() {
    for more in [true, false] {
        test_late_page(true, false, Some(LatePage::Row { more })).await;
    }
}

// Each advance needs a fresh Tokio clock. The next real TCP login would
// otherwise start with a std::time deadline already behind that clock.
#[tokio::test]
async fn late_final_continuation_cannot_complete_the_next_query() {
    test_late_page(false, true, Some(LatePage::Row { more: false })).await;
}

#[tokio::test]
async fn late_nonfinal_continuation_cannot_page_the_next_query() {
    test_late_page(false, true, Some(LatePage::Row { more: true })).await;
}

#[tokio::test]
async fn expired_or_cancelled_continuation_is_distinct_from_an_empty_final_page() {
    test_late_page(true, true, Some(LatePage::Empty)).await;
    test_late_page(false, true, Some(LatePage::Empty)).await;
}

#[tokio::test]
async fn stale_empty_first_reply_preserves_paging_for_the_next_query() {
    for cancel_first in [true, false] {
        test_late_page(cancel_first, false, Some(LatePage::Empty)).await;
    }
}

#[tokio::test]
async fn silent_search_rotates_only_when_another_query_needs_the_socket() {
    test_late_page(false, false, None).await;
}

#[tokio::test]
async fn final_reply_paces_sinkless_searches_without_blocking_callbacks_or_cancellation() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let context = background_test_context(Arc::default(), BUDGET);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let active = CancellationToken::new();
        let search = |query, token| {
            search_keyword_via_background_session(
                &handle,
                query,
                Default::default(),
                BUDGET,
                token,
                None,
            )
        };
        let reply = async {
            assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
            let answered_at = TokioInstant::now();
            send_page(&mut stream, 1, false).await;
            answered_at
        };
        let (first, answered_at) = tokio::join!(search("sample alpha", &active), reply);
        assert!(matches!(
            first.unwrap(),
            Ed2kBackgroundKeywordSearchOutcome::Replied(rows) if rows.len() == 1
        ));

        // Freeze only the command exchange. Resume before awaiting real socket reads.
        tokio::time::pause();
        let stop = async {
            tokio::task::yield_now().await;
            let deadline = std::time::Instant::now() + BUDGET;
            let id = tokio::time::timeout(
                Duration::from_millis(500),
                send_callback(&handle, &context, &stream, deadline),
            )
            .await
            .expect("a held search blocked a callback");
            cancel.cancel();
            id
        };
        let (stopped, id) = tokio::join!(biased; search("cancelled", &cancel), stop);
        tokio::time::resume();
        assert_eq!(
            stopped.unwrap(),
            Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
        );
        assert_eq!(
            next_command(&mut stream).await,
            (OP_CALLBACKREQUEST, id.to_le_bytes().to_vec())
        );

        let query = "sample beta";
        let reply = async {
            assert_eq!(
                next_command(&mut stream).await,
                (OP_SEARCHREQUEST, encode_search_request(query).unwrap())
            );
            assert!(answered_at.elapsed() >= Duration::from_secs(1));
            send_page(&mut stream, 2, false).await;
        };
        let (result, ()) = tokio::join!(search(query, &active), reply);
        let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = result.unwrap() else {
            panic!("fresh query did not receive its own reply");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].file_hash, Ed2kHash([2; 16]));
        context.session_cancel.cancel();
        stream
    };
    let (exit, _stream) = tokio::time::timeout(BUDGET, async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), client)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}

async fn send_callback(
    handle: &Ed2kServerSearchHandle,
    context: &BackgroundTestContext,
    stream: &TcpStream,
    deadline: std::time::Instant,
) -> u32 {
    let generation = context.state.read().await.session_generation;
    let client_id = 0x1234;
    let result = request_callback_via_background_session(
        handle,
        stream.local_addr().unwrap(),
        generation,
        client_id,
        deadline,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Ed2kBackgroundCallbackDispatchOutcome::Sent { .. }
    ));
    client_id
}

async fn callback_during_search(
    handle: &Ed2kServerSearchHandle,
    context: &BackgroundTestContext,
    stream: &mut TcpStream,
) {
    let deadline = std::time::Instant::now() + Duration::from_millis(400);
    let client_id = send_callback(handle, context, stream, deadline).await;
    assert_eq!(
        next_command(stream).await,
        (OP_CALLBACKREQUEST, client_id.to_le_bytes().to_vec())
    );
    tokio::time::sleep_until(deadline.into()).await;
}

async fn send_sources(stream: &mut TcpStream, hash: Ed2kHash) {
    let mut payload = hash.0.to_vec();
    payload.push(0);
    stream
        .write_all(&encode_packet(OP_FOUNDSOURCES, &payload, false).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn callbacks_pass_pending_keyword_and_partial_source_batch_without_stealing_replies() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let context = background_test_context(Arc::default(), BUDGET);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let keyword = search_keyword_via_background_session(
            &handle,
            "sample gamma",
            Default::default(),
            BUDGET,
            &cancel,
            None,
        );
        let reply = async {
            assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
            callback_during_search(&handle, &context, &mut stream).await;
            send_page(&mut stream, 1, false).await;
        };
        let (result, ()) = tokio::join!(keyword, reply);
        let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = result.unwrap() else {
            panic!("keyword search timed out");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].file_hash, Ed2kHash([1; 16]));

        let targets = [4, 5].map(|byte| Ed2kServerSourceBatchTarget {
            file_hash: Ed2kHash([byte; 16]),
            file_size: 42,
        });
        let mut skipped = Vec::new();
        let sources = search_source_batch_via_background_session(
            &handle,
            &targets,
            BUDGET,
            &cancel,
            &mut skipped,
        );
        let reply = async {
            for target in &targets {
                let (opcode, payload) = next_command(&mut stream).await;
                assert!(matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU));
                assert_eq!(&payload[..16], &target.file_hash.0);
            }
            send_sources(&mut stream, targets[0].file_hash).await;
            callback_during_search(&handle, &context, &mut stream).await;
            send_sources(&mut stream, targets[1].file_hash).await;
        };
        let (result, ()) = tokio::join!(sources, reply);
        let rows = result.unwrap();
        assert!(skipped.is_empty());
        assert_eq!(rows.len(), 2);
        for target in targets {
            assert!(rows.contains_key(&target.file_hash));
        }
        context.session_cancel.cancel();
        stream
    };
    let (exit, _stream) = tokio::time::timeout(BUDGET, async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), client)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}

fn source_targets() -> [Ed2kServerSourceBatchTarget; 2] {
    [6, 7].map(|byte| Ed2kServerSourceBatchTarget {
        file_hash: Ed2kHash([byte; 16]),
        file_size: 42,
    })
}

#[tokio::test]
async fn interrupted_source_batch_preserves_validated_replies_without_releasing_attempted_hashes() {
    for transport_error in [false, true] {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let server = background_test_server(listener.local_addr().unwrap());
        let context = background_test_context(Arc::default(), BUDGET);
        let (handle, inbox) = new_ed2k_server_search_channel(1);
        let inbox = Arc::new(Mutex::new(inbox));
        let client = async {
            let mut stream = login(&listener).await;
            let cancel = CancellationToken::new();
            let targets = source_targets();
            let mut unsent = Vec::new();
            let sources = search_source_batch_via_background_session(
                &handle,
                &targets,
                BUDGET,
                &cancel,
                &mut unsent,
            );
            let reply = async {
                for target in targets {
                    let (opcode, body) = next_command(&mut stream).await;
                    assert!(matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU));
                    assert_eq!(&body[..16], &target.file_hash.0);
                }
                let mut payload = targets[0].file_hash.0.to_vec();
                payload.extend_from_slice(&[1, 192, 0, 2, 42]);
                payload.extend_from_slice(&4662u16.to_le_bytes());
                let mut wire = encode_packet(OP_FOUNDSOURCES, &payload, false).unwrap();
                if transport_error {
                    wire.extend_from_slice(&[0x01, 1, 0, 0, 0, 0x42]);
                }
                stream.write_all(&wire).await.unwrap();
                stream.shutdown().await.unwrap();
            };
            let (outcome, ()) = tokio::join!(sources, reply);
            assert!(unsent.is_empty());
            let rows = outcome.unwrap();
            assert_eq!(rows.len(), 1);
            let result = &rows[&targets[0].file_hash];
            assert_eq!(result.server_endpoint, server.base_endpoint());
            assert_eq!(result.sources.len(), 1);
            assert_eq!(result.sources[0].tcp_port, 4662);
            assert_eq!(
                result.sources[0].source_server,
                Some(server.base_endpoint())
            );
        };
        let (exit, ()) = tokio::time::timeout(BUDGET, async {
            tokio::join!(run_test_server_session(&server, &context, &inbox), client)
        })
        .await
        .unwrap();
        assert!(exit.is_err());
    }
}

#[tokio::test]
async fn source_batch_releases_only_hashes_with_no_possible_write() {
    for started in 0..=2 {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let targets = source_targets();
        let cancel = CancellationToken::new();
        let mut unsent = Vec::new();
        let sources = search_source_batch_via_background_session(
            &handle,
            &targets,
            BUDGET,
            &cancel,
            &mut unsent,
        );
        let writer = async move {
            if started > 0 {
                let BackgroundServerSearchRequest::SourceBatch { progress, .. } =
                    inbox.receiver.recv().await.unwrap()
                else {
                    panic!("expected source batch");
                };
                for target in &targets[..started] {
                    progress
                        .try_send(SourceBatchProgress::Writing(target.file_hash))
                        .unwrap();
                }
                // Drop the responder during a possible write.
            }
            drop(inbox);
        };
        let ((), outcome) = tokio::join!(biased; writer, sources);
        assert!(outcome.unwrap_err().is::<Ed2kBackgroundSearchInterrupted>());
        assert_eq!(unsent, targets.map(|target| target.file_hash)[started..]);
    }
}

#[tokio::test]
async fn cancellation_revokes_a_queued_source_batch_before_releasing_its_reservations() {
    let (handle, mut inbox) = new_ed2k_server_search_channel(1);
    let targets = source_targets();
    let mut unsent = Vec::new();
    let cancel = CancellationToken::new();
    let sources =
        search_source_batch_via_background_session(&handle, &targets, BUDGET, &cancel, &mut unsent);
    let writer = async {
        let request = inbox.receiver.recv().await.unwrap();
        cancel.cancel();
        request
    };
    let (outcome, request) = tokio::join!(sources, writer);
    assert!(outcome.unwrap().is_empty());
    assert_eq!(unsent, targets.map(|target| target.file_hash));
    let BackgroundServerSearchRequest::SourceBatch { progress, .. } = request else {
        panic!("expected source batch");
    };
    assert!(
        progress
            .try_send(SourceBatchProgress::Writing(targets[0].file_hash))
            .is_err()
    );
}

async fn status_socket_during_tcp_search(keyword: bool) {
    let (listener, status) = bind_status_poll_test_server().await;
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), BUDGET);
    context.session.udp_status_interval = Duration::from_millis(100);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let hash = Ed2kHash([0x73; 16]);
        let search = async {
            if keyword {
                let outcome = search_keyword_via_background_session(
                    &handle,
                    "sample gamma",
                    Default::default(),
                    BUDGET,
                    &cancel,
                    None,
                )
                .await
                .unwrap();
                let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = outcome else {
                    panic!("TCP keyword request timed out");
                };
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].file_hash, Ed2kHash([1; 16]));
            } else {
                let rows = search_source_via_background_session(&handle, hash, 42, BUDGET, &cancel)
                    .await
                    .unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].file_hash, hash);
                assert_eq!(rows[0].source_server, Some(server.base_endpoint()));
                assert_eq!(
                    rows[0].tcp_port, 4662,
                    "the TCP responder owns this request"
                );
            }
        };
        let reply = async {
            let (opcode, body) = next_command(&mut stream).await;
            if keyword {
                assert_eq!(opcode, OP_SEARCHREQUEST);
            } else {
                assert!(matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU));
                assert_eq!(&body[..16], &hash.0);
            }
            let mut request = [0; 64];
            let (len, target) = status.recv_from(&mut request).await.unwrap();
            assert_eq!(len, 6);
            assert_eq!(
                &request[..2],
                &[OP_EDONKEYPROT, crate::ed2k_server::OP_GLOBSERVSTATREQ]
            );
            let challenge = u32::from_le_bytes(request[2..6].try_into().unwrap());
            let sources = |port: u16| {
                let mut payload = hash.0.to_vec();
                payload.extend_from_slice(&[1, 192, 0, 2, 42]);
                payload.extend_from_slice(&port.to_le_bytes());
                payload
            };
            let mut foreign = vec![OP_EDONKEYPROT];
            if keyword {
                foreign.push(OP_GLOBSEARCHRES);
                let page = search_result_page_fixture(42, false);
                foreign.extend_from_slice(&page[4..page.len() - 1]);
            } else {
                foreign.push(OP_GLOBFOUNDSOURCES);
                foreign.extend_from_slice(&sources(4777));
            }
            // A malformed reply, then a valid one from the exact expected
            // server and UDP port. A matched status is the receive barrier.
            status.send_to(&foreign[..5], target).await.unwrap();
            status.send_to(&foreign, target).await.unwrap();
            let mut ack = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
            ack.extend_from_slice(&server_status_payload(challenge, 42, 20, Some(0)));
            status.send_to(&ack, target).await.unwrap();
            while state.read().await.server_users != Some(42) {
                tokio::task::yield_now().await;
            }
            if keyword {
                send_page(&mut stream, 1, false).await;
            } else {
                let packet = encode_packet(OP_FOUNDSOURCES, &sources(4662), false).unwrap();
                stream.write_all(&packet).await.unwrap();
            }
        };
        tokio::join!(search, reply);
        context.session_cancel.cancel();
        stream
    };
    let (exit, _stream) = tokio::time::timeout(BUDGET, async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), client)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}

#[tokio::test]
async fn status_socket_cannot_complete_tcp_source_search_for_the_same_hash() {
    status_socket_during_tcp_search(false).await;
}

#[tokio::test]
async fn status_socket_cannot_complete_tcp_keyword_search() {
    status_socket_during_tcp_search(true).await;
}
#[tokio::test]
async fn status_socket_keeps_the_live_state_and_event_together_during_a_read() {
    let (listener, udp) = bind_status_poll_test_server().await;
    let server = background_test_server(listener.local_addr().unwrap());
    let state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let mut context = background_test_context(Arc::clone(&state), BUDGET);
    let (events, mut changes) = ed2k_server_list_event_channel();
    context.session.server_list_events = Some(events);
    context.session.udp_status_interval = Duration::from_millis(100);
    let (_handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let reply = async {
        let stream = login(&listener).await;
        let mut probe = [0; 64];
        let (len, target) = udp.recv_from(&mut probe).await.unwrap();
        assert_eq!(len, 6);
        assert_eq!(
            &probe[..2],
            &[OP_EDONKEYPROT, crate::ed2k_server::OP_GLOBSERVSTATREQ]
        );
        let challenge = u32::from_le_bytes(probe[2..6].try_into().unwrap());
        let mut ack = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
        ack.extend_from_slice(&server_status_payload(challenge, 42, 20, Some(0)));

        let snapshot = state.read().await;
        let status = async {
            while let Some(change) = changes.recv().await {
                if let Ed2kServerListEvent::StatusUpdated {
                    users,
                    udp_evidence: Some(_),
                    ..
                } = change
                {
                    return users;
                }
            }
            panic!("status sender closed");
        };
        tokio::pin!(status);
        udp.send_to(&ack, target).await.unwrap();
        tokio::time::timeout(Duration::from_millis(150), &mut status)
            .await
            .expect_err("a read cannot make the live update silently disappear");
        drop(snapshot);
        assert_eq!(status.await, 42);
        assert_eq!(state.read().await.server_users, Some(42));
        context.session_cancel.cancel();
        stream
    };
    let (exit, _stream) = tokio::time::timeout(BUDGET, async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), reply)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}
