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

async fn test_late_page(cancel_first: bool, continuation: bool, late_more: Option<bool>) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let context = background_test_context(Arc::default(), BUDGET);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let first = search_keyword_via_background_session(
            &handle,
            "sample alpha",
            Default::default(),
            if cancel_first {
                BUDGET
            } else {
                Duration::from_millis(200)
            },
            &cancel,
            None,
        );
        let reply = async {
            assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
            if continuation {
                send_page(&mut stream, 1, true).await;
                assert_eq!(
                    next_command(&mut stream).await,
                    (OP_QUERY_MORE_RESULT, Vec::new())
                );
            }
            if cancel_first {
                cancel.cancel();
            }
        };
        let (first, ()) = tokio::join!(first, reply);
        if cancel_first {
            assert_eq!(
                first.unwrap(),
                Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
            );
        } else if continuation {
            let Ed2kBackgroundKeywordSearchOutcome::Replied(files) = first.unwrap() else {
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
            if let Some(more) = late_more {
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
                send_page(&mut stream, 2, more).await;
                assert_eq!(next_command(&mut stream).await.0, OP_SEARCHREQUEST);
                send_page(&mut stream, 3, false).await;
            }
        };
        let (result, ()) = tokio::join!(second, reply);
        if late_more.is_some() {
            let Ed2kBackgroundKeywordSearchOutcome::Replied(files) = result.unwrap() else {
                panic!("second query did not receive its own reply");
            };
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].file_hash, Ed2kHash([3; 16]));
            assert_eq!(
                observations.try_recv().unwrap().file.file_hash,
                Ed2kHash([3; 16])
            );
            context.session_cancel.cancel();
        } else {
            assert!(result.unwrap_err().is::<Ed2kBackgroundSearchInterrupted>());
            assert!(!context.state.read().await.connected);
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(observations.try_recv().is_err());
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
async fn late_page_cannot_complete_or_page_the_next_query() {
    for more in [true, false] {
        test_late_page(true, false, Some(more)).await;
        test_late_page(false, true, Some(more)).await;
    }
}

#[tokio::test]
async fn silent_search_rotates_only_when_another_query_needs_the_socket() {
    test_late_page(false, false, None).await;
}

async fn callback_during_search(
    handle: &Ed2kServerSearchHandle,
    context: &BackgroundTestContext,
    stream: &mut TcpStream,
) {
    let deadline = std::time::Instant::now() + Duration::from_millis(400);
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
