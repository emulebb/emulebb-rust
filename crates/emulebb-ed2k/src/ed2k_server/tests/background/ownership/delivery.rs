mod measurement;

use super::*;
use crate::ed2k_server::Ed2kServerSearchObservation;
use tokio::sync::mpsc;

const ROWS: u8 = 200;
const QUERY_BUDGET: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delivery {
    Fast,
    Slow,
    Expire,
    Cancel,
    Retire,
    Final,
}

async fn send_batch(stream: &mut TcpStream, rows: u8, more: bool) {
    let mut payload = u32::from(rows).to_le_bytes().to_vec();
    for marker in 1..=rows {
        let row = search_result_page_fixture(marker, false);
        payload.extend_from_slice(&row[4..row.len() - 1]);
    }
    payload.push(u8::from(more));
    stream
        .write_all(&encode_packet(OP_SEARCHRESULT, &payload, false).unwrap())
        .await
        .unwrap();
}

async fn expect_row(
    observations: &mut mpsc::Receiver<Ed2kServerSearchObservation>,
    endpoint: SocketAddr,
    marker: u8,
) -> Ed2kServerSearchObservation {
    let row = observations.recv().await.expect("accepted page lost a row");
    assert_eq!(row.server_endpoint, endpoint);
    assert_eq!(row.file.file_hash, Ed2kHash([marker; 16]));
    row
}

async fn wait_for_full_sink(observations: &mpsc::Receiver<Ed2kServerSearchObservation>) {
    while observations.is_empty() {
        assert!(
            !observations.is_closed(),
            "page ended before the queue filled"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(observations.len(), 1);
    assert_eq!(observations.capacity(), 0);
}

async fn expect_callback(
    handle: &Ed2kServerSearchHandle,
    stream: &mut TcpStream,
    generation: u64,
    client_id: u32,
    deadline: std::time::Instant,
) {
    let callback = request_callback_via_background_session(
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
        callback,
        Ed2kBackgroundCallbackDispatchOutcome::Sent { .. }
    ));
    assert_eq!(
        next_command(stream).await,
        (OP_CALLBACKREQUEST, client_id.to_le_bytes().to_vec())
    );
}

async fn exercise_socket_while_full(
    handle: &Ed2kServerSearchHandle,
    context: &BackgroundTestContext,
    stream: &mut TcpStream,
    started: TokioInstant,
) {
    // This unsolicited page must not stand in for a continuation that
    // has not yet been requested. The following identity proves it was read.
    send_page(stream, 240, false).await;
    let client_id = 0x1234;
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    let generation = context.state.read().await.session_generation;
    expect_callback(handle, stream, generation, client_id, deadline).await;
    assert!(std::time::Instant::now() < deadline);
    let callback_at = started.elapsed();

    // Resolve the publication negotiation with a real incoming packet. The
    // offer timer and the reader must both run before persistence resumes.
    stream
        .write_all(&encode_packet(OP_SERVERIDENT, &offer_files_v1_server_ident(), false).unwrap())
        .await
        .unwrap();
    let (opcode, payload) = tokio::time::timeout(Duration::from_secs(1), read_client_frame(stream))
        .await
        .expect("due publication stalled behind result delivery");
    assert_eq!(opcode, OP_OFFERFILES);
    assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 1);
    eprintln!(
        "held sink: callback at {callback_at:?}, publication at {:?}, query budget {QUERY_BUDGET:?}",
        started.elapsed()
    );
}

async fn expect_fresh_query(handle: &Ed2kServerSearchHandle, stream: &mut TcpStream) {
    expect_query(handle, stream, "fresh result", 250, None).await;
}

async fn expect_query(
    handle: &Ed2kServerSearchHandle,
    stream: &mut TcpStream,
    query: &str,
    marker: u8,
    sink: Option<mpsc::Sender<Ed2kServerSearchObservation>>,
) {
    let cancel = CancellationToken::new();
    let request = search_keyword_via_background_session(
        handle,
        query,
        Default::default(),
        BUDGET,
        &cancel,
        sink,
    );
    let reply = async {
        assert_eq!(
            next_command(stream).await,
            (OP_SEARCHREQUEST, encode_search_request(query).unwrap())
        );
        send_page(stream, marker, false).await;
    };
    let (outcome, ()) = tokio::time::timeout(BUDGET, async { tokio::join!(request, reply) })
        .await
        .expect("no stale reply is owed when More was never sent");
    let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = outcome.unwrap() else {
        panic!("expected a fresh query reply");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file_hash, Ed2kHash([marker; 16]));
}

async fn check_delivery(mode: Delivery) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = background_test_server(endpoint);
    let context = background_test_context(Arc::default(), BUDGET);
    if mode == Delivery::Slow {
        context
            .shared_catalog
            .write()
            .await
            .push(background_offer_file());
    }
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let client = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let capacity = if mode == Delivery::Fast {
            usize::from(ROWS)
        } else {
            1
        };
        let (output, mut observations) = mpsc::channel(capacity);
        let search = search_keyword_via_background_session(
            &handle,
            "delivery test",
            Default::default(),
            QUERY_BUDGET,
            &cancel,
            Some(output),
        );
        tokio::pin!(search);
        let start = TokioInstant::now();
        tokio::select! {
            result = &mut search => panic!("search ended before dispatch: {result:?}"),
            command = next_command(&mut stream) => assert_eq!(command.0, OP_SEARCHREQUEST),
        }
        send_batch(&mut stream, ROWS, mode != Delivery::Final).await;
        expect_row(&mut observations, endpoint, 1).await;
        if mode != Delivery::Fast {
            // Hold the first commit acknowledgement with row two queued.
            wait_for_full_sink(&observations).await;
        }
        match mode {
            Delivery::Slow => {
                exercise_socket_while_full(&handle, &context, &mut stream, start).await;
                assert_eq!(observations.len(), 1);
                assert!(
                    tokio::time::timeout(Duration::from_millis(75), next_command(&mut stream))
                        .await
                        .is_err()
                );
            }
            Delivery::Expire => {
                tokio::time::pause();
                tokio::time::advance(QUERY_BUDGET + Duration::from_millis(5)).await;
                tokio::task::yield_now().await;
                tokio::time::resume();
                let result = tokio::time::timeout(Duration::from_secs(1), &mut search)
                    .await
                    .expect("delivery held the original query deadline")
                    .unwrap();
                let Ed2kBackgroundKeywordSearchOutcome::ContinuationTimedOut(rows) = result else {
                    panic!("the accepted page must survive continuation expiry");
                };
                eprintln!(
                    "held sink: continuation expired at {:?}, budget {QUERY_BUDGET:?}",
                    start.elapsed()
                );
                assert_eq!(rows.len(), usize::from(ROWS));
                expect_fresh_query(&handle, &mut stream).await;
            }
            Delivery::Cancel => {
                cancel.cancel();
                assert_eq!(
                    search.as_mut().await.unwrap(),
                    Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
                );
                expect_fresh_query(&handle, &mut stream).await;
            }
            Delivery::Retire => {
                context.session_cancel.cancel();
                let error = tokio::time::timeout(Duration::from_secs(1), &mut search)
                    .await
                    .expect("retirement stalled behind a held sink")
                    .unwrap_err();
                assert!(error.is::<Ed2kBackgroundSearchInterrupted>());
            }
            Delivery::Final => {
                let result = tokio::time::timeout(Duration::from_secs(1), &mut search)
                    .await
                    .expect("the owner should release a complete reply")
                    .unwrap();
                let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = result else {
                    panic!("a complete page cannot time out while the consumer is busy");
                };
                assert_eq!(rows.len(), usize::from(ROWS));
            }
            Delivery::Fast => {}
        }
        for marker in 2..=ROWS {
            expect_row(&mut observations, endpoint, marker).await;
        }
        if matches!(mode, Delivery::Fast | Delivery::Slow) {
            assert_eq!(
                next_command(&mut stream).await,
                (OP_QUERY_MORE_RESULT, Vec::new())
            );
            send_page(&mut stream, 201, false).await;
            let Ed2kBackgroundKeywordSearchOutcome::Replied(rows) = search.as_mut().await.unwrap()
            else {
                panic!("expected both pages");
            };
            assert_eq!(rows.len(), 201);
            for (row, marker) in rows.iter().zip(1..=201_u8) {
                assert_eq!(row.file_hash, Ed2kHash([marker; 16]));
            }
            expect_row(&mut observations, endpoint, 201).await;
            eprintln!("{mode:?} delivered both pages in {:?}", start.elapsed());
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), observations.recv())
                .await
                .expect("page drain retained its sender after delivery")
                .is_none()
        );
        if matches!(mode, Delivery::Cancel | Delivery::Expire | Delivery::Final) {
            assert!(
                tokio::time::timeout(Duration::from_millis(75), next_command(&mut stream))
                    .await
                    .is_err(),
                "a completed drain sent an unowned continuation"
            );
        }
        context.session_cancel.cancel();
        stream
    };
    let (exit, _stream) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(run_test_server_session(&server, &context, &inbox), client)
    })
    .await
    .unwrap();
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
}

#[tokio::test]
async fn slow_sink_allows_callbacks_and_due_publication_before_draining_in_order() {
    check_delivery(Delivery::Slow).await;
}

#[tokio::test]
async fn fast_sink_preserves_both_pages_without_a_stall() {
    check_delivery(Delivery::Fast).await;
}

#[tokio::test]
async fn expired_delivery_keeps_rows_without_sending_or_owing_more() {
    check_delivery(Delivery::Expire).await;
}

#[tokio::test]
async fn cancelled_delivery_drains_once_without_stealing_the_next_query() {
    check_delivery(Delivery::Cancel).await;
}

#[tokio::test]
async fn session_retirement_releases_the_socket_before_the_consumer() {
    check_delivery(Delivery::Retire).await;
}

#[tokio::test]
async fn final_page_drains_after_the_terminal_search_response() {
    check_delivery(Delivery::Final).await;
}
