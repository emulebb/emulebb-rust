use super::*;
use std::time::Instant;

const CALLBACKS: usize = 40;

struct Measurement {
    generation: u64,
    peak_row_bytes: usize,
    producer_bytes: usize,
    callback_p95: Duration,
    callback_max: Duration,
    publish_interval: Duration,
    publish_late: Duration,
}

async fn expect_offer(stream: &mut TcpStream, expected: usize) -> Instant {
    let (op, payload) = read_client_frame(stream).await;
    let received = Instant::now();
    assert_eq!(op, OP_OFFERFILES);
    assert_eq!(
        u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize,
        expected
    );
    received
}

async fn measure_controls(
    handle: &Ed2kServerSearchHandle,
    context: &BackgroundTestContext,
    stream: &mut TcpStream,
    rows: u8,
    observations: &mpsc::Receiver<Ed2kServerSearchObservation>,
) -> Measurement {
    let queued = observations.len();
    let generation = context.state.read().await.session_generation;

    // The untagged fixture has no string allocations. The reply owns
    // every row. IntoIter retains the full suffix allocation even after
    // moving rows to the queue and the blocked send. The lane waiter owns
    // no results. Count the consumer's held observation separately.
    // This models retained row slots at saturation and excludes spare
    // capacity, task/channel overhead, allocator metadata and transport.
    let row_bytes = size_of::<Ed2kSearchFile>();
    let observation_bytes = size_of::<Ed2kServerSearchObservation>();
    let reply_bytes = usize::from(rows) * row_bytes;
    let producer_bytes = (usize::from(rows) - queued) * row_bytes + observation_bytes;
    let peak_row_bytes = reply_bytes + producer_bytes + (queued + 1) * observation_bytes;

    // Force a paced second packet. The first offer alone only measures
    // negotiation latency, with no known timer deadline at the peer.
    let ident = offer_files_v1_server_ident();
    let OfferFilesCapabilityAdvertisement::Supported(policy) = decode_server_ident_details(&ident)
        .unwrap()
        .offer_files_capability
    else {
        panic!("expected the test server to negotiate offer pacing");
    };
    let batch = policy.packet_max();
    {
        let mut catalog = context.shared_catalog.write().await;
        for index in 1..=batch + 1 {
            catalog.push(Ed2kSharedEntry {
                file_hash: format!("{index:032x}"),
                ..background_offer_file()
            });
        }
    }
    stream
        .write_all(&encode_packet(OP_SERVERIDENT, &ident, false).unwrap())
        .await
        .unwrap();
    let first = expect_offer(stream, batch).await;
    assert_eq!(
        context.state.read().await.offer_files_mode.as_deref(),
        Some("negotiatedV1")
    );
    let second = expect_offer(stream, 1).await;
    // Peer-observed lateness includes transport and scheduling skew.
    let publish_interval = policy.next_batch_delay(batch);
    let publish_late = second.saturating_duration_since(first + publish_interval);

    // Measure from submission to the actual frame, including any offer
    // settlement delay. A distinct LowID must reach the wire each time.
    let mut samples = [Duration::ZERO; CALLBACKS];
    for (id, sample) in (0x1234_u32..).zip(&mut samples) {
        let start = Instant::now();
        expect_callback(handle, stream, generation, id, start + BUDGET).await;
        *sample = start.elapsed();
    }
    samples.sort_unstable();
    Measurement {
        generation,
        peak_row_bytes,
        producer_bytes,
        callback_p95: samples[(95 * CALLBACKS).div_ceil(100) - 1],
        callback_max: samples[CALLBACKS - 1],
        publish_interval,
        publish_late,
    }
}

async fn measure_held_page(rows: u8, cancel_first: bool) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = background_test_server(endpoint);
    let context = background_test_context(Arc::default(), BUDGET);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let (sink, mut observations) = mpsc::channel(1);

    let (waiting_sink, mut waiting_rows) = mpsc::channel(1);
    let waiter_cancel = CancellationToken::new();
    let waiting = search_keyword_via_background_session(
        &handle,
        "waiting query",
        Default::default(),
        BUDGET,
        &waiter_cancel,
        Some(waiting_sink),
    );
    tokio::pin!(waiting);
    let original = async {
        let mut stream = login(&listener).await;
        let cancel = CancellationToken::new();
        let search = search_keyword_via_background_session(
            &handle,
            "held query",
            Default::default(),
            Duration::from_secs(30),
            &cancel,
            Some(sink),
        );
        tokio::pin!(search);
        tokio::select! {
            result = &mut search => panic!("search ended before dispatch: {result:?}"),
            command = next_command(&mut stream) => assert_eq!(command.0, OP_SEARCHREQUEST),
        }
        send_batch(&mut stream, rows, true).await;
        let held = expect_row(&mut observations, endpoint, 1).await;
        wait_for_full_sink(&observations).await;
        // Poll the competing producer on this generation. It must wait for
        // the observation lane without acquiring another result page.
        let measurement = tokio::select! {
            biased;
            result = &mut waiting => panic!("waiter bypassed the held page: {result:?}"),
            result = &mut search => panic!("held query ended early: {result:?}"),
            samples = measure_controls(&handle, &context, &mut stream, rows, &observations) => samples,
        };
        assert_eq!(observations.len(), 1);
        let stop = Instant::now();
        let outcome = if cancel_first {
            cancel.cancel();
            assert_eq!(
                search.await.unwrap(),
                Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())
            );
            "cancelled"
        } else {
            context.session_cancel.cancel();
            assert!(
                search
                    .await
                    .unwrap_err()
                    .is::<Ed2kBackgroundSearchInterrupted>()
            );
            "interrupted"
        };
        let stop_delay = stop.elapsed();
        if cancel_first {
            expect_fresh_query(&handle, &mut stream).await;
            context.session_cancel.cancel();
        }
        (stream, held, measurement, outcome, stop_delay)
    };
    let (exit, (mut old, held, measurement, outcome, stop_delay)) =
        tokio::join!(run_test_server_session(&server, &context, &inbox), original);
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
    assert_eq!(
        old.read(&mut [0]).await.unwrap(),
        0,
        "unexpected command at retirement"
    );
    inbox.lock().await.retire().await;
    inbox.lock().await.reopen();
    assert!(
        waiting
            .await
            .unwrap_err()
            .is::<Ed2kBackgroundSearchInterrupted>()
    );
    assert!(waiting_rows.recv().await.is_none());

    let replacement = background_test_context(Arc::clone(&context.state), BUDGET);
    let successor = async {
        let mut stream = login(&listener).await;
        // A query without a sink can still use the new socket while the
        // previous generation owns the single observation lane.
        expect_fresh_query(&handle, &mut stream).await;
        assert_ne!(
            replacement.state.read().await.session_generation,
            measurement.generation
        );
        assert_eq!(observations.len(), 1);
        drop(held);
        for marker in 2..=rows {
            expect_row(&mut observations, endpoint, marker).await;
        }
        assert!(observations.recv().await.is_none());

        // Reacquire the lane after the drain. An old More before or after
        // this request fails the frame or EOF check.
        let (sink, mut fresh_rows) = mpsc::channel(1);
        expect_query(&handle, &mut stream, "replacement query", 251, Some(sink)).await;
        expect_row(&mut fresh_rows, endpoint, 251).await;
        assert!(fresh_rows.recv().await.is_none());
        replacement.session_cancel.cancel();
        stream
    };
    let (exit, mut stream) = tokio::join!(
        run_test_server_session(&server, &replacement, &inbox),
        successor
    );
    assert_eq!(exit.unwrap(), ServerSessionExit::ContinueOrder);
    assert_eq!(
        stream.read(&mut [0]).await.unwrap(),
        0,
        "stale command on replacement"
    );

    eprintln!(
        "search_sink rows={rows} capacity=1 modeled_peak_row_bytes={} producer_bytes={} \
         callbacks={CALLBACKS} callback_p95_ns={} callback_max_ns={} publish_interval_ns={} \
         peer_publish_late_ns={} outcome={outcome} stop_ns={} waiter=interrupted drained={rows} replacement=ok",
        measurement.peak_row_bytes,
        measurement.producer_bytes,
        measurement.callback_p95.as_nanos(),
        measurement.callback_max.as_nanos(),
        measurement.publish_interval.as_nanos(),
        measurement.publish_late.as_nanos(),
        stop_delay.as_nanos()
    );
}

#[tokio::test]
#[ignore = "loopback measurements under sustained search observation backpressure"]
async fn measure_search_delivery_across_session_replacement() {
    // Four rows fill the consumer, queue, pending send and remaining suffix.
    for rows in [4, ROWS] {
        for cancel_first in [true, false] {
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(45),
                    measure_held_page(rows, cancel_first)
                )
                .await
                .is_ok(),
                "held search or replacement stalled for rows={rows} cancel_first={cancel_first}"
            );
        }
    }
}
