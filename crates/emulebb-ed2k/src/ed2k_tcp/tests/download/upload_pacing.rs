//! Exercise the socket owner in both directions, with actual bandwidth
//! reservations, frame boundaries, transfer accounting and slot promotion.
use super::*;
use crate::{
    ed2k_tcp::listener::session::upload_peer_identity_from_socket,
    ed2k_transfer::Ed2kUploadSessionStatus,
};
use std::time::Instant;

const PEER: [u8; 16] = [0x42; 16];

#[derive(Debug, Clone, Copy)]
enum Direction {
    Accepted,
    Outbound,
    QueuedOutbound,
}

#[tokio::test]
async fn queued_download_keeps_pumping_across_the_idle_timeout() {
    paced_case(Direction::QueuedOutbound, false).await;
}

#[tokio::test]
async fn accepted_cancel_releases_paced_upload_while_download_continues() {
    paced_case(Direction::Accepted, true).await;
}

#[tokio::test]
async fn outbound_cancel_releases_paced_upload_while_download_continues() {
    paced_case(Direction::Outbound, true).await;
}

#[tokio::test]
async fn accepted_paced_upload_delivers_all_three_blocks_during_download() {
    paced_case(Direction::Accepted, false).await;
}

#[tokio::test]
async fn outbound_paced_upload_delivers_all_three_blocks_during_download() {
    paced_case(Direction::Outbound, false).await;
}

#[tokio::test]
async fn stock_deep_request_window_keeps_all_nine_batches() {
    paced_window(Direction::Accepted, false, RequestWindow::Stock).await;
}

#[tokio::test]
async fn amule_deep_request_window_keeps_single_range_refills() {
    paced_window(Direction::Outbound, false, RequestWindow::Amule).await;
}

#[tokio::test]
async fn cancelling_a_deep_request_window_releases_the_slot() {
    paced_window(Direction::Accepted, true, RequestWindow::Amule).await;
}

#[derive(Clone, Copy)]
enum RequestWindow {
    ThreeBlocks,
    Stock,
    Amule,
}

async fn paced_case(direction: Direction, cancel: bool) {
    paced_window(direction, cancel, RequestWindow::ThreeBlocks).await;
}

async fn paced_window(direction: Direction, cancel: bool, window: RequestWindow) {
    tokio::time::timeout(
        Duration::from_secs(30),
        exercise_pacing(direction, cancel, window),
    )
    .await
    .expect("paced upload or reverse download stalled");
}

async fn connect(
    fixture: &mut ListenerTestRuntime,
    direction: Direction,
    token: emulebb_metadata::JobToken,
    hash: Ed2kHash,
    size: u64,
) -> (TcpStream, tokio::task::JoinHandle<()>) {
    let runtime = Arc::clone(&fixture.transfer_runtime);
    let (mut stream, mut hello, owner) = match direction {
        Direction::Accepted => {
            let server_ip = Ipv4Addr::new(203, 0, 113, 27);
            let ticket = Ed2kCallbackTicketRequest::server(
                SocketAddr::from((server_ip, 4661)),
                0x4321,
                Some(PEER),
                46671,
                Ed2kCallbackDownload {
                    preparation_id: None,
                    job_token: token,
                    file_hash: hash,
                    display_name: "local.bin".into(),
                    file_size: size,
                    source: Ed2kSourceHint {
                        ip: test_bind_ip().to_string(),
                        tcp_port: 46671,
                        user_hash: Some(hex::encode(PEER)),
                        connect_options: Some(emule_connect_options(false)),
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                },
                Duration::from_secs(30),
            )
            .unwrap();
            let Ed2kCallbackReservation::Dispatch(permit) =
                runtime.reserve_callback_ticket(ticket).await.unwrap()
            else {
                panic!("expected pending callback");
            };
            assert_eq!(
                runtime.mark_callback_ticket_dispatched(permit).await,
                Ed2kCallbackDispatchOutcome::Armed
            );
            let owner = fixture.spawn_listener_connections(1);
            let stream = TcpStream::connect(fixture.peer_addr).await.unwrap();
            let hello = encode_hello_request(&Ed2kHelloIdentity {
                user_hash: PEER,
                client_id: 0x4321,
                tcp_port: 46671,
                server_ip: u32::from_le_bytes(server_ip.octets()),
                server_port: 4661,
                ..peer_hello_identity()
            });
            (stream, hello, owner)
        }
        Direction::Outbound | Direction::QueuedOutbound => {
            let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let source = test_download_source(hash, addr.port());
            let secure = Arc::clone(&fixture.secure_ident);
            let owner = tokio::spawn(async move {
                let result = download_file_from_peer(Ed2kPeerDownloadOptions {
                    job_token: token,
                    bind_ip: test_bind_ip(),
                    egress_route: crate::networking::EgressRoute::StrictInterface,
                    peer: &source,
                    hello_identity: listener_hello_identity(),
                    hello_udp_reachability: None,
                    secure_ident: &secure,
                    transfer_runtime: &runtime,
                    display_name: "local.bin".into(),
                    file_size: size,
                    current_source_count: 0,
                    timeout: if matches!(direction, Direction::QueuedOutbound) {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_secs(15)
                    },
                    upload_context: None,
                    established_context: None,
                    reask_register: None,
                })
                .await
                .unwrap();
                assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
            });
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
            (stream, test_peer_hello(addr), owner)
        }
    };
    // A legacy peer earns wire-byte credits without a separate identity exchange.
    super::startup_metadata::replace_short_u32_tag(
        &mut hello,
        CT_EMULE_MISCOPTIONS1,
        emule_misc_options1() & !(0x0F << 16),
    );
    stream.write_all(&hello).await.unwrap();
    read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT2).await;
    stream
        .write_all(&encode_startup_multipacket_ext2_answer(
            &hash,
            size,
            "local.bin",
            false,
        ))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_STARTUPLOADREQ).await;
    (stream, owner)
}

#[derive(Default)]
struct Received {
    frames: usize,
    payload: u64,
    wire: u64,
}

impl Received {
    fn record(&mut self, packet: &[u8], file: &VerifiedUploadFile) {
        assert_eq!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_SENDINGPART));
        let (hash, start, end, data) = decode_sending_part_payload(&packet[6..], false).unwrap();
        assert_eq!(hash, file.file_hash);
        assert_eq!(start, self.payload);
        assert!(end > start);
        assert_eq!(data, &file.payload[start as usize..end as usize]);
        self.frames += 1;
        self.payload = end;
        self.wire += packet.len() as u64;
    }
}

fn incompressible_blocks() -> Vec<u8> {
    let mut seed = 0x9e37_79b9_u32;
    (0..3 * ED2K_EMBLOCK_SIZE)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect()
}

async fn exercise_pacing(direction: Direction, cancel: bool, window: RequestWindow) {
    let mut fixture = ListenerTestRuntime::new(
        "upload-pacing",
        listener_hello_identity(),
        [0xA4; 16],
        0x1234_5678,
    )
    .await;
    let runtime = Arc::clone(&fixture.transfer_runtime);
    // Slower cancellation run leaves more than 30 s of budget outstanding.
    // The control uses the same limiter and a shorter wall-clock duration.
    let budget = if cancel { 16 * 1024 } else { 128 * 1024 };
    runtime
        .configure_upload_queue(Ed2kUploadQueueConfig {
            base_slots: 1,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: budget,
            elastic_underfill_bytes_per_sec: 0,
            granted_timeout: Duration::from_secs(30),
            upload_timeout: Duration::from_secs(30),
            session_transfer_percent: 0,
            session_time_limit: Duration::ZERO,
            ..Default::default()
        })
        .await;
    let reverse = fixture
        .seed_verified_upload_file("paced.zip", incompressible_blocks())
        .await;
    let payload = vec![0x6C; 32_768];
    let size = payload.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "local.bin".into(),
        size,
    );
    runtime.ensure_job(&job).await.unwrap();
    let (mut stream, owner) = connect(&mut fixture, direction, job.token, hash, size).await;
    if matches!(direction, Direction::QueuedOutbound) {
        stream
            .write_all(&super::encode_queue_ranking(1))
            .await
            .unwrap();
    }
    request_upload_file(&mut stream, &reverse.file_hash).await;
    wait_for_upload_accept(&mut stream).await;
    let mut other = upload_peer_identity_from_socket("192.0.2.92:4662".parse().unwrap());
    other.user_hash = Some([0x92; 16]);
    other.client_id = Some(0x5912_055A);
    let (waiter, status) = runtime
        .begin_upload_session(other, &reverse.file_hash)
        .await;
    assert!(matches!(status, Ed2kUploadSessionStatus::Waiting { .. }));

    let block = ED2K_EMBLOCK_SIZE;
    let mut received = Received::default();
    let began = Instant::now();
    // Hold the payload and rate fixed. Vary only the number and packing
    // of outstanding requests, before any completed range can free space.
    let (count, per_packet) = match window {
        RequestWindow::ThreeBlocks => (3, 3),
        RequestWindow::Stock => (27, 3),
        RequestWindow::Amule => (24, 1),
    };
    let width = 3 * block / count;
    let ranges: Vec<_> = (0..count).map(|i| (i * width, (i + 1) * width)).collect();
    let mut requests = Vec::new();
    for batch in ranges.chunks(per_packet) {
        requests.extend(encode_request_parts_batch(&reverse.file_hash, batch).unwrap());
    }
    stream.write_all(&requests).await.unwrap();
    received.record(&read_packet(&mut stream).await, &reverse);
    if matches!(direction, Direction::QueuedOutbound) {
        // At 128 KiB/s a full 180 KiB block spans the one-second idle
        // interval. Withhold ACCEPT so only the upload can make progress.
        tokio::time::timeout(Duration::from_secs(5), async {
            while received.payload < block {
                received.record(&read_packet(&mut stream).await, &reverse);
            }
        })
        .await
        .expect("queued upload stalled at the base read timeout");
    }
    let first_wire = received.wire;
    let first_payload = received.payload;
    let remaining = Duration::from_secs_f64((3 * block - first_payload) as f64 / budget as f64);
    let mut commands = Vec::new();
    if cancel {
        commands.extend(encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]));
    }
    commands.extend(encode_accept_upload_req());
    let signalled = Instant::now();
    stream.write_all(&commands).await.unwrap();
    let promotion = async {
        if !cancel {
            assert!(matches!(
                runtime.poll_upload_session(&waiter, false).await,
                Ed2kUploadSessionStatus::Waiting { .. }
            ));
            return None;
        }
        while runtime.poll_upload_session(&waiter, false).await != Ed2kUploadSessionStatus::Granted
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Some(signalled.elapsed())
    };
    let progress = async {
        loop {
            let packet = read_packet(&mut stream).await;
            if (packet[0], packet[5]) == (OP_EDONKEYPROT, OP_REQUESTPARTS) {
                assert_eq!(
                    decode_request_parts_payload(&packet[6..], false).unwrap(),
                    (hash, vec![(0, size)])
                );
                break signalled.elapsed();
            }
            received.record(&packet, &reverse);
        }
    };
    let (release, reverse_progress) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(promotion, progress)
    })
    .await
    .expect("control dispatch waited behind paced upload payload");
    assert!(reverse_progress < remaining);
    let mut start = 0;
    if let Some(released) = release {
        assert!(released < remaining);
        // One previously committed packet may still be on the wire.
        assert!(received.frames <= 2, "too many post-cancel frames");
        println!(
            "direction={direction:?} frames_after_cancel={} wire_bytes_after_cancel={} payload_after_cancel={} slot_release_ms={} reverse_request_ms={} remaining_budget_ms={}",
            received.frames - 1,
            received.wire - first_wire,
            received.payload - first_payload,
            released.as_millis(),
            reverse_progress.as_millis(),
            remaining.as_millis()
        );
    } else {
        // Deliver part of the download and continue reading the upload until
        // all three full blocks have crossed the same open connection.
        start = 4096;
        stream
            .write_all(
                &encode_sending_part(&hash, 0, start, &payload[..start as usize], false).unwrap(),
            )
            .await
            .unwrap();
        while received.payload < 3 * block {
            received.record(&read_packet(&mut stream).await, &reverse);
        }
        let elapsed = began.elapsed();
        let nominal = Duration::from_secs_f64(received.wire as f64 / budget as f64);
        println!(
            "direction={direction:?} frames={} wire_bytes={} payload={} elapsed_ms={} nominal_ms={} reverse_request_ms={}",
            received.frames,
            received.wire,
            received.payload,
            elapsed.as_millis(),
            nominal.as_millis(),
            reverse_progress.as_millis()
        );
        assert_eq!(received.payload, 3 * block);
        // Allow the initial credit burst and scheduler jitter.
        assert!(elapsed + Duration::from_millis(150) >= nominal);
        assert!(elapsed < nominal * 2 + Duration::from_secs(1));
        stream
            .write_all(&encode_packet(
                OP_EDONKEYPROT,
                OP_END_OF_DOWNLOAD,
                &reverse.file_hash.0,
            ))
            .await
            .unwrap();
    }
    stream
        .write_all(
            &encode_sending_part(&hash, start, size, &payload[start as usize..], false).unwrap(),
        )
        .await
        .unwrap();
    owner.await.unwrap();
    assert!(runtime.manifest(job.token).await.unwrap().completed);
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap();
    assert!(
        tail.is_empty(),
        "extra bytes after reverse download: {}",
        tail.len()
    );
    assert_eq!(
        runtime.poll_upload_session(&waiter, false).await,
        Ed2kUploadSessionStatus::Granted
    );
    runtime.release_upload_session(&waiter).await;
    assert!(runtime.upload_queue_snapshot().await.is_empty());
    assert_eq!(
        runtime
            .peer_credit_by_hash(PEER)
            .unwrap()
            .unwrap()
            .uploaded_bytes,
        received.wire
    );
}

#[tokio::test]
async fn cancelled_compressed_upload_credits_only_the_tcp_accepted_prefix() {
    for before_first_write in [true, false] {
        tokio::time::timeout(
            Duration::from_secs(10),
            interrupt_compressed_frame(before_first_write),
        )
        .await
        .expect("compressed frame did not reach the intended cancellation point");
    }
}

async fn interrupt_compressed_frame(before_first_write: bool) {
    use crate::ed2k_tcp::{
        Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher,
        listener::session::{
            upload_payload::{UploadPayloadQueue, UploadPayloadRequest, queue_upload_payload},
            upload_queue::ListenerUploadQueue,
        },
    };

    let root = unique_test_dir("ed2k-compressed-frame-cancellation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(Ed2kUploadQueueConfig {
            upload_limit_bytes_per_sec: 1,
            ..Default::default()
        })
        .await;
    // One compressed packet large enough for several paced writes. Completing
    // this packet would account for the entire logical block.
    let mut data = incompressible_blocks();
    data.truncate(8192);
    data[2048..].fill(0);
    let file = seed_verified_upload(&runtime, "paced.txt", data).await;
    let end = file.payload.len() as u64;
    let frames =
        build_upload_part_packets(&file.file_hash, "paced.txt", 0, end, &file.payload, true)
            .unwrap();
    assert_eq!(frames.len(), 1);
    let frame = &frames[0];
    assert_eq!(frame.packet[5], OP_COMPRESSEDPART);
    assert_eq!(frame.logical_bytes, end);
    let chunk = runtime
        .upload_payload_send_chunk_len(frame.packet.len())
        .await;
    assert!(chunk > 30 && chunk < frame.packet.len());

    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let mut receiver = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, addr) = listener.accept().await.unwrap();
    let mut peer = upload_peer_identity_from_socket(addr);
    peer.user_hash = Some(PEER);
    let mut transport = Ed2kTransport::from_parts(
        stream,
        VecDeque::new(),
        None,
        None,
        Ed2kTransportMode::Plaintext,
    );
    let mut queue = ListenerUploadQueue::new();
    let mut pending = UploadPayloadQueue::default();
    let request = encode_request_parts_batch(&file.file_hash, &[(0, end)]).unwrap();
    queue_upload_payload(
        &mut pending,
        UploadPayloadRequest {
            transfer_runtime: &runtime,
            upload_queue: &mut queue,
            peer_upload_identity: peer,
            peer_ident_verified: false,
            peer_supports_secure_ident: false,
            allow_compression: true,
            transport: &mut transport,
            peer_addr: addr,
            opcode: request[5],
            payload: &request[6..],
        },
    )
    .await
    .unwrap();
    assert_eq!(read_packet(&mut receiver).await, encode_accept_upload_req());
    let mut dispatcher = Ed2kPeerDispatcher::new(
        transport,
        addr,
        Ed2kPeerConnectionOrigin::InboundAccepted(tokio::time::Instant::now()),
    );
    assert!(
        pending
            .advance(&runtime, &mut queue, &mut dispatcher)
            .await
            .unwrap()
    );

    // Fill the first budget interval after preparation so the writer itself
    // waits on its first reservation. Otherwise only the second write waits.
    if before_first_write {
        runtime.reserve_upload_payload_budget(60).await;
    }
    let initial = runtime.next_upload_send_at().await;
    let mut accepted = vec![0; if before_first_write { 0 } else { chunk }];
    tokio::select! {
        result = pending.advance(&runtime, &mut queue, &mut dispatcher) => {
            panic!("paced frame finished before cancellation: {result:?}");
        }
        () = async {
            if before_first_write {
                while runtime.next_upload_send_at().await == initial {
                    tokio::task::yield_now().await;
                }
            } else {
                receiver.read_exact(&mut accepted).await.unwrap();
            }
        } => {}
    }
    drop(dispatcher);
    let mut tail = Vec::new();
    receiver.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());
    assert_eq!(accepted, frame.packet[..accepted.len()]);
    assert_eq!(runtime.upload_queue_snapshot().await[0].uploaded_bytes, 0);
    pending.clear();
    queue.release(&runtime).await;
    assert_eq!(
        runtime
            .peer_credit_by_hash(PEER)
            .unwrap()
            .map_or(0, |credit| credit.uploaded_bytes),
        accepted.len() as u64
    );
}

#[test]
fn compressed_payload_is_credited_only_after_the_last_fragment() {
    let mut data = incompressible_blocks();
    data.truncate(ED2K_EMBLOCK_SIZE as usize);
    data[32_768..].fill(0);
    let hash = Ed2kHash::from_bytes(Md4::digest(&data).into());
    let parts =
        build_upload_part_packets(&hash, "compressed.txt", 0, ED2K_EMBLOCK_SIZE, &data, true)
            .unwrap();
    let (last, prefix) = parts.split_last().unwrap();
    assert!(!prefix.is_empty());
    assert!(parts.iter().all(|part| part.packet[5] == OP_COMPRESSEDPART));
    assert!(prefix.iter().all(|part| part.logical_bytes == 0));
    assert_eq!(last.logical_bytes, ED2K_EMBLOCK_SIZE);
}

#[tokio::test]
async fn paced_upload_crossing_the_deadline_keeps_an_already_buffered_part() {
    cross_part_deadline(BufferedInput::Part).await;
}

#[tokio::test]
async fn paced_upload_crossing_the_deadline_does_not_extend_it_for_control_or_partial_input() {
    cross_part_deadline(BufferedInput::Control).await;
    cross_part_deadline(BufferedInput::Partial).await;
}

#[derive(Clone, Copy)]
enum BufferedInput {
    Part,
    Control,
    Partial,
}

async fn cross_part_deadline(input: BufferedInput) {
    let mut fixture = ListenerTestRuntime::new(
        "upload-across-part-deadline",
        listener_hello_identity(),
        [0xA4; 16],
        0x1234_5678,
    )
    .await;
    let runtime = Arc::clone(&fixture.transfer_runtime);
    // The second chunk of the upload waits for 536 / 6 seconds, longer
    // than the 75-second download deadline. Exercise the real reservation.
    runtime
        .configure_upload_queue(Ed2kUploadQueueConfig {
            upload_limit_bytes_per_sec: 6,
            ..Default::default()
        })
        .await;
    let reverse = fixture
        .seed_verified_upload_file("paced.zip", vec![0xDA; 1024])
        .await;
    let payload = [0x6C; 1024];
    let size = payload.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "local.bin".into(),
        size,
    );
    runtime.ensure_job(&job).await.unwrap();
    let direction = match input {
        BufferedInput::Part => Direction::Outbound,
        _ => Direction::Accepted,
    };
    let (mut stream, owner) = connect(&mut fixture, direction, job.token, hash, size).await;
    stream.set_nodelay(true).unwrap();
    request_upload_file(&mut stream, &reverse.file_hash).await;
    wait_for_upload_accept_timeout(&mut stream).await;
    stream.write_all(&encode_accept_upload_req()).await.unwrap();
    let request = read_packet(&mut stream).await;
    assert_eq!(request[5], OP_REQUESTPARTS);
    assert_eq!(
        decode_request_parts_payload(&request[6..], false).unwrap(),
        (hash, vec![(0, size)])
    );

    request_upload_parts(&mut stream, &reverse.file_hash, &[(0, size)]).await;
    let expected =
        encode_sending_part(&reverse.file_hash, 0, size, &reverse.payload, false).unwrap();
    let mut frame = vec![0; expected.len()];
    stream.read_exact(&mut frame[..536]).await.unwrap();
    // The first chunk fences the active write. Send the reverse response
    // while that single transport owner is still committed to the frame.
    let part = encode_sending_part(&hash, 0, size, &payload, false).unwrap();
    let control = encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]);
    let bytes = match input {
        BufferedInput::Part => part.as_slice(),
        BufferedInput::Control => control.as_slice(),
        BufferedInput::Partial => &part[..7],
    };
    stream.write_all(bytes).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(90)).await;
    tokio::time::resume();

    tokio::time::timeout(Duration::from_secs(5), async {
        stream.read_exact(&mut frame[536..]).await.unwrap();
        assert_eq!(frame, expected);
        owner.await.unwrap();
    })
    .await
    .expect("the paced write must settle without granting a new response window");
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty(), "expired control traffic received a reply");
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.completed, matches!(input, BufferedInput::Part));
    assert!(runtime.upload_queue_snapshot().await.is_empty());
}
