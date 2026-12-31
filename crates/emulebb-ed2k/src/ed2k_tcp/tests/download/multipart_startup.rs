//! A filename and a cached hashset do not establish multipart availability.
use super::*;
use crate::ed2k_string::Ed2kStringEncoding;
use crate::ed2k_tcp::{OP_HASHSETREQUEST, encode_file_status, encode_multipacket_ext2_answer};
use crate::ed2k_transfer::test_support::admit_download_job;

const SIZE: u64 = ED2K_PART_SIZE + 1024;
const OTHER_SIZE: u64 = 2048;
const VERIFIED_ONLY: &[u8] = &[2, 0, 1];
const TAIL_ONLY: &[u8] = &[2, 0, 2];
const COMPLETE: &[u8] = &[0, 0];

static HASHES: std::sync::LazyLock<[[u8; 16]; 2]> = std::sync::LazyLock::new(|| {
    [
        Md4::digest(vec![0; ED2K_PART_SIZE as usize]).into(),
        Md4::digest([0x53; 1024]).into(),
    ]
});

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Separate,
    StalledHashset,
    Multipacket,
    Identifiers,
}

impl Reply {
    fn hello(self, addr: SocketAddr) -> Vec<u8> {
        use super::startup_metadata::replace_short_u32_tag;
        let mut hello = test_peer_hello(addr);
        // Keep unrelated SX2 and AICH probes out of the packet sequence.
        let mut first = emule_misc_options1() & !(7 << 29);
        let mut second = emule_misc_options2(emule_connect_options(false), false) & !(1 << 10);
        if self != Self::Identifiers {
            second &= !(1 << 13);
        }
        if matches!(self, Self::Separate | Self::StalledHashset) {
            first &= !(1 << 1);
            second &= !(1 << 5);
        }
        replace_short_u32_tag(&mut hello, CT_EMULE_MISCOPTIONS1, first);
        replace_short_u32_tag(&mut hello, CT_EMULE_MISCOPTIONS2, second);
        hello
    }

    async fn expect_request(self, stream: &mut TcpStream, hash: Ed2kHash, size: u64) {
        let frame = read_packet(stream).await;
        match self {
            Self::Identifiers => {
                assert_eq!(frame[5], OP_MULTIPACKET_EXT2);
                let (id, _) = Ed2kFileIdentifier::decode(&frame[6..]).unwrap();
                assert_eq!(id.file_hash, hash);
                assert_eq!(id.file_size, Some(size));
            }
            Self::Multipacket => {
                assert_eq!(frame[5], OP_MULTIPACKET_EXT);
                assert_eq!(&frame[6..22], &hash.0);
            }
            Self::Separate | Self::StalledHashset => {
                assert_eq!(frame[5], OP_REQUESTFILENAME);
                assert_eq!(&frame[6..22], &hash.0);
                if size > ED2K_PART_SIZE {
                    let status = read_packet(stream).await;
                    assert_eq!(status[5], OP_SETREQFILEID);
                    assert_eq!(&status[6..], &hash.0);
                }
            }
        }
    }

    async fn respond(
        self,
        stream: &mut TcpStream,
        hash: Ed2kHash,
        size: u64,
        name: &str,
        status: Option<&[u8]>,
    ) {
        let encoding = Ed2kStringEncoding::Utf8;
        let packet = match self {
            Self::Identifiers => encode_multipacket_ext2_answer(
                &Ed2kFileIdentifier {
                    file_hash: hash,
                    file_size: Some(size),
                    aich_root: None,
                },
                name,
                encoding,
                true,
                status,
            ),
            Self::Multipacket => {
                encode_multipacket_answer(&hash, name, encoding, true, status, None)
            }
            Self::Separate | Self::StalledHashset => {
                stream
                    .write_all(&encode_request_filename_answer(&hash, name, encoding).unwrap())
                    .await
                    .unwrap();
                if let Some(status) = status {
                    if self == Self::StalledHashset {
                        let request = read_packet(stream).await;
                        assert_eq!(request[5], OP_HASHSETREQUEST);
                        assert_eq!(&request[6..], &hash.0);
                    }
                    barrier(stream).await;
                    // Cross the fallback deadline, then resume real time for loopback I/O.
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(1)).await;
                    tokio::time::resume();
                    barrier(stream).await;
                    stream
                        .write_all(&encode_file_status(&hash, status))
                        .await
                        .unwrap();
                }
                return;
            }
        }
        .unwrap();
        stream.write_all(&packet).await.unwrap();
    }
}

// The response proves all earlier frames were handled. Check the very next
// packet, so a premature or duplicate request cannot be skipped.
async fn barrier(stream: &mut TcpStream) {
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
        .await
        .unwrap();
    assert_eq!(read_packet(stream).await[5], OP_PUBLICIP_ANSWER);
}

async fn exercise(reply: Reply, status: &[u8]) {
    let root = unique_test_dir("ed2k-multipart-startup");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let hash = Ed2kHash::from_bytes(Md4::digest(HASHES.concat()).into());
    let other = Ed2kHash::from_bytes(Md4::digest([0x54; OTHER_SIZE as usize]).into());
    let a = admit_download_job(&runtime, hash, "Alpha.bin".into(), SIZE);
    let b = admit_download_job(&runtime, other, "Beta.bin".into(), OTHER_SIZE);
    runtime.ensure_job(&a).await.unwrap();
    if reply != Reply::StalledHashset {
        runtime
            .store_md4_hashset(a.token, HASHES.to_vec())
            .await
            .unwrap();
        runtime.seed_sparse_prefix(a.token, ED2K_PART_SIZE).await;
    }

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = test_download_source(hash, addr.port());
    let secure = test_peer_secure_ident();
    let switch = status == VERIFIED_ONLY;
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        stream.write_all(&reply.hello(addr)).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        reply.expect_request(&mut stream, hash, SIZE).await;
        reply
            .respond(&mut stream, hash, SIZE, "Alpha.bin", Some(status))
            .await;

        if switch {
            // The next request must be B on this socket. Delayed hashless
            // replies must neither rank B nor grant permission to read B.
            reply.expect_request(&mut stream, other, OTHER_SIZE).await;
            stream
                .write_all(&encode_packet(
                    OP_EDONKEYPROT,
                    OP_QUEUERANK,
                    &91u32.to_le_bytes(),
                ))
                .await
                .unwrap();
            stream.write_all(&encode_queue_ranking(93)).await.unwrap();
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
            barrier(&mut stream).await;
            reply
                .respond(&mut stream, other, OTHER_SIZE, "Beta.bin", None)
                .await;
        }
        let requested = if switch { other } else { hash };
        assert_eq!(
            read_packet(&mut stream).await,
            encode_start_upload_req(&requested)
        );
        barrier(&mut stream).await;
        if !switch {
            stream.write_all(&encode_queue_ranking(7)).await.unwrap();
        }
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        if reply == Reply::StalledHashset {
            barrier(&mut stream).await;
            stream
                .write_all(&crate::ed2k_tcp::encode_hashset_answer(&hash, &HASHES[..]).unwrap())
                .await
                .unwrap();
        }
        let packet = read_packet(&mut stream).await;
        assert_eq!(packet[5], OP_REQUESTPARTS);
        let (file, ranges) = decode_request_parts_payload(&packet[6..], false).unwrap();
        assert_eq!(file, requested);
        assert_eq!(
            ranges,
            if switch {
                vec![(0, OTHER_SIZE)]
            } else {
                vec![(ED2K_PART_SIZE, SIZE)]
            }
        );
    };
    let client = download_files_from_peer(
        Ed2kPeerDownloadOptions {
            job_token: a.token,
            hello_udp_reachability: None,
            egress_route: crate::networking::EgressRoute::StrictInterface,
            bind_ip: test_bind_ip(),
            peer: &peer,
            hello_identity: test_download_identity(),
            secure_ident: &secure,
            transfer_runtime: &runtime,
            display_name: "Alpha.bin".into(),
            file_size: SIZE,
            current_source_count: 0,
            timeout: Duration::from_secs(5),
            upload_context: None,
            established_context: None,
            reask_register: None,
        },
        vec![Ed2kPeerDownloadFile {
            job_token: b.token,
            file_hash: other,
            display_name: "Beta.bin".into(),
            file_size: OTHER_SIZE,
            current_source_count: 0,
        }],
    );
    let ((), report) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(server, Box::pin(client))
    })
    .await
    .unwrap();
    let report = report.unwrap();
    assert_eq!(report.terminal_error, None);
    assert_eq!(report.file_outcomes.len(), if switch { 2 } else { 1 });
    if switch {
        assert_eq!(report.file_outcomes[0].job_token, a.token);
        assert_eq!(
            report.file_outcomes[0].outcome,
            Ed2kPeerDownloadOutcome::NoNeededParts
        );
    }
    let last = report.file_outcomes.last().unwrap();
    assert_eq!(last.job_token, if switch { b.token } else { a.token });
    assert_eq!(last.outcome, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    let rank = runtime.with_live_download_source_stats(last.job_token, addr.into(), |stats| {
        stats.unwrap().queue_rank
    });
    assert_eq!(rank, (!switch).then_some(7));
}

#[tokio::test]
async fn filename_then_verified_only_status_switches_without_queueing() {
    exercise(Reply::Separate, VERIFIED_ONLY).await;
}

#[tokio::test]
async fn delayed_needed_or_complete_status_joins_once() {
    exercise(Reply::Separate, TAIL_ONLY).await;
    exercise(Reply::Separate, COMPLETE).await;
}

#[tokio::test]
async fn stalled_hashset_cannot_bypass_missing_status_or_authorize_blocks() {
    exercise(Reply::StalledHashset, TAIL_ONLY).await;
}

#[tokio::test]
async fn combined_replies_use_the_same_needed_part_gate() {
    for reply in [Reply::Multipacket, Reply::Identifiers] {
        exercise(reply, VERIFIED_ONLY).await;
        exercise(reply, TAIL_ONLY).await;
    }
}

#[tokio::test]
async fn returning_grant_without_a_fresh_bitmap_waits_for_multipart_status() {
    use crate::ed2k_tcp::{
        Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher, PeerUploadFacet,
        download::{DownloadConnectionState, session::PreparedDownloadSession},
    };

    let root = unique_test_dir("ed2k-multipart-returning-grant");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let hash = Ed2kHash::from_bytes(Md4::digest(HASHES.concat()).into());
    let job = admit_download_job(&runtime, hash, "Alpha.bin".into(), SIZE);
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, HASHES.to_vec())
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, addr) = listener.accept().await.unwrap();
    let mut dispatcher = Ed2kPeerDispatcher::new(
        Ed2kTransport::from_parts(
            socket,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        ),
        addr,
        Ed2kPeerConnectionOrigin::InboundAccepted(tokio::time::Instant::now()),
    );
    let hello = decode_hello_answer_profile(&Reply::Separate.hello(addr)[6..]).unwrap();
    let mut connection = DownloadConnectionState::from_inbound_hello(
        &hello,
        &Ed2kPeerSecureIdentState::default(),
        true,
    );
    let prepared = PreparedDownloadSession::returning_grant(
        EmuleTcpPacket {
            protocol: OP_EDONKEYPROT,
            opcode: OP_ACCEPTUPLOADREQ,
            payload: Vec::new(),
        },
        &connection,
        hello.identity.user_hash,
        hello.connect_options,
        Default::default(),
        None,
    );
    let server = async move {
        Reply::Separate.expect_request(&mut peer, hash, SIZE).await;
        // The grant is already active. Neither a block request nor a
        // second queue request may precede the fresh status.
        barrier(&mut peer).await;
        peer.write_all(&encode_file_status(&hash, TAIL_ONLY))
            .await
            .unwrap();
        let frame = read_packet(&mut peer).await;
        assert_eq!(frame[5], OP_REQUESTPARTS);
        assert_eq!(
            decode_request_parts_payload(&frame[6..], false).unwrap(),
            (hash, vec![(ED2K_PART_SIZE, SIZE)])
        );
    };
    let secure = test_peer_secure_ident();
    let file_hash_hex = hash.to_string();
    let mut upload = PeerUploadFacet::new(addr);
    let client = drive_download_session(DownloadSessionOptions {
        job_token: job.token,
        dispatcher: &mut dispatcher,
        peer_addr: addr,
        connection_route: crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp,
        route_source: addr.into(),
        hello_identity: test_download_identity(),
        secure_ident: &secure,
        transfer_runtime: &runtime,
        file_hash: hash,
        file_hash_hex: &file_hash_hex,
        timeout: Duration::from_secs(5),
        send_initial_requests: true,
        source_exchange_plan: Default::default(),
        initial_hello_complete: true,
        initial_secure_ident_started: true,
        peer_user_hash: Some(hello.identity.user_hash),
        peer_connect_options: Some(hello.connect_options),
        connection_state: Some(&mut connection),
        prepared_state: Some(prepared),
        established_context: None,
        upload_facet: &mut upload,
        upload_context: None,
        reask_register: None,
    });
    let ((), result) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(server, Box::pin(client))
    })
    .await
    .unwrap();
    assert_eq!(
        result.unwrap(),
        Ed2kPeerDownloadOutcome::AcceptedButIncomplete
    );
}
