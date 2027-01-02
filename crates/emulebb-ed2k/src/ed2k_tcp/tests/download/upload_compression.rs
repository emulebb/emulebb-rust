//! Both socket owners must negotiate the same upload format and credit the
//! complete data frames, even when one file needs both offset widths.
use super::*;
use crate::ed2k_transfer::test_support::admit_download_job;
use std::sync::LazyLock;

const TAIL_PART: u64 = (1_u64 << 32).div_ceil(ED2K_PART_SIZE);
const TAIL: u64 = TAIL_PART * ED2K_PART_SIZE;
const HALF: usize = 2048;
const DOWNLOAD: &[u8] = b"reverse download";

#[derive(Clone, Copy, Debug)]
enum Case {
    Absent,
    Zero,
    V1ThenVeto,
    Excluded,
}

impl Case {
    fn hello(self, mut packet: Vec<u8>) -> Vec<u8> {
        // Use legacy credits like upload_pacing. Without MiscOptions1 there
        // is no SecureIdent advertisement either.
        if matches!(self, Self::Absent) {
            let tag = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS1];
            let pos = packet.windows(tag.len()).position(|w| w == tag).unwrap();
            // Substitute an unknown tag, preserving HELLO framing and count.
            packet[pos + 3] = 0x7e;
        } else {
            let mut options = emule_misc_options1() & !(0x0f << 16);
            if matches!(self, Self::Zero) {
                options &= !(0x0f << 20);
            }
            super::startup_metadata::replace_short_u32_tag(
                &mut packet,
                CT_EMULE_MISCOPTIONS1,
                options,
            );
        }
        packet
    }
}

async fn sparse_upload(runtime: &Ed2kTransferRuntime, case: Case) -> Ed2kHash {
    static ZERO_PART: LazyLock<[u8; 16]> =
        LazyLock::new(|| Md4::digest(vec![0; ED2K_PART_SIZE as usize]).into());
    let mut tail = [0x51; HALF * 2];
    tail[HALF..].fill(0x52);
    let mut hashes = vec![*ZERO_PART; TAIL_PART as usize];
    hashes.push(Md4::digest(tail).into());
    let hash = Ed2kHash::from_bytes(Md4::digest(hashes.as_flattened()).into());
    let name = if matches!(case, Case::Excluded) {
        "upload.zip"
    } else {
        "upload.txt"
    };
    let job = admit_download_job(runtime, hash, name.into(), TAIL + tail.len() as u64);
    runtime.ensure_job(&job).await.unwrap();
    runtime.store_md4_hashset(job.token, hashes).await.unwrap();
    // The sparse fixture marks only part zero verified. Keep the middle
    // missing so storing the small tail never triggers a full-file rehash.
    runtime.seed_sparse_prefix(job.token, ED2K_PART_SIZE).await;
    runtime
        .store_piece_data(job.token, TAIL_PART as u32, &tail)
        .await
        .unwrap();
    hash
}

async fn check_upload(stream: &mut TcpStream, hash: Ed2kHash, case: Case) -> u64 {
    request_upload_file(stream, &hash).await;
    wait_for_upload_accept_timeout(stream).await;
    let mut wire = 0;
    let negotiated = matches!(case, Case::V1ThenVeto);
    for veto in [false, true] {
        if veto {
            if !negotiated {
                break;
            }
            stream.write_all(&compression_info_answer(0)).await.unwrap();
        }
        let compressed = negotiated && !veto;
        for (base, wide) in [(0, false), (TAIL, true)] {
            let start = base + if veto { HALF as u64 } else { 0 };
            let end = start + HALF as u64;
            request_upload_parts(stream, &hash, &[(start, end)]).await;
            let frame = read_packet(stream).await;
            let expected = match (compressed, wide) {
                (true, false) => (OP_EMULEPROT, OP_COMPRESSEDPART),
                (true, true) => (OP_EMULEPROT, OP_COMPRESSEDPART_I64),
                (false, false) => (OP_EDONKEYPROT, OP_SENDINGPART),
                (false, true) => (OP_EMULEPROT, OP_SENDINGPART_I64),
            };
            assert_eq!((frame[0], frame[5]), expected, "{case:?} at {start}");
            let expected_byte = if wide { 0x51 + u8::from(veto) } else { 0 };
            if compressed {
                let (id, from, len, bytes) =
                    decode_compressed_part_fragment(&frame[6..], wide).unwrap();
                assert_eq!((id, from, len), (hash, start, bytes.len()));
                let mut plain = Vec::new();
                std::io::Read::read_to_end(&mut flate2::read::ZlibDecoder::new(bytes), &mut plain)
                    .unwrap();
                assert_eq!(plain, [expected_byte; HALF]);
            } else {
                let (id, from, to, bytes) = decode_sending_part_payload(&frame[6..], wide).unwrap();
                assert_eq!((id, from, to), (hash, start, end));
                assert_eq!(bytes, &[expected_byte; HALF]);
            }
            wire += frame.len() as u64;
        }
    }
    send_cancel_transfer(stream).await;
    wire
}

async fn outbound(runtime: &Ed2kTransferRuntime, upload: Ed2kHash, case: Case) -> u64 {
    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hash = Ed2kHash::from_bytes(Md4::digest(DOWNLOAD).into());
    let size = DOWNLOAD.len() as u64;
    let source = test_download_source(hash, addr.port());
    let secure = test_peer_secure_ident();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let hello = read_packet(&mut stream).await;
        assert_eq!((hello[0], hello[5]), (OP_EDONKEYPROT, OP_HELLO));
        let answer = encode_hello_answer(&Ed2kHelloIdentity {
            tcp_port: addr.port(),
            ..peer_hello_identity()
        });
        stream.write_all(&case.hello(answer)).await.unwrap();
        read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT2).await;
        stream
            .write_all(&encode_startup_multipacket_ext2_answer(
                &hash,
                size,
                "download.bin",
                false,
            ))
            .await
            .unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_STARTUPLOADREQ).await;
        let wire = check_upload(&mut stream, upload, case).await;
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let request = read_packet(&mut stream).await;
        assert_eq!((request[0], request[5]), (OP_EDONKEYPROT, OP_REQUESTPARTS));
        assert_eq!(
            decode_request_parts_payload(&request[6..], false).unwrap(),
            (hash, vec![(0, size)])
        );
        stream
            .write_all(&encode_sending_part(&hash, 0, size, DOWNLOAD, false).unwrap())
            .await
            .unwrap();
        wire
    };
    let download = download_file_from_peer_test!(
        test_bind_ip(),
        &source,
        test_download_identity(),
        &secure,
        runtime,
        "download.bin".to_owned(),
        size,
        Duration::from_secs(10),
    );
    let (wire, outcome) = tokio::join!(peer, download);
    assert_eq!(outcome.unwrap(), Ed2kPeerDownloadOutcome::Completed);
    wire
}

async fn inbound(runtime: Arc<Ed2kTransferRuntime>, upload: Ed2kHash, case: Case) -> u64 {
    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        runtime,
        listener_hello_identity(),
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&case.hello(encode_hello_request(&peer_hello_identity())))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    let wire = check_upload(&mut stream, upload, case).await;
    drop(stream);
    server.await.unwrap();
    wire
}

async fn matrix(listener: bool) {
    for case in [Case::Absent, Case::Zero, Case::V1ThenVeto, Case::Excluded] {
        let root = unique_test_dir("ed2k-upload-compression");
        let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
        let upload = sparse_upload(&runtime, case).await;
        let wire = tokio::time::timeout(Duration::from_secs(20), async {
            if listener {
                inbound(Arc::clone(&runtime), upload, case).await
            } else {
                outbound(&runtime, upload, case).await
            }
        })
        .await
        .unwrap_or_else(|_| panic!("stalled upload for {case:?}"));
        assert_eq!(
            runtime
                .peer_credit_by_hash(peer_hello_identity().user_hash)
                .unwrap()
                .map(|row| row.uploaded_bytes),
            Some(wire),
            "{case:?}"
        );
    }
}

#[tokio::test]
async fn listener_negotiates_compression_and_credits_both_offset_widths() {
    matrix(true).await;
}

#[tokio::test]
async fn outbound_duplex_negotiates_compression_and_credits_both_offset_widths() {
    matrix(false).await;
}
