//! Exercise the first HELLO on both paths that initiate a direct download.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Attempt {
    Probe,
    Download,
}

const EXPECTED: [u8; 16] = [0x42; 16];

#[tokio::test]
async fn alternate_direct_probe_rejects_a_different_first_hello() {
    for opcode in [OP_HELLO, OP_HELLOANSWER] {
        check_first_hello(Attempt::Probe, opcode, Some(EXPECTED), [0x43; 16], false).await;
    }
}

#[tokio::test]
async fn alternate_direct_download_rejects_a_different_first_hello() {
    for opcode in [OP_HELLO, OP_HELLOANSWER] {
        check_first_hello(Attempt::Download, opcode, Some(EXPECTED), [0x43; 16], false).await;
    }
}

#[tokio::test]
async fn alternate_direct_hello_distinguishes_placeholders_from_known_peers() {
    let mut marker_only = [0; 16];
    marker_only[5] = 0x0e;
    marker_only[14] = 0x6f;
    for attempt in [Attempt::Probe, Attempt::Download] {
        check_first_hello(attempt, OP_HELLOANSWER, Some(EXPECTED), marker_only, false).await;
        for hint in [None, Some([0; 16]), Some(marker_only), Some(EXPECTED)] {
            check_first_hello(attempt, OP_HELLOANSWER, hint, EXPECTED, true).await;
        }
    }
}

async fn check_first_hello(
    attempt: Attempt,
    opcode: u8,
    hint: Option<[u8; 16]>,
    observed: [u8; 16],
    accepted: bool,
) {
    let root = unique_test_dir("direct-source-hello");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut candidate = source(addr);
    candidate.user_hash = hint;
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        candidate.file_hash,
        "Sample.bin".into(),
        ED2K_PART_SIZE + 1,
    );
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        let identity = Ed2kHelloIdentity {
            user_hash: observed,
            tcp_port: addr.port(),
            ..peer_hello_identity()
        };
        let hello = match opcode {
            OP_HELLO => encode_hello_request(&identity),
            OP_HELLOANSWER => encode_hello_answer(&identity),
            _ => unreachable!(),
        };
        stream.write_all(&hello).await.unwrap();
        if accepted {
            read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT2).await;
            stream
                .write_all(&encode_file_req_ans_nofil(&candidate.file_hash))
                .await
                .unwrap();
            let mut sink = [0; 256];
            while !matches!(stream.read(&mut sink).await, Ok(0) | Err(_)) {}
        } else {
            // A mismatch must close before any HELLO reply, challenge or file request.
            assert_eq!(
                stream.read(&mut [0; 1]).await.unwrap(),
                0,
                "{attempt:?} {opcode:#x}"
            );
        }
    };
    let client = async {
        let mut probe = options(&runtime, &candidate, &secure);
        probe.hello_identity = test_download_identity();
        probe.job_token = Some(job.token);
        match attempt {
            Attempt::Probe => probe_file_from_peer(probe)
                .await
                .map(|result| matches!(result, Ed2kPeerProbeOutcome::FileNotFound)),
            Attempt::Download => download_file_from_peer(Ed2kPeerDownloadOptions {
                job_token: job.token,
                bind_ip: probe.bind_ip,
                egress_route: probe.egress_route,
                peer: &candidate,
                hello_identity: probe.hello_identity,
                hello_udp_reachability: None,
                secure_ident: &secure,
                transfer_runtime: &runtime,
                display_name: job.display_name.clone(),
                file_size: job.file_size,
                current_source_count: 0,
                timeout: probe.timeout,
                upload_context: None,
                established_context: None,
                reask_register: None,
            })
            .await
            .map(|result| result == Ed2kPeerDownloadOutcome::FileNotFound),
        }
    };
    let ((), result) =
        tokio::time::timeout(Duration::from_secs(6), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    if accepted {
        assert!(result.unwrap());
    } else {
        let error = result.unwrap_err();
        assert!(
            error.to_string().contains("expected user hash"),
            "{error:#}"
        );
        let rows = runtime
            .download_source_endpoints_after(job.token, 0, 2)
            .await
            .unwrap();
        assert!(
            rows.iter()
                .all(|row| row.user_hash == hint && row.connect_options.is_none())
        );
    }
    assert!(!runtime.is_client_banned(Some(candidate.ip), hint.as_ref()));
    assert!(!runtime.is_client_banned(None, Some(&observed)));
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
}
