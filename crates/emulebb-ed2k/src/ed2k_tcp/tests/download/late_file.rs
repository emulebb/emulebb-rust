use super::*;
use crate::ed2k_tcp::{
    Ed2kPeerFileBoundary, Ed2kPeerFileChoice, Ed2kPeerFileSelector,
    download_files_from_peer_with_selector,
};
use crate::ed2k_transfer::test_support::admit_download_job;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    Reconnect,
    Reuse,
    Refused,
    Stopped,
    Contended,
    ContendedReconnect,
    RouteChanged,
}
impl Case {
    fn reconnect(self) -> bool {
        matches!(self, Self::Reconnect | Self::ContendedReconnect)
    }
    fn contended(self) -> bool {
        matches!(self, Self::Contended | Self::ContendedReconnect)
    }
}

struct Offer {
    route_current: bool,
    endpoint: SocketAddr,
    boundary: Ed2kPeerFileBoundary,
    choice: std::sync::Mutex<Option<Ed2kPeerFileChoice>>,
}

impl Ed2kPeerFileSelector for Offer {
    fn route_current(&self, _: SocketAddr, _: [u8; 16]) -> bool {
        self.route_current
    }
    fn select(
        &self,
        peer: SocketAddr,
        identity: [u8; 16],
        boundary: Ed2kPeerFileBoundary,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Ed2kPeerFileChoice>> + Send + '_>>
    {
        assert_eq!(peer, self.endpoint);
        assert_eq!(identity, [0x42; 16]);
        assert_eq!(boundary, self.boundary);
        let choice = self
            .choice
            .lock()
            .unwrap()
            .take()
            .expect("one eligible switch");
        Box::pin(std::future::ready(Some(choice)))
    }
}

pub(super) struct ReverseUpload;
impl Ed2kPeerFileSelector for ReverseUpload {
    fn route_current(&self, _: SocketAddr, _: [u8; 16]) -> bool {
        panic!("unexpected reverse upload switch")
    }
    fn select(
        &self,
        _: SocketAddr,
        _: [u8; 16],
        _: Ed2kPeerFileBoundary,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Ed2kPeerFileChoice>> + Send + '_>>
    {
        panic!("a granted reverse upload must keep its connection")
    }
}

#[tokio::test]
async fn late_file_uses_one_greeting_for_two_verified_downloads() {
    assert_eq!(run(Case::Reconnect).await, 2);
    assert_eq!(run(Case::Reuse).await, 1);
}

#[tokio::test]
async fn late_file_refusal_and_stop_preserve_the_completed_file() {
    run(Case::Refused).await;
    run(Case::Stopped).await;
    run(Case::RouteChanged).await;
}

#[tokio::test]
async fn late_file_after_empty_grant_keeps_the_original_lease_and_retry_outcome() {
    assert_eq!(run(Case::ContendedReconnect).await, 2);
    assert_eq!(run(Case::Contended).await, 1);
}

async fn run(case: Case) -> usize {
    tokio::time::timeout(Duration::from_secs(15), exercise(case))
        .await
        .expect("bounded late file negotiation")
}

async fn exercise(case: Case) -> usize {
    let root = unique_test_dir("late-file-switch");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let secure = test_peer_secure_ident();
    let a = vec![0x5a; 32_768];
    let b = vec![0x6b; 32_768];
    let size = a.len() as u64;
    let first = Ed2kHash::from_bytes(Md4::digest(&a).into());
    let second = Ed2kHash::from_bytes(Md4::digest(&b).into());
    let primary = admit_download_job(&runtime, first, "one.bin".into(), size);
    runtime.ensure_job(&primary).await.unwrap();
    let _held = if case.contended() {
        Some(
            runtime
                .lease_next_download_block(
                    primary.token,
                    "127.0.0.9:4662".parse().unwrap(),
                    None,
                    None,
                    1000,
                    &CancellationToken::new(),
                )
                .await
                .unwrap()
                .into_lease()
                .unwrap(),
        )
    } else {
        None
    };
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let source = test_download_source(first, endpoint.port());
    let other = test_download_source(second, endpoint.port());
    let cancel = CancellationToken::new();
    let offer = Offer {
        route_current: case != Case::RouteChanged,
        endpoint,
        boundary: if case.contended() {
            Ed2kPeerFileBoundary::Contended
        } else {
            Ed2kPeerFileBoundary::Completed
        },
        choice: std::sync::Mutex::new(None),
    };
    let (loan, owner) = tokio::sync::watch::channel(false);
    let reservation = crate::ed2k_tcp::Ed2kPeerFileReservation::default();
    let started = std::time::Instant::now();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        start_plain_download_session(&mut stream, endpoint, &secure).await;
        let mut greetings = 1;
        let first_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            first_request[0],
            first_request[5],
            &first_request[6..],
            &first,
            size,
            false,
        );
        // Admit the other execution after the initial request. Keep the
        // answer gated until it owns storage, so a simultaneous metadata
        // write cannot turn this wire test into a capacity race.
        let target = admit_download_job(&runtime, second, "two.bin".into(), size);
        runtime.ensure_job(&target).await.unwrap();
        let permit = runtime
            .download_source_permit(target.token, second, size)
            .await
            .unwrap()
            .unwrap();
        let ready = std::time::Instant::now();
        *offer.choice.lock().unwrap() = Some(Ed2kPeerFileChoice {
            file: Ed2kPeerDownloadFile {
                job_token: target.token,
                file_hash: second,
                display_name: "two.bin".into(),
                file_size: size,
                current_source_count: 1,
            },
            cancel: [CancellationToken::new(), cancel.clone()],
            loan,
            reservation: reservation.clone(),
            permit,
        });
        stream
            .write_all(&encode_startup_multipacket_ext2_answer(
                &first, size, "one.bin", false,
            ))
            .await
            .unwrap();
        if case.contended() {
            assert_eq!(read_packet(&mut stream).await[5], OP_STARTUPLOADREQ);
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
        } else {
            let (hash, ranges) = accept_upload_and_read_parts_request(&mut stream, false).await;
            assert_eq!((hash, ranges[0]), (first, (0, size)));
            stream
                .write_all(&encode_sending_part(&first, 0, size, &a, false).unwrap())
                .await
                .unwrap();
        }
        if case.reconnect() {
            if case.contended() {
                assert_eq!(read_packet(&mut stream).await[5], OP_CANCELTRANSFER);
            }
            drop(stream);
            (stream, _) = listener.accept().await.unwrap();
            start_plain_download_session(&mut stream, endpoint, &secure).await;
            greetings += 1;
        } else {
            let packet = read_packet(&mut stream).await;
            assert_eq!(
                packet,
                encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[])
            );
        }
        if case == Case::RouteChanged {
            let mut byte = [0];
            assert!(matches!(stream.read(&mut byte).await, Ok(0) | Err(_)));
            return (target.token, greetings, None);
        }
        let request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2_with_source_exchange(
            request[0],
            request[5],
            &request[6..],
            &second,
            size,
            false,
            false,
        );
        let mut first_payload = None;
        match case {
            Case::Stopped => {
                cancel.cancel();
                let mut byte = [0];
                assert!(matches!(stream.read(&mut byte).await, Ok(0) | Err(_)));
            }
            Case::Refused => {
                stream
                    .write_all(&encode_file_req_ans_nofil(&second))
                    .await
                    .unwrap();
            }
            _ => {
                stream
                    .write_all(&encode_startup_multipacket_ext2_answer(
                        &second, size, "two.bin", false,
                    ))
                    .await
                    .unwrap();
                // A new STARTUPLOADREQ is mandatory even on a reused socket.
                let (hash, ranges) = accept_upload_and_read_parts_request(&mut stream, false).await;
                assert_eq!((hash, ranges[0]), (second, (0, size)));
                first_payload = Some(ready.elapsed());
                stream
                    .write_all(&encode_sending_part(&second, 0, size, &b, false).unwrap())
                    .await
                    .unwrap();
            }
        }
        (target.token, greetings, first_payload)
    };
    let client = async {
        let options = |job_token, second: bool| Ed2kPeerDownloadOptions {
            job_token,
            bind_ip: test_bind_ip(),
            egress_route: crate::networking::EgressRoute::StrictInterface,
            peer: if second { &other } else { &source },
            hello_identity: test_download_identity(),
            hello_udp_reachability: None,
            secure_ident: &secure,
            transfer_runtime: &runtime,
            display_name: if second { "two.bin" } else { "one.bin" }.into(),
            file_size: size,
            current_source_count: 1,
            timeout: Duration::from_secs(4),
            upload_context: None,
            established_context: None,
            reask_register: None,
        };
        let mut report = download_files_from_peer_with_selector(
            options(primary.token, false),
            Vec::new(),
            (!case.reconnect()).then_some(&offer as &dyn Ed2kPeerFileSelector),
        )
        .await
        .unwrap();
        assert!(report.terminal_error.is_none(), "{report:?}");
        if case.reconnect() {
            let target = offer.choice.lock().unwrap().take().unwrap().file.job_token;
            let retry = download_files_from_peer(options(target, true), Vec::new())
                .await
                .unwrap();
            assert!(retry.terminal_error.is_none(), "{retry:?}");
            report.file_outcomes.extend(retry.file_outcomes);
        }
        report.file_outcomes
    };
    let ((target, greetings, first_payload), results) = tokio::join!(peer, client);
    assert!(owner.has_changed().is_err());
    assert_eq!(reservation.close(), *owner.borrow());
    assert_eq!(
        *owner.borrow(),
        !case.reconnect() && case != Case::RouteChanged
    );
    if case == Case::RouteChanged {
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].outcome, Ed2kPeerDownloadOutcome::Completed);
        assert!(!runtime.manifest(target).await.unwrap().completed);
        return greetings;
    }
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].job_token, primary.token);
    assert_eq!(results[1].job_token, target);
    let a_done = !case.contended();
    assert_eq!(
        results[0].outcome,
        if a_done {
            Ed2kPeerDownloadOutcome::Completed
        } else {
            Ed2kPeerDownloadOutcome::AcceptedButIncomplete
        }
    );
    let expected = match case {
        Case::Refused => Ed2kPeerDownloadOutcome::FileNotFound,
        Case::Stopped => Ed2kPeerDownloadOutcome::AcceptedButIncomplete,
        _ => Ed2kPeerDownloadOutcome::Completed,
    };
    assert_eq!(results[1].outcome, expected);
    if case.contended() {
        assert_eq!(runtime.requested_download_parts(primary.token).len(), 1);
        // The original qualified provider still has its exact lease.
        // Feed its response into the ordinary verifier after the switch.
        runtime
            .store_piece_data(primary.token, 0, &a)
            .await
            .unwrap();
    }
    for (token, payload, done) in [
        (primary.token, a, true),
        (target, b, expected == Ed2kPeerDownloadOutcome::Completed),
    ] {
        assert_eq!(runtime.manifest(token).await.unwrap().completed, done);
        if done {
            assert_eq!(
                tokio::fs::read(runtime.payload_path(token.job_id).unwrap())
                    .await
                    .unwrap(),
                payload
            );
        }
    }
    eprintln!(
        "late-file case={case:?} connections={greetings} greetings={greetings} switches={} target_ready_to_send={first_payload:?} verified_elapsed={:?}",
        usize::from(!case.reconnect()),
        started.elapsed()
    );
    greetings
}
