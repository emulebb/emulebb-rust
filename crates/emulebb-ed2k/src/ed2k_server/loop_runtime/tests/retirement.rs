use super::*;
use crate::ed2k_server::{OP_SEARCHRESULT, encode_search_request};

#[tokio::test]
async fn disconnect_releases_queued_and_capacity_blocked_commands_before_reconnect() {
    for parallel in [false, true] {
        timeout(Duration::from_secs(8), exercise_inbox_retirement(parallel))
            .await
            .expect("retirement must not depend on a future login");
    }
}

async fn exercise_inbox_retirement(parallel: bool) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let alternate = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut config = test_config(vec![endpoint.to_string()], !parallel);
    if parallel {
        config
            .server_endpoints
            .push(alternate.local_addr().unwrap().to_string());
    }
    config.reconnect_enabled = false;
    let runtime = spawn_test_server_loop_with_connect_options(
        Ed2kServerConnectPlan::new(config, Ed2kServerConnectMode::Manual),
        0,
    );
    let mut stream = accept_login_on(&listener).await;
    establish_login(&mut stream).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;

    let handle = runtime.search.clone();
    let cancel = CancellationToken::new();
    let query = |text: &'static str| {
        search_keyword_via_background_session(
            &handle,
            text,
            Default::default(),
            Duration::from_secs(30),
            &cancel,
            None,
        )
    };
    let active = query("sample active");
    tokio::pin!(active);
    tokio::select! {
        _ = &mut active => panic!("active search should still own the socket"),
        () = async {
            while read_client_frame(&mut stream).await.0 != OP_SEARCHREQUEST {}
        } => {}
    }
    // The test inbox has one slot. The third command is waiting for capacity.
    let queued = query("sample queued");
    let blocked = query("sample blocked");
    tokio::pin!(queued, blocked);
    for waiting in [&mut queued, &mut blocked] {
        tokio::select! {
            biased;
            _ = waiting => panic!("search ran ahead of the active request"),
            () = std::future::ready(()) => {}
        }
    }
    runtime.server_control.disable_and_wait().await.unwrap();
    let (first, second, third, late) =
        tokio::join!(active, queued, blocked, query("sample disabled"));
    for result in [first, second, third, late] {
        assert!(result.unwrap_err().is::<Ed2kBackgroundSearchInterrupted>());
    }

    runtime.server_control.enable();
    let mut replacement = accept_login_on(&listener).await;
    establish_login(&mut replacement).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    let invalid = query("w0 w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11")
        .await
        .unwrap_err();
    assert!(!invalid.is::<Ed2kBackgroundSearchInterrupted>());
    let (result, ()) = tokio::join!(query("sample replacement"), async {
        loop {
            let (opcode, payload) = read_client_frame(&mut replacement).await;
            if opcode == OP_SEARCHREQUEST {
                assert_eq!(
                    payload,
                    encode_search_request("sample replacement").unwrap()
                );
                break;
            }
        }
        replacement
            .write_all(&encode_packet(OP_SEARCHRESULT, &[0; 4], false).unwrap())
            .await
            .unwrap();
    });
    assert!(result.is_ok());
    stop_test_server_loop(runtime).await;
}
