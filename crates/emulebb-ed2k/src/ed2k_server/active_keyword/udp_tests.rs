use std::{net::Ipv4Addr, time::Duration};

use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;

use super::{
    Ed2kRuntimeConfig, Ed2kUdpKeywordSearchOptions, SearchCriteria, search_keyword_udp_servers,
};

fn options<'a>(
    config: &'a Ed2kRuntimeConfig,
    criteria: &'a SearchCriteria,
    cancel: &'a CancellationToken,
) -> Ed2kUdpKeywordSearchOptions<'a> {
    Ed2kUdpKeywordSearchOptions {
        bind_ip: Ipv4Addr::LOCALHOST,
        config,
        excluded_endpoint: None,
        dead_server_endpoints: &[],
        query: "sample",
        criteria,
        result_sink: None,
        progress_sink: None,
        cancel,
    }
}

fn udp_keyword_destinations(flags: &[u32]) -> (Ed2kRuntimeConfig, Vec<std::net::UdpSocket>) {
    let mut sockets = Vec::new();
    let mut config = Ed2kRuntimeConfig::default();
    for &udp_flags in flags {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        config.server_entries.push(crate::config::Ed2kServerEntry {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port: socket.local_addr().unwrap().port() - 4,
            udp_flags,
            ..Default::default()
        });
        sockets.push(socket);
    }
    (config, sockets)
}

#[tokio::test(start_paused = true)]
async fn udp_keyword_search_preserves_size_leaves_on_the_wire() {
    for bound in [u64::from(u32::MAX), 1 << 32, 8 << 30] {
        for minimum in [true, false] {
            let criteria = SearchCriteria {
                min_size: minimum.then_some(bound),
                max_size: (!minimum).then_some(bound),
                ..SearchCriteria::default()
            };
            // Neither, EXT_GETFILES, LARGEFILES, both.
            let (config, servers) = udp_keyword_destinations(&[0, 0x02, 0x100, 0x102]);
            let progress = std::sync::Mutex::new(Vec::new());
            let record = |done, total| {
                progress
                    .lock()
                    .unwrap()
                    .push((done, total, TokioInstant::now()));
            };
            let cancel = CancellationToken::new();
            let mut request = options(&config, &criteria, &cancel);
            request.progress_sink = Some(&record);
            let results = search_keyword_udp_servers(request).await.unwrap();
            assert!(results.is_empty());
            let wide = bound > u64::from(u32::MAX);
            for (i, server) in servers.iter().enumerate() {
                let mut buf = [0; 128];
                let received = server.recv(&mut buf);
                if wide && i < 2 {
                    if let Ok(n) = received {
                        panic!(
                            "legacy destination {i} changed {bound} (min={minimum}): {:02x?}",
                            &buf[..n]
                        );
                    }
                    assert_eq!(received.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
                    continue;
                }
                let opcode = [0x98, 0x92, 0x98, 0x90][i];
                let mut want = vec![0xe3, opcode];
                if opcode == 0x90 {
                    want.extend_from_slice(&[1, 0, 0, 0, 0x89, 0x0e, 1]);
                }
                want.extend_from_slice(b"\x00\x00\x01\x06\x00sample");
                if wide {
                    want.push(8);
                    want.extend_from_slice(&bound.to_le_bytes());
                } else {
                    want.push(3);
                    want.extend_from_slice(&u32::MAX.to_le_bytes());
                }
                want.extend_from_slice(&[if minimum { 3 } else { 4 }, 1, 0, 2]);
                assert_eq!(
                    &buf[..received.unwrap()],
                    want,
                    "{bound} {minimum} server={i}"
                );
            }
            let visits = progress.into_inner().unwrap();
            let first = visits.first().unwrap();
            let last = visits.last().unwrap();
            assert_eq!((first.0, first.1), (0, 4));
            assert_eq!((last.0, last.1), (4, 4));
            assert!(visits.windows(2).all(|v| v[0].0 <= v[1].0 && v[1].1 == 4));
            assert!(last.2 - first.2 >= Duration::from_millis(4 * 750));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn udp_keyword_search_incompatible_walk_has_no_tail_or_sends() {
    let criteria = SearchCriteria {
        min_size: Some(1),
        max_size: Some(8 << 30),
        min_complete_sources: Some(3),
        ..SearchCriteria::default()
    };
    let (config, servers) = udp_keyword_destinations(&[0, 2]);
    let cancel = CancellationToken::new();
    let progress = std::sync::Mutex::new(Vec::new());
    let record = |done, total| progress.lock().unwrap().push((done, total));
    let mut request = options(&config, &criteria, &cancel);
    request.progress_sink = Some(&record);
    let started = TokioInstant::now();
    assert!(
        search_keyword_udp_servers(request)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(progress.into_inner().unwrap(), [(0, 2), (2, 2)]);
    assert_eq!(started.elapsed(), Duration::ZERO);
    for server in servers {
        assert_eq!(
            server.recv(&mut [0; 64]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test(start_paused = true)]
async fn udp_keyword_search_cancel_during_skip_stops_before_next_server() {
    let criteria = SearchCriteria {
        min_size: Some(1 << 32),
        ..SearchCriteria::default()
    };
    let (config, servers) = udp_keyword_destinations(&[2, 0x102]);
    let cancel = CancellationToken::new();
    let started = TokioInstant::now();
    let (result, ()) = tokio::join!(
        search_keyword_udp_servers(options(&config, &criteria, &cancel)),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        },
    );
    assert!(result.unwrap().is_empty());
    assert!(started.elapsed() < super::UDP_KEYWORD_SERVER_WALK_INTERVAL);
    for server in servers {
        assert_eq!(
            server.recv(&mut [0; 64]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn udp_keyword_search_wide_max_accepts_small_results_only_from_queried_servers() {
    let criteria = SearchCriteria {
        max_size: Some(8 << 30),
        ..SearchCriteria::default()
    };
    // Two permitted endpoints on the same IP make selection rely on the exact
    // queried port. A skipped endpoint should not be added to that allowlist.
    let (config, servers) = udp_keyword_destinations(&[0x102, 2, 0x100]);
    let [first, skipped, last]: [_; 3] = servers.try_into().unwrap();
    let last = tokio::net::UdpSocket::from_std(last).unwrap();
    let cancel = CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let mut request = options(&config, &criteria, &cancel);
    request.result_sink = Some(tx);
    let (result, ()) = tokio::join!(search_keyword_udp_servers(request), async {
        let mut buf = [0; 96];
        let (n, target) = tokio::time::timeout(Duration::from_secs(10), last.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &[0xe3, 0x98]);
        assert_eq!(&buf[n - 13..n], &[8, 0, 0, 0, 0, 2, 0, 0, 0, 4, 1, 0, 2]);
        assert!(first.recv(&mut buf).is_ok());
        assert_eq!(
            skipped.recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let mut reply = vec![0xe3, 0x99];
        reply.extend_from_slice(&[0x44; 16]);
        reply.extend_from_slice(&0x0102_0304_u32.to_le_bytes());
        reply.extend_from_slice(&4662_u16.to_le_bytes());
        reply.extend_from_slice(&2_u32.to_le_bytes());
        reply.extend_from_slice(b"\x02\x01\x00\x01\x0a\x00sample.pdf");
        reply.extend_from_slice(&[3, 1, 0, 2, 42, 0, 0, 0]);
        skipped.send_to(&reply, target).unwrap();
        reply[2] = 0x55;
        last.send_to(&reply, target).await.unwrap();
        let observed = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        cancel.cancel();
        assert_eq!(observed.file.file_hash.0[0], 0x55);
        assert_eq!(observed.file.file_name.as_deref(), Some("sample.pdf"));
        assert_eq!(observed.file.file_size, Some(42));
        assert_eq!(
            observed.server_endpoint.port(),
            last.local_addr().unwrap().port() - 4
        );
    });
    assert!(result.unwrap().is_empty());
}
