use std::{net::Ipv4Addr, time::Duration};

use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;

use super::{
    Ed2kRuntimeConfig, Ed2kUdpKeywordSearchOptions, KeywordDelivery, SearchCriteria,
    search_keyword_udp_servers,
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
    let ceiling = u64::from(u32::MAX);
    for (min_size, max_size) in [
        (Some(ceiling), None),
        (None, Some(ceiling)),
        (Some(1 << 32), None),
        (None, Some(1 << 32)),
        (Some(8 << 30), None),
        (None, Some(8 << 30)),
        (Some(1), Some(1 << 32)),
        (Some(ceiling), Some(ceiling)),
        (Some(ceiling), Some(8 << 30)),
        (Some(5 << 30), Some(8 << 30)),
    ] {
        let criteria = SearchCriteria {
            min_size,
            max_size,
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
        assert!(results.results.is_empty());
        assert_eq!(results.failed, 0);
        assert!(!results.receive_interrupted);
        for (i, server) in servers.iter().enumerate() {
            let mut buf = [0; 128];
            let received = server.recv(&mut buf);
            if i < 2 && min_size.is_some_and(|size| size > ceiling) {
                if let Ok(n) = received {
                    panic!("unsupported minimum at destination {i}: {:02x?}", &buf[..n]);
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
            if min_size.is_some() && max_size.is_some() {
                want.extend_from_slice(&[0, 0]); // AND(minimum, maximum)
            }
            for (limit, op) in [(min_size, 3), (max_size, 4)] {
                let Some(value) = limit else { continue };
                if i >= 2 && value > ceiling {
                    want.push(8);
                    want.extend_from_slice(&value.to_le_bytes());
                } else {
                    want.push(3);
                    want.extend_from_slice(
                        &u32::try_from(value.min(ceiling)).unwrap().to_le_bytes(),
                    );
                }
                want.extend_from_slice(&[op, 1, 0, 2]);
            }
            let n = received.unwrap_or_else(|err| {
                panic!("missing packet for {min_size:?}..{max_size:?} server={i}: {err}")
            });
            assert_eq!(&buf[..n], want, "{min_size:?}..{max_size:?} server={i}");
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

#[tokio::test(start_paused = true)]
async fn udp_keyword_search_incompatible_walk_has_no_tail_or_sends() {
    let criteria = SearchCriteria {
        min_size: Some(5 << 30),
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
    let report = search_keyword_udp_servers(request).await.unwrap();
    assert!(report.results.is_empty());
    assert_eq!((report.sent, report.failed), (0, 0));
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
    assert!(result.unwrap().results.is_empty());
    assert!(started.elapsed() < super::UDP_KEYWORD_SERVER_WALK_INTERVAL);
    for server in servers {
        assert_eq!(
            server.recv(&mut [0; 64]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

async fn check_size_replies(min_size: u64, expect_legacy: bool) {
    let criteria = SearchCriteria {
        min_size: Some(min_size),
        max_size: Some(8 << 30),
        ..SearchCriteria::default()
    };
    // All endpoints share an IP. Only the ports actually queried own replies.
    let (config, servers) = udp_keyword_destinations(&[0x102, 2, 0x100]);
    let [first, legacy, last]: [_; 3] = servers.try_into().unwrap();
    let last = tokio::net::UdpSocket::from_std(last).unwrap();
    let cancel = CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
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
        let received = legacy.recv(&mut buf);
        if expect_legacy {
            let n = received.expect("EXT_GETFILES can still return small files");
            assert_eq!(&buf[..2], &[0xe3, 0x92]);
            assert_eq!(&buf[n - 9..n], &[3, 255, 255, 255, 255, 4, 1, 0, 2]);
        } else {
            assert_eq!(received.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
        let mut reply = vec![0xe3, 0x99];
        reply.extend_from_slice(&[0x44; 16]);
        reply.extend_from_slice(&0x0102_0304_u32.to_le_bytes());
        reply.extend_from_slice(&4662_u16.to_le_bytes());
        reply.extend_from_slice(&2_u32.to_le_bytes());
        reply.extend_from_slice(b"\x02\x01\x00\x01\x0a\x00sample.pdf");
        if expect_legacy {
            reply.extend_from_slice(&[3, 1, 0, 2, 42, 0, 0, 0]);
        } else {
            // Even a matching 5 GiB row from a skipped port must be ignored.
            reply.extend_from_slice(&[0x0b, 1, 0, 2]);
            reply.extend_from_slice(&(5u64 << 30).to_le_bytes());
        }
        legacy.send_to(&reply, target).unwrap();
        reply[2] = 0x55;
        last.send_to(&reply, target).await.unwrap();
    });

    // Let the complete response window drain before counting an ignored reply.
    let mut delivered = Vec::new();
    while let Ok(row) = rx.try_recv() {
        assert_eq!(row.file.file_name.as_deref(), Some("sample.pdf"));
        delivered.push((
            row.file.file_hash.0[0],
            row.server_endpoint.port(),
            row.file.file_size,
        ));
    }
    assert_eq!(result.unwrap().results.len(), delivered.len());
    delivered.sort_unstable();
    let large_port = last.local_addr().unwrap().port() - 4;
    if expect_legacy {
        assert_eq!(
            delivered,
            [
                (0x44, legacy.local_addr().unwrap().port() - 4, Some(42)),
                (0x55, large_port, Some(42)),
            ]
        );
    } else {
        assert_eq!(delivered, [(0x55, large_port, Some(5 << 30))]);
    }
}

#[tokio::test]
async fn udp_keyword_search_wide_max_accepts_small_results_from_both_servers() {
    check_size_replies(1, true).await;
}

#[tokio::test]
async fn udp_keyword_search_wide_min_ignores_answers_from_a_skipped_port() {
    check_size_replies(1 << 32, false).await;
}

fn keyword_reply() -> Vec<u8> {
    let mut packet = vec![0xE3, 0x99];
    packet.extend([0x44; 16]);
    packet.extend(0x0102_0304_u32.to_le_bytes());
    packet.extend(4662_u16.to_le_bytes());
    packet.extend(0_u32.to_le_bytes());
    packet
}

#[tokio::test(start_paused = true)]
async fn udp_keyword_search_counts_real_sends_and_resolution_failures() {
    let cancel = CancellationToken::new();
    let criteria = SearchCriteria::default();
    for (destinations, failures) in [(1, 1), (2, 1), (2, 0)] {
        let (mut config, servers) = udp_keyword_destinations(&vec![0; destinations]);
        for entry in config.server_entries.iter_mut().take(failures) {
            entry.host = "unresolvable.invalid".into();
        }
        let progress = std::sync::Mutex::new(Vec::new());
        let record = |done, total| progress.lock().unwrap().push((done, total));
        let mut request = options(&config, &criteria, &cancel);
        request.progress_sink = Some(&record);
        let start = TokioInstant::now();
        let report = super::search_keyword_udp_servers_with(
            request,
            KeywordDelivery::Collect,
            async |entry: &super::ConfiguredServerEntry, ip: Ipv4Addr, _: &Ed2kRuntimeConfig| {
                anyhow::ensure!(
                    entry.host != "unresolvable.invalid",
                    "controlled DNS failure"
                );
                Ok(super::ResolvedServerEntry {
                    entry: entry.clone(),
                    ip,
                    udp_obfuscation_enabled: false,
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(
            (report.sent, report.failed),
            (destinations - failures, failures)
        );
        assert!(report.results.is_empty());
        assert!(!report.receive_interrupted);
        assert_eq!(
            progress.into_inner().unwrap().last(),
            Some(&(destinations, destinations))
        );
        if report.sent == 0 {
            assert_eq!(
                start.elapsed(),
                Duration::ZERO,
                "no reply window for unsent queries"
            );
        }
        for (index, socket) in servers.iter().enumerate() {
            assert_eq!(socket.recv(&mut [0; 64]).is_ok(), index >= failures);
        }
    }
}

#[tokio::test]
async fn udp_keyword_search_keeps_replies_when_another_dispatch_fails() {
    let (config, sockets) = udp_keyword_destinations(&[0, 0]);
    let [first, failed]: [_; 2] = sockets.try_into().unwrap();
    let first = tokio::net::UdpSocket::from_std(first).unwrap();
    let failed_port = failed.local_addr().unwrap().port() - 4;
    let criteria = SearchCriteria::default();
    let cancel = CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut request = options(&config, &criteria, &cancel);
    request.result_sink = Some(tx);
    let search = super::search_keyword_udp_servers_with(
        request,
        KeywordDelivery::Collect,
        async |entry: &super::ConfiguredServerEntry, ip: Ipv4Addr, _: &Ed2kRuntimeConfig| {
            anyhow::ensure!(entry.port != failed_port, "controlled DNS failure");
            Ok(super::ResolvedServerEntry {
                entry: entry.clone(),
                ip,
                udp_obfuscation_enabled: false,
            })
        },
    );
    let (result, ()) = tokio::join!(search, async {
        let mut buf = [0; 64];
        let (_, from) = tokio::time::timeout(Duration::from_secs(5), first.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        first.send_to(&keyword_reply(), from).await.unwrap();
    });
    let report = result.unwrap();
    assert_eq!((report.sent, report.failed), (1, 1));
    assert_eq!(report.results.len(), 1);
    assert_eq!(rx.try_recv().unwrap().file.file_hash.0, [0x44; 16]);
    assert!(!report.receive_interrupted);
    assert_eq!(
        failed.recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn udp_keyword_search_stream_requires_a_result_sink() {
    let (config, sockets) = udp_keyword_destinations(&[0]);
    let criteria = SearchCriteria::default();
    let cancel = CancellationToken::new();
    let error = options(&config, &criteria, &cancel)
        .stream()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("requires a result sink"));
    assert_eq!(
        sockets[0].recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn udp_keyword_search_streams_bursts_without_retaining_rows() {
    check_keyword_stream(false).await;
}

#[tokio::test]
async fn udp_keyword_search_stream_reports_a_closed_consumer() {
    check_keyword_stream(true).await;
}

async fn check_keyword_stream(close_after_first: bool) {
    let (config, sockets) = udp_keyword_destinations(&[0]);
    let [server]: [_; 1] = sockets.try_into().unwrap();
    let server = tokio::net::UdpSocket::from_std(server).unwrap();
    let criteria = SearchCriteria::default();
    let cancel = CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut request = options(&config, &criteria, &cancel);
    request.result_sink = Some(tx);
    let peer = async move {
        let (_, from) = server.recv_from(&mut [0; 64]).await.unwrap();
        let mut endpoint = server.local_addr().unwrap();
        endpoint.set_port(endpoint.port() - 4);
        // Acknowledge each burst before sending the next datagram. The one-row
        // channel must drain in order even within a chained reply.
        'bursts: for start in [1_u8, 33, 65] {
            let mut packet = Vec::new();
            for marker in start..start + 32 {
                let mut row = keyword_reply();
                row[2..18].fill(marker);
                packet.extend(row);
            }
            server.send_to(&packet, from).await.unwrap();
            for marker in start..start + 32 {
                let observation = rx.recv().await.unwrap();
                assert_eq!(observation.server_endpoint, endpoint);
                assert_eq!(observation.file.file_hash.0, [marker; 16]);
                if close_after_first {
                    rx.close();
                    break 'bursts;
                }
            }
        }
        // All real socket traffic has arrived. Advance only the quiet window.
        tokio::time::pause();
        assert!(rx.recv().await.is_none());
    };
    let (report, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(request.stream(), peer)
    })
    .await
    .expect("streaming search stalled on the bounded result sink");
    let report = report.unwrap();
    assert_eq!((report.sent, report.failed), (1, 0));
    assert_eq!(report.receive_interrupted, close_after_first);
    assert_eq!(report.results.capacity(), 0);
}

#[tokio::test(start_paused = true)]
async fn keyword_walk_keeps_its_tick_and_tail_through_a_reset() {
    use crate::ed2k_server::udp_runtime::search_tests::{Notifications, servers};
    let queried = servers();
    for grace in [None, Some(super::UDP_KEYWORD_RESPONSE_GRACE)] {
        let socket = Notifications::then_reply(keyword_reply());
        let mut results = Vec::new();
        let start = TokioInstant::now();
        let deadline = start + grace.unwrap_or(super::UDP_KEYWORD_SERVER_WALK_INTERVAL);
        let error = super::drain_keyword_udp_responses(
            &socket,
            &queried,
            deadline,
            grace,
            None,
            Some(&mut results),
            &CancellationToken::new(),
        )
        .await;
        assert!(error.is_none());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].server_endpoint, queried[1].base_endpoint());
        let extra = TokioInstant::now()
            .checked_duration_since(deadline)
            .expect("tick cut short");
        if grace.is_some() {
            assert!(
                extra >= Duration::from_millis(25),
                "valid reply must renew the tail"
            );
            assert!(extra < Duration::from_millis(100));
        } else {
            assert!(extra < Duration::from_millis(5));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn keyword_reset_backoff_respects_deadline_and_cancellation() {
    use crate::ed2k_server::udp_runtime::search_tests::{Notifications, servers};
    for stop in [false, true] {
        let cancel = CancellationToken::new();
        let queried = servers();
        let socket = Notifications::failing(std::io::ErrorKind::ConnectionReset);
        let mut results = Vec::new();
        let start = TokioInstant::now();
        let window = Duration::from_millis(45);
        let drain = super::drain_keyword_udp_responses(
            &socket,
            &queried,
            start + window,
            Some(super::UDP_KEYWORD_RESPONSE_GRACE),
            None,
            Some(&mut results),
            &cancel,
        );
        let (error, ()) = tokio::join!(drain, async {
            if stop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                cancel.cancel();
            }
        });
        assert!(error.is_none());
        assert_eq!(start.elapsed() < window, stop);
        assert!(start.elapsed() < window + Duration::from_millis(5));
    }
}

#[tokio::test(start_paused = true)]
async fn keyword_cancel_releases_a_full_result_sink_without_retracting_the_prefix() {
    use crate::ed2k_server::udp_runtime::search_tests::{Notifications, servers};
    let mut packet = keyword_reply();
    packet.extend(keyword_reply());
    let socket = Notifications::then_reply(packet);
    let queried = servers();
    let cancel = CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut results = Vec::new();
    let drain = super::drain_keyword_udp_responses(
        &socket,
        &queried,
        TokioInstant::now() + Duration::from_secs(5),
        None,
        Some(&tx),
        Some(&mut results),
        &cancel,
    );
    let (error, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(drain, async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(tx.capacity(), 0);
            cancel.cancel();
        })
    })
    .await
    .expect("cancellation must wake a blocked result sender");
    assert!(error.is_none());
    assert_eq!(results.len(), 1);
    assert_eq!(rx.try_recv().unwrap().file.file_hash.0, [0x44; 16]);
    assert!(rx.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn keyword_cancel_releases_dns_before_the_next_search_and_never_sends_late() {
    let (mut config, servers) = udp_keyword_destinations(&[0]);
    config.server_entries[0].host = "sample.invalid".into();
    let criteria = SearchCriteria::default();
    let cancel = CancellationToken::new();
    let started = tokio::sync::Notify::new();
    let release = tokio::sync::Notify::new();
    let resolve =
        async |entry: &super::ConfiguredServerEntry, ip: Ipv4Addr, _: &Ed2kRuntimeConfig| {
            started.notify_one();
            release.notified().await;
            Ok(super::ResolvedServerEntry {
                entry: entry.clone(),
                ip,
                udp_obfuscation_enabled: false,
            })
        };
    let search = super::search_keyword_udp_servers_with(
        options(&config, &criteria, &cancel),
        KeywordDelivery::Collect,
        &resolve,
    );
    tokio::pin!(search);
    tokio::select! {
        () = started.notified() => {}
        _ = &mut search => panic!("search must wait for the configured host"),
        () = tokio::time::sleep(Duration::from_secs(1)) => panic!("resolver was never polled"),
    }
    cancel.cancel();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut search)
            .await
            .expect("cancel must release a stalled lookup")
            .unwrap()
            .results
            .is_empty()
    );

    let (next, destinations) = udp_keyword_destinations(&[0]);
    let live = CancellationToken::new();
    search_keyword_udp_servers(options(&next, &criteria, &live))
        .await
        .unwrap();
    assert!(destinations[0].recv(&mut [0; 64]).is_ok());
    release.notify_one();
    tokio::task::yield_now().await;
    assert_eq!(
        servers[0].recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // An uncancelled walk can consume the now-ready answer and reach the same port.
    tokio::time::timeout(
        Duration::from_secs(10),
        super::search_keyword_udp_servers_with(
            options(&config, &criteria, &live),
            KeywordDelivery::Collect,
            &resolve,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(servers[0].recv(&mut [0; 64]).is_ok());
}

#[tokio::test(start_paused = true)]
async fn keyword_cancel_wins_when_resolution_and_dispatch_are_both_ready() {
    let (config, servers) = udp_keyword_destinations(&[0]);
    let criteria = SearchCriteria::default();
    let cancel = CancellationToken::new();
    let result = super::search_keyword_udp_servers_with(
        options(&config, &criteria, &cancel),
        KeywordDelivery::Collect,
        async |entry: &super::ConfiguredServerEntry, ip: Ipv4Addr, _: &Ed2kRuntimeConfig| {
            cancel.cancel();
            Ok(super::ResolvedServerEntry {
                entry: entry.clone(),
                ip,
                udp_obfuscation_enabled: false,
            })
        },
    )
    .await
    .unwrap();
    assert!(result.results.is_empty());
    assert!(cancel.is_cancelled());
    assert_eq!(
        servers[0].recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
