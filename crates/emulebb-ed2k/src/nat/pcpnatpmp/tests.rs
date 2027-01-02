use std::{collections::BTreeSet, io::ErrorKind, net::UdpSocket};

use super::*;

fn fingerprint(endpoint: SocketAddrV4) -> MappingFingerprint {
    MappingFingerprint {
        source_ip: Ipv4Addr::LOCALHOST,
        selection: ServerSelection::Explicit(endpoint),
        mappings: vec![
            MappingSpec {
                name: "ed2k_tcp".into(),
                protocol: TransportProtocol::Tcp,
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 41000)),
                exposure: MappingExposure::Required,
                preferred_external_port: None,
            },
            MappingSpec {
                name: "kad_udp".into(),
                protocol: TransportProtocol::Udp,
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 41001)),
                exposure: MappingExposure::Preferred,
                preferred_external_port: None,
            },
        ],
    }
}

#[test]
fn failed_native_flow_uses_a_fresh_request_after_the_recovery_deadline() {
    for error_code in [11, 12] {
        // CANNOT_PROVIDE_EXTERNAL, ADDRESS_MISMATCH
        exercise_failed_renewal(error_code, false);
    }
}

#[test]
fn matched_gateway_restart_retires_udp_even_on_a_denied_tcp_renewal() {
    exercise_failed_renewal(2, true);
}

type PcpEvent = (u8, u8, bool, [u8; 12]);

fn with_pcp_gateway(
    mut before_reply: impl FnMut(u8, u8, bool) -> (u8, u8) + Send + 'static,
    run: impl FnOnce(MappingFingerprint, &std::sync::atomic::AtomicU8),
) -> Vec<PcpEvent> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let SocketAddr::V4(endpoint) = socket.local_addr().unwrap() else {
        unreachable!()
    };
    let phase = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let router_phase = Arc::clone(&phase);
    let (stop, stopped) = mpsc::channel::<()>();
    let router = thread::spawn(move || {
        let mut events = Vec::new();
        let mut buf = [0_u8; 1100];
        while matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            let (size, addr) = match socket.recv_from(&mut buf) {
                Ok(received) => received,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err) => panic!("local PCP socket: {err}"),
            };
            if size < 60 || buf[..2] != [2, 1] {
                continue;
            }
            let phase = router_phase.load(Ordering::SeqCst);
            let protocol = buf[36];
            let deleting = buf[4..8] == [0; 4];
            let nonce: [u8; 12] = buf[24..36].try_into().unwrap();
            events.push((phase, protocol, deleting, nonce));
            buf[1] |= 128;
            let (error, epoch) = before_reply(phase, protocol, deleting);
            buf[3] = error;
            buf[8..24].fill(0);
            buf[11] = epoch;
            let external: u16 = if phase >= 2 && protocol == 6 {
                45001
            } else {
                45000
            };
            buf[42..44].copy_from_slice(&external.to_be_bytes());
            buf[44..54].fill(0);
            buf[54..60].copy_from_slice(&[255, 255, 203, 0, 113, 9]);
            socket.send_to(&buf[..size], addr).unwrap();
        }
        events
    });
    run(fingerprint(endpoint), &phase);
    stop.send(()).unwrap();
    router.join().unwrap()
}

#[test]
fn retirement_during_pcp_tcp_add_releases_the_grant_without_opening_udp() {
    let mut owner = WorkerState::default();
    let stopping = owner.stopping.clone();
    let events = with_pcp_gateway(
        move |_, protocol, deleting| {
            // Retire after the request left the worker, before its grant
            // can return. The control route is still safe for cleanup.
            if protocol == 6 && !deleting {
                stopping.request();
            }
            (0, 1)
        },
        |request, _| {
            let config = NatConfig {
                discovery_timeout_secs: 2,
                ..NatConfig::default()
            };
            let error = reconcile_selected(&mut owner, &config, request).unwrap_err();
            assert!(error.is::<crate::nat::MappingStopped>(), "{error:#}");
            assert!(owner.active.is_empty());
        },
    );
    let first = events.first().expect("expected the TCP mapping request");
    assert!(!first.2);
    assert!(
        events
            .iter()
            .all(|event| event.1 == 6 && event.3 == first.3),
        "{events:?}"
    );
    assert!(events.last().unwrap().2, "expected TCP release: {events:?}");
}

fn exercise_failed_renewal(error_code: u8, restart: bool) {
    let events = with_pcp_gateway(
        move |phase, protocol, deleting| {
            let code = if phase == 1 && protocol == 6 && !deleting {
                error_code
            } else {
                0
            };
            let epoch = if restart && phase == 0 { 90 } else { 1 };
            (code, epoch)
        },
        |mut request, phase| {
            request.mappings[1].local_addr.set_port(41000);
            let config = NatConfig {
                discovery_timeout_secs: 1,
                external_ip_override: Some("192.0.2.1".into()),
                ..NatConfig::default()
            };
            let mut owner = WorkerState::default();
            let first = reconcile_selected(&mut owner, &config, request.clone()).unwrap();
            assert_eq!(
                first.mappings[0].external_addr,
                "203.0.113.9:45000".parse().unwrap()
            );
            assert_eq!(first.gateway.external_ip.as_deref(), Some("203.0.113.9"));
            phase.store(1, Ordering::SeqCst);
            let failure = reconcile_selected(&mut owner, &config, request.clone()).unwrap_err();
            assert_eq!(
                failure.is::<emulebb_pcpnatpmp::MappingRefusal>(),
                restart,
                "{failure:#}"
            );
            assert_eq!(owner.generation, u64::from(restart));
            assert_eq!(owner.active.is_empty(), restart);
            // The scheduler owns the delay. Simulate its next permitted attempt.
            phase.store(2, Ordering::SeqCst);
            let recovered = reconcile_selected(&mut owner, &config, request).unwrap();
            assert_eq!(recovered.mappings[0].external_addr.port(), 45001);
            assert_eq!(recovered.mappings[1].external_addr.port(), 45000);
            phase.store(3, Ordering::SeqCst);
            owner.release_all(Duration::from_secs(1));
        },
    );
    let nonce = |round, transport| {
        events
            .iter()
            .find(|e| (e.0, e.1, e.2) == (round, transport, false))
            .unwrap()
            .3
    };
    assert_ne!(nonce(0, 6), nonce(2, 6));
    assert_eq!(nonce(0, 17) != nonce(2, 17), restart);
    assert!(
        events.iter().all(|e| !e.2 || e.0 == 3),
        "late delete: {events:?}"
    );
    for proto in [6, 17] {
        assert!(
            events
                .iter()
                .any(|e| e.2 && e.1 == proto && e.3 == nonce(2, proto))
        );
    }
}

#[test]
fn delayed_nat_pmp_publication_preserves_the_original_wall_deadline() {
    let server_ip = Ipv4Addr::LOCALHOST;
    let request = fingerprint(SocketAddrV4::new(server_ip, 5351));
    // One monotonic second, ninety wall seconds since the gateway granted
    // sixty. This reply crossed a host suspend before publication.
    let wall = std::time::SystemTime::now() - Duration::from_secs(90);
    let mapping = MappingInfo {
        server_ip,
        internal_addr: SocketAddrV4::new(server_ip, 41000),
        external_addr: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 42000),
        protocol: PcpTransportProtocol::Tcp,
        expires_at: std::time::Instant::now() + Duration::from_secs(59),
        observed_wall: wall,
        expires_wall: wall + Duration::from_secs(60),
        protocol_version: emulebb_pcpnatpmp::ProtocolVersion::NatPmpV0,
        result_code: 0,
    };
    let outcome = outcome_from_infos(&request.mappings[..1], &[mapping], vec![], vec![]).unwrap();
    let status = NatStatus {
        mappings: outcome.mappings,
        ..NatStatus::default()
    };
    assert!(
        status.snapshot().mappings.is_empty(),
        "suspended grant remained current"
    );
}

#[test]
fn mismatched_preferred_gateway_or_version_cannot_displace_tcp_or_keep_old_udp() {
    use emulebb_pcpnatpmp::ProtocolVersion;
    let server_ip = Ipv4Addr::LOCALHOST;
    let request = fingerprint(SocketAddrV4::new(server_ip, 5351));
    let tcp = MappingInfo {
        server_ip,
        internal_addr: SocketAddrV4::new(server_ip, 41000),
        external_addr: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 42000),
        protocol: PcpTransportProtocol::Tcp,
        expires_at: std::time::Instant::now() + Duration::from_secs(60),
        observed_wall: std::time::SystemTime::now(),
        expires_wall: std::time::SystemTime::now() + Duration::from_secs(60),
        protocol_version: ProtocolVersion::PcpV2,
        result_code: 0,
    };
    let udp = MappingInfo {
        protocol: PcpTransportProtocol::Udp,
        internal_addr: SocketAddrV4::new(server_ip, 41001),
        external_addr: SocketAddrV4::new(*tcp.external_addr.ip(), 42001),
        ..tcp
    };
    for other in [
        MappingInfo {
            server_ip: Ipv4Addr::new(127, 0, 0, 2),
            ..udp
        },
        MappingInfo {
            protocol_version: ProtocolVersion::NatPmpV0,
            ..udp
        },
    ] {
        let outcome = outcome_from_infos(&request.mappings, &[tcp, other], vec![], vec![]).unwrap();
        assert_eq!(outcome.mappings.len(), 1);
        assert_eq!(outcome.mappings[0].protocol, TransportProtocol::Tcp);
        assert_eq!(outcome.invalidated_mappings, request.mappings[1..]);
        assert!(outcome.preferred_error.is_some());
    }
}

#[test]
fn translated_nat_pmp_grants_recover_and_cleanup_preserves_unrelated_mappings() {
    exercise_translated_grants(false, 41001);
}

#[test]
fn tcp_only_renewal_cannot_pulse_an_idle_native_udp_flow() {
    exercise_translated_grants(true, 41001);
}

#[test]
fn same_peer_number_keeps_native_and_direct_nat_pmp_leases_separate() {
    for native in [true, false] {
        exercise_translated_grants(native, 41000);
    }
}

#[test]
fn exact_request_deadline_expires_even_if_one_clock_lags() {
    let observed = UNIX_EPOCH + Duration::from_millis(100_999);
    let start = Instant::now();
    let grant = Duration::from_secs(8);
    let deadline = MappingDeadline::from_confirmation(start + grant, observed, observed + grant);
    assert_eq!(deadline.remaining_at(start, observed), grant);
    assert_eq!(
        deadline.remaining_at(start, observed + grant),
        Duration::ZERO
    );
    assert_eq!(
        deadline.remaining_at(start + grant, observed),
        Duration::ZERO
    );
    assert_eq!(
        deadline.remaining_at(start, observed - Duration::from_millis(1)),
        Duration::ZERO
    );
}

fn exercise_translated_grants(native: bool, udp_port: u16) {
    // Distinct lifetimes expose a stale reply from the previous TCP round.
    const TCP_GRANTS: [u64; 4] = [8, 12, 16, 20];
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let SocketAddr::V4(endpoint) = socket.local_addr().unwrap() else {
        unreachable!();
    };
    let (stop, stopped) = mpsc::channel();
    let router = thread::spawn(move || {
        let epoch = std::time::Instant::now();
        let mut buffer = [0; 128];
        let mut tcp_attempts = 0;
        let mut udp_attempts = 0;
        let mut deletes = Vec::new();
        let unrelated = [(1, 42001), (2, 42000)];
        let mut active = BTreeSet::from(unrelated);
        loop {
            if !matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                return (tcp_attempts, udp_attempts, deletes, active, unrelated);
            }
            let (length, sender) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                // Winsock can report a late ICMP response here after the
                // previous, refused client closed its UDP socket.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(error) => panic!("fake NAT-PMP router receive failed: {error}"),
            };
            let request = &buffer[..length];
            let seconds = (epoch.elapsed().as_secs() + 1) as u8;
            if native && request.len() >= 2 && request[0] != 0 {
                socket
                    .send_to(&[0, request[1] | 128, 0, 1, 0, 0, 0, seconds], sender)
                    .unwrap();
                continue;
            }
            if request == [0, 0] {
                socket
                    .send_to(&[0, 128, 0, 0, 0, 0, 0, seconds, 203, 0, 113, 9], sender)
                    .unwrap();
                continue;
            }
            if length != 12 || request[0] != 0 || !matches!(request[1], 1 | 2) {
                continue;
            }
            let opcode = request[1];
            let internal_port = u16::from_be_bytes([request[4], request[5]]);
            let mut response = [0; 16];
            response[1] = opcode | 0x80;
            response[7] = seconds;
            response[8..10].copy_from_slice(&internal_port.to_be_bytes());
            if request[8..12] == [0; 4] {
                deletes.push((opcode, internal_port, tcp_attempts, udp_attempts));
                // NAT-PMP port zero removes every mapping of this transport.
                active.retain(|(transport, port)| {
                    *transport != opcode || (internal_port != 0 && *port != internal_port)
                });
            } else {
                let lease_seconds: u32 = if opcode == 1 {
                    udp_attempts += 1;
                    if native && udp_attempts == 2 {
                        response[3] = 2; // Not authorized until the operator retries.
                    } else if !native && matches!(udp_attempts, 1 | 3) {
                        response[3] = 4; // Out of Resources.
                    }
                    5
                } else {
                    tcp_attempts += 1;
                    4 + 4 * tcp_attempts
                };
                if response[3] == 0 {
                    active.insert((opcode, internal_port));
                    response[10..12].copy_from_slice(&(internal_port + 1000).to_be_bytes());
                    response[12..16].copy_from_slice(&lease_seconds.to_be_bytes());
                }
            }
            socket.send_to(&response, sender).unwrap();
        }
    });

    let config = NatConfig {
        discovery_timeout_secs: 1,
        ..NatConfig::default()
    };
    let mut fingerprint = fingerprint(endpoint);
    fingerprint.mappings[1].local_addr.set_port(udp_port);
    let mut state = WorkerState::default();
    let udp_grants = if native {
        [true, false, false, true]
    } else {
        [false, true, false, true]
    };
    for (round, expected_udp) in udp_grants.into_iter().enumerate() {
        let mut requested = fingerprint.clone();
        let tcp_only = native && round == 1;
        if tcp_only {
            // Native timers use wall time. Let the five-second UDP flow
            // reach its half-life before servicing only TCP.
            thread::sleep(Duration::from_millis(2600));
            requested.mappings.truncate(1);
        }
        let wall_start = SystemTime::now();
        let started = Instant::now();
        let outcome = reconcile_selected(&mut state, &config, requested).unwrap();
        let finished = Instant::now();
        let observed_during = wall_start..=SystemTime::now();
        assert_eq!(outcome.mappings[0].protocol, TransportProtocol::Tcp);
        assert_eq!(outcome.mappings.len(), if expected_udp { 2 } else { 1 });
        assert_eq!(outcome.preferred_error.is_none(), expected_udp || tcp_only);
        assert_eq!(!outcome.refused_mappings.is_empty(), native && round == 2);
        if expected_udp {
            assert_eq!(outcome.mappings[1].protocol, TransportProtocol::Udp);
        }
        for mapping in outcome.mappings {
            let local_port = mapping.local_addr.port();
            assert_eq!(mapping.external_addr.port(), local_port + 1000);
            let seconds = if mapping.protocol == TransportProtocol::Tcp {
                TCP_GRANTS[round]
            } else {
                5
            };
            let MappingLease::Finite(deadline) = mapping.lease else {
                panic!("expected a finite NAT-PMP grant");
            };
            let (observed, expires) = deadline.wall_confirmation();
            assert!(
                observed_during.contains(&observed),
                "{observed_during:?}, got {mapping:?}"
            );
            let remaining = expires.duration_since(observed).unwrap();
            assert_eq!(remaining, Duration::from_secs(seconds), "{mapping:?}");
            // The timer projects only the remaining wall lifetime. Bracket
            // the monotonic sample without assuming the clocks advance in step.
            let valid = (started + remaining)..=(finished + remaining);
            assert!(
                valid.contains(&mapping.lease.valid_until().unwrap()),
                "round {round}, grant {seconds}s, projected {valid:?}, got {mapping:?}"
            );
        }
    }

    state.release_all(Duration::from_secs(1));
    stop.send(()).unwrap();
    let (tcp_attempts, udp_attempts, mut deletes, active, unrelated) = router.join().unwrap();
    let expected_udp = if native { 3 } else { 4 };
    assert_eq!((tcp_attempts, udp_attempts), (4, expected_udp));
    deletes.sort_unstable();
    assert_eq!(
        deletes,
        [(1, udp_port, 4, expected_udp), (2, 41000, 4, expected_udp)]
    );
    assert_eq!(active, BTreeSet::from(unrelated));
}
