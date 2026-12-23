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
        let outcome = outcome_from_infos(
            &NatConfig::default(),
            &request.mappings,
            &[tcp, other],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(outcome.mappings.len(), 1);
        assert_eq!(outcome.mappings[0].protocol, TransportProtocol::Tcp);
        assert_eq!(outcome.invalidated_mappings, request.mappings[1..]);
        assert!(outcome.preferred_error.is_some());
    }
}

#[test]
fn translated_nat_pmp_grants_recover_and_cleanup_preserves_unrelated_mappings() {
    exercise_translated_grants(false);
}

#[test]
fn tcp_only_renewal_cannot_pulse_an_idle_native_udp_flow() {
    exercise_translated_grants(true);
}

fn exercise_translated_grants(native: bool) {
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
                    7 + tcp_attempts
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
    let fingerprint = fingerprint(endpoint);
    let mut state = WorkerState::default();
    let rounds = if native {
        [(8, true), (9, false), (10, false), (11, true)]
    } else {
        [(8, false), (9, true), (10, false), (11, true)]
    };
    for (expected_tcp_lease, expected_udp) in rounds {
        let mut requested = fingerprint.clone();
        let tcp_only = native && expected_tcp_lease == 9;
        if tcp_only {
            // Native timers use wall time. Let the five-second UDP flow
            // reach its half-life before servicing only TCP.
            thread::sleep(Duration::from_millis(2600));
            requested.mappings.truncate(1);
        }
        let started = Instant::now();
        let outcome = reconcile_selected(&mut state, &config, requested).unwrap();
        assert_eq!(outcome.mappings[0].protocol, TransportProtocol::Tcp);
        assert_eq!(outcome.mappings.len(), if expected_udp { 2 } else { 1 });
        assert_eq!(outcome.preferred_error.is_none(), expected_udp || tcp_only);
        assert_eq!(
            !outcome.refused_mappings.is_empty(),
            native && expected_tcp_lease == 10
        );
        if expected_udp {
            assert_eq!(outcome.mappings[1].protocol, TransportProtocol::Udp);
        }
        for mapping in outcome.mappings {
            let local_port = mapping.local_addr.port();
            assert_eq!(mapping.external_addr.port(), local_port + 1000);
            let seconds = if mapping.protocol == TransportProtocol::Tcp {
                expected_tcp_lease
            } else {
                5
            };
            let MappingLease::Finite { expires_at } = mapping.lease else {
                panic!("expected a finite NAT-PMP grant");
            };
            let granted = Duration::from_secs(seconds);
            // The native library records expiry with whole-second precision.
            let precision = if native {
                Duration::from_secs(1)
            } else {
                Duration::ZERO
            };
            assert!(
                (started + granted - precision..=Instant::now() + granted).contains(&expires_at)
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
        [(1, 41001, 4, expected_udp), (2, 41000, 4, expected_udp)]
    );
    assert_eq!(active, BTreeSet::from(unrelated));
}
