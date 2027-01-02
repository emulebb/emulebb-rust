use super::*;
use AssignmentStatus::*;

fn file(port: u16, issued: u64, expires: u64) -> Result<Assignment, AssignmentStatus> {
    let body =
        format!(r#"{{"port":{port},"issuedAtUnixMs":{issued},"expiresAtUnixMs":{expires}}}"#);
    parse_file(body.as_bytes())
}

#[test]
fn a_single_assignment_is_unambiguous_and_bounded() {
    for body in [
        r#"{"port":45678}"#,
        r#"{"ports":[45678]}"#,
        r#"{"port":45678,"ports":[45678]}"#,
    ] {
        assert_eq!(parse_control(body.as_bytes()).unwrap().port.get(), 45678);
    }
    for body in [
        r#"{"port":0,"ports":[]}"#,
        r#"{"port":0}"#,
        r#"{"port":0,"ports":null}"#,
        r#"{"ports":null}"#,
        r#"{"ports":[]}"#,
    ] {
        assert_eq!(parse_control(body.as_bytes()), Err(Missing));
    }
    for body in [
        r#"{"port":123,"ports":[456]}"#,
        r#"{"port":44,"ports":[44,55]}"#,
        r#"{"port":45678,"ports":[]}"#,
        r#"{"port":9,"ports":null}"#,
        r#"{"port":null,"ports":[9]}"#,
        r#"{"port":-1}"#,
        r#"{"port":"9"}"#,
        r#"{"port":65536}"#,
        r#"{"port":1,"port":2}"#,
        r#"{"port":"#,
    ] {
        assert_eq!(parse_control(body.as_bytes()), Err(Invalid), "{body}");
    }
    assert_eq!(file(0, 10, 100), Err(Invalid));
    assert_eq!(file(1, 10, 10), Err(Invalid));
    assert_eq!(file(1, 10, 300_011), Err(Invalid));
    for body in [
        r#"{"port":1234}"#,
        "1234",
        r#"{"port":1,"issuedAtUnixMs":1,"expiresAtUnixMs":2,"host":"127.0.0.1"}"#,
    ] {
        assert_eq!(parse_file(body.as_bytes()), Err(Invalid));
    }
}

#[test]
fn repeated_files_and_clock_changes_cannot_extend_an_assignment() {
    let now = Instant::now();
    let mut lease = Lease::default();
    let entry = file(4321, 900, 1100);
    assert_eq!(lease.decide(entry, 800, now), (Expired, None));
    assert_eq!(
        lease.decide(entry, 1000, now),
        (Assigned, NonZeroU16::new(4321))
    );
    assert_eq!(
        lease.decide(entry, 1020, now + Duration::from_millis(50)).0,
        Assigned
    );
    assert_eq!(lease.deadline(), Some(now + Duration::from_millis(100)));
    assert!(lease.expire(1030, now + Duration::from_millis(100)));
    assert_eq!(lease.decide(entry, 1030, now), (Expired, None));
    let replacement = file(4322, 1030, 1150);
    assert_eq!(lease.decide(replacement, 1030, now).0, Assigned);
    assert!(lease.expire(1029, now));
    assert_eq!(lease.decide(replacement, 1031, now), (Expired, None));
    assert_eq!(lease.decide(file(4322, 1060, 1200), 1060, now).0, Assigned);
    assert!(lease.expire(1200, now));
}

#[test]
fn retired_generation_requires_fresh_input_even_for_the_same_port() {
    let now = Instant::now();
    let mut lease = Lease::default();
    let old = file(45678, 40, 150);
    let fresh = file(45678, 61, 200);
    assert_eq!(lease.decide(old, 50, now).0, Assigned);
    lease.reset(60);
    assert_eq!(lease.decide(old, 60, now), (Expired, None));
    assert_eq!(lease.decide(Err(Missing), 60, now), (Missing, None));
    assert_eq!(lease.decide(file(45679, 60, 201), 61, now), (Expired, None));
    assert_eq!(lease.decide(fresh, 62, now).0, Assigned);
    assert_eq!(lease.decide(file(45679, 61, 201), 63, now), (Invalid, None));
    assert_eq!(lease.decide(fresh, 63, now), (Expired, None));
    assert_eq!(
        lease.decide(file(45679, 65, 201), 65, now).1,
        NonZeroU16::new(45679)
    );
    assert_eq!(lease.decide(Err(Missing), 70, now), (Missing, None));
    assert_eq!(lease.decide(file(45679, 65, 201), 70, now), (Expired, None));
}

#[test]
fn expired_replacement_retires_older_unseen_assignments() {
    let now = Instant::now();
    let mut lease = Lease::default();
    lease.reset(100);
    assert_eq!(lease.decide(file(45000, 110, 300), 115, now).0, Assigned);

    // Two grants arrived between polls. Only the latest is observed, just
    // after its short lifetime elapsed. A delayed copy of the intermediate
    // one still has time left but no longer owns either listener.
    let latest = file(45002, 150, 160);
    assert_eq!(lease.decide(latest, 170, now), (Expired, None));
    assert_eq!(lease.deadline(), None);
    let delayed = file(45001, 130, 240);
    assert_eq!(
        lease.decide(delayed, 171, now),
        (Expired, None),
        "an older lease replaced a later expired assignment"
    );
    assert_eq!(
        lease.decide(file(45001, 150, 240), 172, now),
        (Expired, None)
    );
    assert_eq!(
        lease.decide(file(45002, 165, 320), 173, now),
        (Assigned, NonZeroU16::new(45002))
    );
    // An older expired file also cannot roll the cutoff backwards.
    assert_eq!(lease.decide(latest, 180, now), (Expired, None));
    assert_eq!(
        lease.decide(file(45003, 164, 340), 181, now),
        (Expired, None)
    );
    assert_eq!(lease.decide(file(45003, 190, 340), 191, now).0, Assigned);
}

#[test]
fn transient_control_error_uses_only_remaining_freshness_and_denial_revokes_immediately() {
    let now = Instant::now();
    let mut lease = Lease::default();
    let value = parse_control(br#"{"port":45678}"#);
    assert_eq!(lease.decide(value, 0, now).0, Assigned);
    assert_eq!(
        lease.decide(Err(RefreshDelayed), 20_000, now),
        (RefreshDelayed, NonZeroU16::new(45678))
    );
    assert_eq!(
        lease.decide(Err(RefreshDelayed), 30_000, now),
        (Expired, None)
    );
    for failure in [Invalid, Unauthorized, Missing, ManagementConflict] {
        assert_eq!(lease.decide(value, 40_000, now).0, Assigned);
        assert_eq!(lease.decide(Err(failure), 40_100, now), (failure, None));
        assert!(lease.deadline().is_none());
    }
}

#[tokio::test]
async fn mounted_files_reject_oversize_malformed_and_management_assignments() {
    let root = tempfile::tempdir().unwrap();
    let reader = Reader::new(ForwardedPortSource::LeaseFile, root.path(), 45678);
    assert_eq!(reader.read().await.value, Err(Missing));
    std::fs::create_dir(&reader.directory).unwrap();
    let path = reader.directory.join("lease.json");
    std::fs::write(&path, [b'x'; INPUT_LIMIT + 1]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert_eq!(reader.read().await.value, Err(Invalid));
    std::fs::write(
        &path,
        br#"{"port":45678,"issuedAtUnixMs":100,"expiresAtUnixMs":200}"#,
    )
    .unwrap();
    assert_eq!(reader.read().await.value, Err(ManagementConflict));
    std::fs::write(
        &path,
        br#"{"port":45679,"issuedAtUnixMs":100,"expiresAtUnixMs":200}"#,
    )
    .unwrap();
    assert_eq!(reader.read().await.value, file(45679, 100, 200));
    let permit = reader.file_gate.acquire().await.unwrap();
    assert_eq!(reader.read().await.value, Err(RefreshDelayed));
    drop(permit);
}

#[tokio::test]
async fn local_control_role_only_gets_the_fixed_endpoint_and_never_follows_redirects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = tempfile::tempdir().unwrap();
    let mut reader = Reader::new(ForwardedPortSource::Gluetun, root.path(), 45678);
    std::fs::create_dir(&reader.directory).unwrap();
    let key = reader.directory.join("gluetun-api-key");
    std::fs::write(&key, "example-test-get-role\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(reader.read().await.value, Err(Unauthorized));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    reader
        .control_address
        .set_port(listener.local_addr().unwrap().port());
    reader.rest_port = if reader.control_address.port() == 45678 {
        45677
    } else {
        45678
    };
    let conflict = format!(r#"{{"port":{}}}"#, reader.rest_port);
    let port = if reader.control_address.port() == 45679 {
        45680
    } else {
        45679
    };
    let body = format!(r#"{{"port":{port},"ports":[{port}]}}"#);
    for (code, payload, expected) in [
        ("200 OK", body.as_str(), parse_control(body.as_bytes())),
        ("200 OK", conflict.as_str(), Err(ManagementConflict)),
        ("401 Unauthorized", "no", Err(Unauthorized)),
        ("303 See Other", "", Err(Invalid)),
        ("503 Service Unavailable", "wait", Err(RefreshDelayed)),
        ("200 OK", &" ".repeat(INPUT_LIMIT + 1), Err(Invalid)),
    ] {
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(socket.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_lowercase();
            assert!(request.starts_with("get /v1/portforward http/1.1\r\n"));
            assert!(request.contains("\r\nx-api-key: example-test-get-role\r\n"));
            let reply = format!(
                "HTTP/1.1 {code}\r\nConnection: close\r\nLocation: /wrong\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(reader.read(), server)
        })
        .await
        .unwrap();
        assert_eq!(result.value, expected, "{code}");
    }
}

#[test]
fn inventory_delay_neither_extends_nor_revives_a_control_grant() {
    let at = Instant::now();
    let sample = Observation {
        value: parse_control(br#"{"port":45678}"#),
        observed: 1000,
        at,
    };
    let mut lease = Lease::default();
    assert_eq!(
        lease.admit(sample, 2000, at + Duration::from_secs(1)).0,
        Assigned
    );
    assert_eq!(lease.deadline(), Some(at + CONTROL_VALIDITY));
    for (ms, elapsed) in [(4000, 1), (1001, 3), (43_201_000, 1), (999, 1)] {
        let mut lease = Lease::default();
        assert_eq!(
            lease.admit(sample, ms, at + Duration::from_secs(elapsed)),
            (Expired, None)
        );
        assert!(lease.deadline().is_none());
    }
}

#[test]
fn a_response_from_before_suspend_cannot_admit_a_listener() {
    let grant = parse_control(br#"{"port":45678}"#);
    assert!(grant.is_ok());
    assert_eq!(checked_read(grant, 1_000, 3_999), grant);
    for (begin, end) in [(0, 10), (900, 100), (1_000, 4_000), (1_000, 43_201_000)] {
        assert_eq!(checked_read(grant, begin, end), Err(Expired));
        assert_eq!(
            checked_read(Err(Unauthorized), begin, end),
            Err(Unauthorized)
        );
    }
}
