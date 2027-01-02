use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use super::{
    GatewayIdentity, GatewayMappings, MappingCheck, MappingReceipt, NatConfig, OwnedGateway,
    TransportProtocol, gateway_from_url, release_gateway,
};

#[path = "miniupnpc/conflict_tests.rs"]
mod conflicts;

#[path = "miniupnpc/retirement_tests.rs"]
mod retirement;

const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const OWNED_PORT: u16 = 41000;
const REPLACED_PORT: u16 = 41001;
const UDP_OWNED: u16 = 41002;
const CONFLICT: u16 = 41003;
type SoapRequest = (String, u16, TransportProtocol);
const MARKER: &str = "emulebb-fixture-owner";

#[test]
fn lost_route_does_not_reopen_a_reused_gateway_address() {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    drop(socket);
    let owner = OwnedGateway {
        identity: GatewayIdentity {
            root_description_url: format!("{origin}/root.xml"),
            control_url: format!("{origin}/control"),
            service_type: SERVICE.into(),
        },
        receipts: vec![MappingReceipt {
            protocol: TransportProtocol::Tcp,
            external_port: OWNED_PORT,
            internal_addr: "192.0.2.10:4662".parse().unwrap(),
        }],
    };
    // No server runs here. A lookup of the old gateway would fail.
    let lost = super::CancellationToken::new();
    lost.cancel();
    release_gateway(owner, MARKER, &lost).unwrap();
}

fn with_gateway<T>(operation: impl FnOnce(&str) -> T) -> (T, Vec<SoapRequest>) {
    with_gateway_entry(None, operation)
}

type Responder = Box<dyn FnMut(&str, &str, u16, TransportProtocol) -> Result<String, u16> + Send>;

struct Igd {
    service: &'static str,
    external_ip: &'static str,
    respond: Option<Responder>,
}

fn with_gateway_entry<T>(
    entry: Option<GatewayEntry>,
    operation: impl FnOnce(&str) -> T,
) -> (T, Vec<SoapRequest>) {
    let respond = entry.map::<Responder, _>(|mut entry| {
        Box::new(move |action, body, port, protocol| entry.reply(action, body, port, protocol))
    });
    with_igd(
        Igd {
            service: SERVICE,
            external_ip: "198.51.100.10",
            respond,
        },
        operation,
    )
}

fn with_igd<T>(mut igd: Igd, operation: impl FnOnce(&str) -> T) -> (T, Vec<SoapRequest>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
            assert!(Instant::now() < deadline, "UPnP fixture did not stop");
            match listener.accept() {
                Ok((stream, _)) => serve_request(stream, &mut requests, &mut igd),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("UPnP fixture accept failed: {error}"),
            }
        }
        requests
    });

    let result = operation(&origin);
    drop(stop);
    (result, server.join().unwrap())
}

#[test]
fn native_upnp_release_deletes_only_a_current_owned_grant() {
    let (result, requests) = with_gateway(|origin| {
        release_gateway(
            OwnedGateway {
                identity: GatewayIdentity {
                    root_description_url: format!("{origin}/root.xml"),
                    control_url: format!("{origin}/control"),
                    service_type: SERVICE.into(),
                },
                receipts: [OWNED_PORT, REPLACED_PORT]
                    .into_iter()
                    .map(|external_port| MappingReceipt {
                        protocol: TransportProtocol::Tcp,
                        external_port,
                        internal_addr: "192.0.2.10:4662".parse().unwrap(),
                    })
                    .collect(),
            },
            MARKER,
            &super::CancellationToken::new(),
        )
    });
    result.unwrap();
    assert_eq!(
        requests,
        [
            (
                "GetSpecificPortMappingEntry".into(),
                OWNED_PORT,
                TransportProtocol::Tcp
            ),
            (
                "DeletePortMapping".into(),
                OWNED_PORT,
                TransportProtocol::Tcp
            ),
            (
                "GetSpecificPortMappingEntry".into(),
                REPLACED_PORT,
                TransportProtocol::Tcp
            ),
        ],
    );
}

#[test]
fn upnp_cleanup_checks_each_protocol_even_when_the_ports_match() {
    use TransportProtocol::{Tcp, Udp};
    let (released, requests) = with_gateway(|origin| {
        let receipts = [OWNED_PORT, UDP_OWNED]
            .into_iter()
            .flat_map(|external_port| {
                [Tcp, Udp].map(|protocol| MappingReceipt {
                    protocol,
                    external_port,
                    internal_addr: "192.0.2.10:4662".parse().unwrap(),
                })
            })
            .collect();
        release_gateway(
            OwnedGateway {
                identity: GatewayIdentity {
                    root_description_url: format!("{origin}/root.xml"),
                    control_url: format!("{origin}/control"),
                    service_type: SERVICE.into(),
                },
                receipts,
            },
            MARKER,
            &super::CancellationToken::new(),
        )
    });
    released.unwrap();
    let deleted: Vec<_> = requests
        .iter()
        .filter(|(op, _, _)| op == "DeletePortMapping")
        .map(|(_, port, protocol)| (*port, *protocol))
        .collect();
    assert_eq!(deleted.len(), 2);
    assert!(deleted.contains(&(OWNED_PORT, Tcp)));
    assert!(deleted.contains(&(UDP_OWNED, Udp)));
    assert_eq!(requests.len(), 6);
}

#[test]
fn upnp_replaced_required_entry_carries_revocation_on_error() {
    use super::super::{MappingExposure, MappingSpec, retry::InvalidatedMapping};
    let spec = MappingSpec {
        name: "ed2k_tcp".into(),
        protocol: TransportProtocol::Tcp,
        local_addr: "192.0.2.10:4662".parse().unwrap(),
        exposure: MappingExposure::Required,
        preferred_external_port: Some(CONFLICT),
    };
    let (error, requests) = with_gateway(|origin| {
        let gateway = gateway_from_url(&format!("{origin}/root.xml"))
            .unwrap()
            .unwrap();
        super::reconcile_blocking(
            &super::MappingStop::default(),
            &NatConfig {
                bind_ip: Some("192.0.2.10".into()),
                ..NatConfig::default()
            },
            std::slice::from_ref(&spec),
            (&gateway).into(),
            &mut Vec::new(),
            MARKER,
            &super::CancellationToken::new(),
        )
        .expect_err("a foreign endpoint cannot be overwritten")
    });
    assert_eq!(
        error
            .downcast_ref::<InvalidatedMapping>()
            .map(|reason| &reason.0),
        Some(&spec)
    );
    assert_eq!(
        requests,
        [(
            "GetSpecificPortMappingEntry".into(),
            CONFLICT,
            TransportProtocol::Tcp
        )]
    );
}

#[test]
fn denied_upnp_renewal_with_readable_owned_entry_stays_denied() {
    let (error, requests) = with_gateway(|origin| {
        let gateway = gateway_from_url(&format!("{origin}/root.xml"))
            .unwrap()
            .unwrap();
        let receipt = MappingReceipt {
            protocol: TransportProtocol::Tcp,
            external_port: OWNED_PORT,
            internal_addr: "192.0.2.10:4662".parse().unwrap(),
        };
        let mut check = MappingCheck {
            receipt,
            invalidated: false,
        };
        let error = GatewayMappings {
            gateway: &gateway,
            marker: MARKER,
            stop: &super::MappingStop::default(),
            route_lost: &super::CancellationToken::new(),
            lease_secs: NatConfig::default().lease_duration_secs,
            owned: &mut vec![receipt],
            added: Vec::new(),
        }
        .ensure(&mut check, false)
        .unwrap_err();
        assert!(!check.invalidated);
        error
    });
    assert!(super::super::retry::permanent_refusal(&error), "{error:#}");
    assert_eq!(
        requests,
        [
            (
                "GetSpecificPortMappingEntry".into(),
                OWNED_PORT,
                TransportProtocol::Tcp
            ),
            ("AddPortMapping".into(), OWNED_PORT, TransportProtocol::Tcp),
            (
                "GetSpecificPortMappingEntry".into(),
                OWNED_PORT,
                TransportProtocol::Tcp
            ),
        ],
    );
}

fn serve_request(mut stream: TcpStream, requests: &mut Vec<SoapRequest>, igd: &mut Igd) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(&mut stream);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut content_length = 0;
    let mut action = String::new();
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap();
            }
            if name.eq_ignore_ascii_case("soapaction") {
                action = value
                    .trim()
                    .trim_matches('"')
                    .rsplit('#')
                    .next()
                    .unwrap()
                    .into();
            }
        }
    }
    assert!(content_length <= 4096);
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body).unwrap();
    let service = igd.service;
    let mut fault: Option<u16> = None;
    let response = if request.starts_with("GET /root.xml ") {
        format!(
            "<root><device><serviceList><service><serviceType>{service}</serviceType><controlURL>/control</controlURL></service></serviceList></device></root>"
        )
    } else {
        assert!(request.starts_with("POST /control "), "{request}");
        let body = String::from_utf8(body).unwrap();
        let fields = match action.as_str() {
            "GetStatusInfo" => "<NewConnectionStatus>Connected</NewConnectionStatus>".into(),
            "GetExternalIPAddress" => {
                format!(
                    "<NewExternalIPAddress>{}</NewExternalIPAddress>",
                    igd.external_ip
                )
            }
            "GetSpecificPortMappingEntry"
            | "DeletePortMapping"
            | "AddPortMapping"
            | "AddAnyPortMapping" => {
                let port = body
                    .split_once("<NewExternalPort>")
                    .unwrap()
                    .1
                    .split_once("</NewExternalPort>")
                    .unwrap()
                    .0
                    .parse()
                    .unwrap();
                let protocol = if body.contains("<NewProtocol>TCP</NewProtocol>") {
                    TransportProtocol::Tcp
                } else {
                    assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
                    TransportProtocol::Udp
                };
                requests.push((action.clone(), port, protocol));
                if let Some(control) = &mut igd.respond {
                    control(&action, &body, port, protocol).unwrap_or_else(|code| {
                        fault = Some(code);
                        String::new()
                    })
                } else if action != "GetSpecificPortMappingEntry" {
                    if action == "AddPortMapping" {
                        fault = Some(606);
                    }
                    String::new()
                } else {
                    let description = if matches!(
                        (port, protocol),
                        (OWNED_PORT, TransportProtocol::Tcp) | (UDP_OWNED, TransportProtocol::Udp)
                    ) {
                        MARKER
                    } else {
                        "another-client"
                    };
                    let address = if port == CONFLICT {
                        "192.0.2.11"
                    } else {
                        "192.0.2.10"
                    };
                    format!(
                        "<NewInternalPort>4662</NewInternalPort><NewInternalClient>{address}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>12</NewLeaseDuration>"
                    )
                }
            }
            _ => panic!("unexpected SOAP action {action}"),
        };
        let payload = if let Some(code) = fault {
            format!(
                r#"<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode><errorDescription>Gateway error</errorDescription></UPnPError></detail></s:Fault>"#
            )
        } else {
            format!("<u:{action}Response xmlns:u=\"{service}\">{fields}</u:{action}Response>")
        };
        format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{payload}</s:Body></s:Envelope>"
        )
    };
    let status = if fault.is_some() {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    )
    .unwrap();
}

// A deliberately local experiment. The previous HighID session already had
// one owned TCP grant. Model a silently lost entry on that exact gateway.
// The control response and an independent loopback TCP challenge can disagree.
#[derive(Clone)]
struct GatewayEntry {
    listener: std::sync::Arc<socket2::Socket>,
    address: std::net::SocketAddrV4,
    state: EntryState,
    open_on_add: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryState {
    Owned,
    Missing,
    Foreign,
    Unsupported,
}

impl GatewayEntry {
    fn new(state: EntryState, open_on_add: bool) -> Self {
        use socket2::{Domain, Socket, Type};
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        listener
            .bind(&std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let address = listener.local_addr().unwrap().as_socket_ipv4().unwrap();
        if state == EntryState::Owned {
            listener.listen(4).unwrap();
        }
        Self {
            listener: std::sync::Arc::new(listener),
            address,
            state,
            open_on_add,
        }
    }

    fn reply(
        &mut self,
        action: &str,
        body: &str,
        port: u16,
        protocol: TransportProtocol,
    ) -> Result<String, u16> {
        assert_eq!(self.address.port(), port);
        assert_eq!(protocol, TransportProtocol::Tcp);
        if action == "AddPortMapping" {
            assert!(self.state == EntryState::Missing);
            assert!(body.contains(&format!("<NewInternalPort>{port}</NewInternalPort>")));
            assert!(body.contains("<NewInternalClient>127.0.0.1</NewInternalClient>"));
            assert!(body.contains(MARKER));
            if self.open_on_add {
                self.listener.listen(4).unwrap();
            }
            self.state = EntryState::Owned;
            return Ok(String::new());
        }
        assert_eq!(action, "GetSpecificPortMappingEntry");
        let owner = match self.state {
            EntryState::Missing => return Err(714),
            EntryState::Unsupported => return Err(606),
            EntryState::Foreign => "another-client",
            EntryState::Owned => MARKER,
        };
        Ok(format!(
            "<NewInternalPort>{port}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{owner}</NewPortMappingDescription><NewLeaseDuration>12</NewLeaseDuration>"
        ))
    }

    fn probe(&self) -> bool {
        // The socket remains bound for the whole experiment. Until a grant
        // opens it, no other process can take the port and answer the probe.
        let Ok(mut witness) =
            TcpStream::connect_timeout(&self.address.into(), Duration::from_millis(500))
        else {
            return false;
        };
        let challenge = uuid::Uuid::new_v4();
        witness
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        witness.write_all(challenge.as_bytes()).unwrap();
        let (stream, _) = self.listener.accept().unwrap();
        let mut peer = TcpStream::from(stream);
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut actual = [0; 16];
        peer.read_exact(&mut actual).unwrap();
        assert_eq!(&actual, challenge.as_bytes());
        true
    }
}

#[test]
fn smart_id_existing_gateway_check_is_useful_only_after_proven_tcp_grant_loss() {
    use super::super::{MappingExposure, MappingSpec};
    use EntryState::{Foreign, Missing, Owned, Unsupported};
    // Compare reachability at the next candidate login, before the normal
    // renewal. The scheduled control also has to recover at renewal.
    for (state, early, opens, before, after, adds) in [
        (Missing, false, true, false, true, 1),
        (Missing, true, true, true, true, 1),
        (Missing, true, false, false, false, 1),
        (Owned, true, true, true, true, 0),
        (Foreign, true, true, false, false, 0),
        (Unsupported, true, true, false, false, 0),
    ] {
        let fixture = GatewayEntry::new(state, opens);
        let port = fixture.address.port();
        let spec = MappingSpec {
            name: "ed2k_tcp".into(),
            protocol: TransportProtocol::Tcp,
            exposure: MappingExposure::Required,
            preferred_external_port: Some(port),
            local_addr: fixture.address.into(),
        };
        let mut owned = vec![MappingReceipt {
            protocol: TransportProtocol::Tcp,
            external_port: port,
            internal_addr: fixture.address,
        }];
        let ((), requests) = with_gateway_entry(Some(fixture.clone()), |origin| {
            let gateway = gateway_from_url(&format!("{origin}/root.xml"))
                .unwrap()
                .unwrap();
            let config = NatConfig {
                bind_ip: Some("127.0.0.1".into()),
                ..NatConfig::default()
            };
            let mut renew = || {
                let outcome = super::reconcile_blocking(
                    &super::MappingStop::default(),
                    &config,
                    std::slice::from_ref(&spec),
                    (&gateway).into(),
                    &mut owned,
                    MARKER,
                    &super::CancellationToken::new(),
                )
                .unwrap();
                assert_eq!(outcome.mappings.len(), 1);
            };

            // One optional read on the existing owner. Do not renew
            // a healthy mapping or overwrite an unverified one.
            if early && matches!(gateway.get_specific_port_mapping(port, "TCP"), Ok(None)) {
                renew();
            }
            assert_eq!(fixture.probe(), before);
            if !early {
                renew();
            }
            assert_eq!(fixture.probe(), after);
        });
        assert_eq!(
            requests
                .iter()
                .filter(|(action, _, _)| action == "AddPortMapping")
                .count(),
            adds
        );
        assert_eq!(
            requests
                .iter()
                .filter(|(action, _, _)| action == "GetSpecificPortMappingEntry")
                .count(),
            usize::from(early) + 2 * adds
        );
        assert_eq!(requests.len(), usize::from(early) + 3 * adds);
    }
}

#[tokio::test]
async fn revoked_native_worker_releases_waiters_but_keeps_exclusive_ownership_until_return() {
    use super::{CancellationToken, worker};
    use std::sync::Arc;
    let endpoint = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let config = NatConfig {
        igd_ip: Some(endpoint.local_addr().unwrap().to_string()),
        ..Default::default()
    };
    let lost = CancellationToken::new();
    let (entered, observed) = tokio::sync::oneshot::channel();
    let (release, held) = mpsc::channel();
    let (returned, retired) = tokio::sync::oneshot::channel();
    let stale_action = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let operation = {
        let stale = stale_action.clone();
        let revoked = lost.clone();
        move || {
            entered.send(()).unwrap();
            held.recv_timeout(Duration::from_secs(5)).unwrap();
            if super::route_available(&revoked).is_ok() {
                stale.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            returned.send(()).unwrap();
            Ok(())
        }
    };
    let first = worker::call(&config, &lost, operation);
    tokio::pin!(first);
    tokio::select! {
        result = observed => result.unwrap(),
        result = &mut first => panic!("early return {result:?}"),
    }
    lost.cancel();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), first)
            .await
            .unwrap()
            .is_err()
    );
    let replacement = CancellationToken::new();
    let error = worker::call::<()>(&config, &replacement, || {
        panic!("same gateway still in use")
    })
    .await
    .unwrap_err();
    assert!(error.is::<worker::Busy>());
    release.send(()).unwrap();
    retired.await.unwrap();
    assert!(!stale_action.load(std::sync::atomic::Ordering::SeqCst));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match worker::call(&config, &replacement, || Ok(())).await {
                Ok(()) => break,
                Err(error) if error.is::<worker::Busy>() => tokio::task::yield_now().await,
                Err(error) => panic!("{error:#}"),
            }
        }
    })
    .await
    .unwrap();
}
