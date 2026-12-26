use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use super::{
    GatewayIdentity, MappingCheck, MappingReceipt, NatConfig, OwnedGateway, TransportProtocol,
    ensure_mapping, gateway_from_url, release_gateway,
};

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
    release_gateway(owner, MARKER, &true.into()).unwrap();
}

fn with_gateway<T>(operation: impl FnOnce(&str) -> T) -> (T, Vec<SoapRequest>) {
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
                Ok((stream, _)) => serve_request(stream, &mut requests),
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
            &false.into(),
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
            &false.into(),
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
    use super::super::{MappingExposure, MappingSpec, NatBackend, retry::InvalidatedMapping};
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
            NatBackend::Upnp,
            &NatConfig {
                bind_ip: Some("192.0.2.10".into()),
                ..NatConfig::default()
            },
            std::slice::from_ref(&spec),
            &gateway,
            &mut Vec::new(),
            MARKER,
            &false.into(),
        )
        .err()
        .expect("a foreign endpoint cannot be overwritten")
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
        let error = ensure_mapping(
            &gateway,
            &NatConfig::default(),
            &mut check,
            MARKER,
            &mut vec![receipt],
            &mut Vec::new(),
            &false.into(),
        )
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

fn serve_request(mut stream: TcpStream, requests: &mut Vec<SoapRequest>) {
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
    let response = if request.starts_with("GET /root.xml ") {
        format!(
            "<root><device><serviceList><service><serviceType>{SERVICE}</serviceType><controlURL>/control</controlURL></service></serviceList></device></root>"
        )
    } else {
        assert!(request.starts_with("POST /control "), "{request}");
        let body = String::from_utf8(body).unwrap();
        let fields = match action.as_str() {
            "GetStatusInfo" => "<NewConnectionStatus>Connected</NewConnectionStatus>".into(),
            "GetExternalIPAddress" => {
                "<NewExternalIPAddress>198.51.100.10</NewExternalIPAddress>".into()
            }
            "GetSpecificPortMappingEntry" | "DeletePortMapping" | "AddPortMapping" => {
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
                if action != "GetSpecificPortMappingEntry" {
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
        let payload = if action == "AddPortMapping" {
            "<s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>606</errorCode><errorDescription>Action not authorized</errorDescription></UPnPError></detail></s:Fault>".to_owned()
        } else {
            format!("<u:{action}Response xmlns:u=\"{SERVICE}\">{fields}</u:{action}Response>")
        };
        format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{payload}</s:Body></s:Envelope>"
        )
    };
    let status = if action == "AddPortMapping" {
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
