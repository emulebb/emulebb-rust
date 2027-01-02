//! Loopback IGD with an optional WANIPConnection:2 TCP forwarding socket.
use super::*;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, ErrorKind},
};

const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const SERVICE_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const FOREIGN: &str = "other-listener";

pub(super) struct Gateway {
    listener: TcpListener,
    // (protocol, external port) -> (loopback listener port, owner).
    pub(super) grants: BTreeMap<(String, u16), (u16, String)>,
    pub(super) deletes: usize,
    pub(super) entered: Option<Instant>,
    held: Option<(TcpStream, Instant)>,
    forward: Option<TcpListener>,
    conflict_seen: bool,
}

impl Gateway {
    pub(super) fn open() -> Self {
        let listener = TcpListener::bind((LOCAL, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self {
            listener,
            grants: Default::default(),
            deletes: 0,
            entered: None,
            held: None,
            forward: None,
            conflict_seen: false,
        }
    }
    pub(super) fn address(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }

    pub(super) fn occupy(&mut self, external: u16, foreign: u16) {
        assert_ne!(external, foreign);
        assert!(
            self.grants
                .insert(("TCP".into(), external), (foreign, FOREIGN.into()))
                .is_none()
        );
    }

    pub(super) fn verify_transfer(&self, tcp: u16, udp: u16) {
        assert!(self.conflict_seen);
        assert_eq!(self.grants.len(), 3);
        let socket = self
            .forward
            .as_ref()
            .expect("missing AddAnyPortMapping grant");
        let assigned = socket.local_addr().unwrap().port();
        assert_ne!(assigned, tcp);
        let (target, marker) = &self.grants[&("TCP".into(), assigned)];
        assert_eq!(*target, tcp);
        assert_eq!(self.grants[&("UDP".into(), udp)], (udp, marker.clone()));
        translated::transfer(socket, *target);
    }

    pub(super) fn verify_only_foreign(&self, external: u16, foreign: u16) {
        assert!(self.forward.is_none());
        assert_eq!(self.grants.len(), 1);
        assert_eq!(
            self.grants[&("TCP".into(), external)],
            (foreign, FOREIGN.into())
        );
    }

    pub(super) fn poll(&mut self, mode: &str, stopping: bool) {
        // Keep a real native read pending even beyond miniwget's 5s per-read timeout.
        if let Some((stream, last)) = &mut self.held
            && last.elapsed() >= Duration::from_secs(1)
        {
            let _ = stream.write_all(b" ");
            *last = Instant::now();
        }
        let (mut stream, peer) = match self.listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return,
            Err(error) => panic!("fixture IGD accept failed: {error}"),
        };
        assert!(peer.ip().is_loopback());
        assert_ne!(mode, "disabled");
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut action = String::new();
        let mut length = 0;
        loop {
            let mut header = String::new();
            assert!(reader.read_line(&mut header).unwrap() > 0);
            if header == "\r\n" {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                } else if name.eq_ignore_ascii_case("soapaction") {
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
        assert!(length <= 4096);
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).unwrap();
        let service = if mode == "translated" {
            SERVICE_V2
        } else {
            SERVICE
        };
        if request.starts_with("GET /root.xml ") {
            let body = format!(
                "<root><device><serviceList><service><serviceType>{service}</serviceType><controlURL>/control</controlURL></service></serviceList></device></root>"
            );
            return reply(&mut stream, 200, &body);
        }
        assert!(request.starts_with("POST /control "), "{request}");
        let body = String::from_utf8(bytes).unwrap();
        let (code, fields) = match action.as_str() {
            "GetStatusInfo" => (
                200,
                "<NewConnectionStatus>Connected</NewConnectionStatus>".into(),
            ),
            "GetExternalIPAddress" if mode == "translated" => (
                200,
                format!("<NewExternalIPAddress>{LOCAL}</NewExternalIPAddress>"),
            ),
            "GetExternalIPAddress" => (
                200,
                "<NewExternalIPAddress>198.51.100.10</NewExternalIPAddress>".into(),
            ),
            "GetSpecificPortMappingEntry"
            | "DeletePortMapping"
            | "AddPortMapping"
            | "AddAnyPortMapping" => {
                let field = |key: &str| {
                    body.split_once(&format!("<New{key}>"))
                        .unwrap()
                        .1
                        .split_once('<')
                        .unwrap()
                        .0
                };
                let port: u16 = field("ExternalPort").parse().unwrap();
                let protocol = field("Protocol");
                assert!(matches!(protocol, "TCP" | "UDP"));
                let key = (protocol.to_owned(), port);
                if matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping") {
                    assert!(!stopping);
                    assert_eq!(field("InternalClient"), "127.0.0.1");
                    let internal: u16 = field("InternalPort").parse().unwrap();
                    let marker = field("PortMappingDescription");
                    assert!(marker.starts_with("emulebb-"));
                    let (external, reply) = if action == "AddAnyPortMapping" {
                        assert!(
                            mode == "translated" && self.conflict_seen && self.forward.is_none()
                        );
                        assert_eq!(protocol, "TCP");
                        assert_eq!(port, 0);
                        assert_eq!(self.grants[&("TCP".into(), internal)].1, FOREIGN);
                        assert!(
                            (1..=604_800).contains(&field("LeaseDuration").parse::<u32>().unwrap())
                        );
                        let mut socket = TcpListener::bind((LOCAL, 0)).unwrap();
                        if socket.local_addr().unwrap().port() == internal {
                            socket = TcpListener::bind((LOCAL, 0)).unwrap();
                        }
                        let assigned = socket.local_addr().unwrap().port();
                        assert_ne!(assigned, internal);
                        self.forward = Some(socket);
                        (
                            assigned,
                            format!("<NewReservedPort>{assigned}</NewReservedPort>"),
                        )
                    } else {
                        assert_eq!(internal, port);
                        (port, String::new())
                    };
                    assert!(
                        self.grants
                            .insert((protocol.to_owned(), external), (internal, marker.into()))
                            .is_none()
                    );
                    (200, reply)
                } else if action == "DeletePortMapping" {
                    assert!(
                        stopping && matches!(mode, "restart" | "translated"),
                        "unexpected gateway delete"
                    );
                    assert_ne!(self.grants[&key].1, FOREIGN);
                    if mode == "translated" && protocol == "TCP" {
                        let socket = self.forward.take().unwrap();
                        assert_eq!(socket.local_addr().unwrap().port(), port);
                    }
                    self.grants.remove(&key).unwrap();
                    self.deletes += 1;
                    (200, String::new())
                } else if let Some((internal, marker)) = self.grants.get(&key) {
                    if marker == FOREIGN {
                        assert!(!stopping);
                        self.conflict_seen = true;
                    }
                    if stopping {
                        self.entered.get_or_insert_with(Instant::now);
                        if mode == "held" {
                            assert!(self.held.is_none());
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n ").unwrap();
                            self.held = Some((stream, Instant::now()));
                            return;
                        }
                    }
                    let lease = if port != *internal && marker != FOREIGN {
                        3600
                    } else {
                        0
                    };
                    (
                        200,
                        format!(
                            "<NewInternalPort>{internal}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{marker}</NewPortMappingDescription><NewLeaseDuration>{lease}</NewLeaseDuration>"
                        ),
                    )
                } else {
                    (500,r#"<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></UPnPError></detail></s:Fault>"#.into())
                }
            }
            other => panic!("unexpected IGD action {other}"),
        };
        let soap = if code == 200 {
            format!(r#"<u:{action}Response xmlns:u="{service}">{fields}</u:{action}Response>"#)
        } else {
            fields
        };
        reply(
            &mut stream,
            code,
            &format!(
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{soap}</s:Body></s:Envelope>"#
            ),
        );
    }

    pub(super) fn verify_old_socket_closed(&mut self) {
        let (mut stream, _) = self.held.take().unwrap();
        match stream.read(&mut [0]) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) => {}
            result => panic!("old ownership check still live: {result:?}"),
        }
    }
}

fn reply(stream: &mut TcpStream, code: u16, body: &str) {
    let status = if code == 200 {
        "200 OK"
    } else {
        "500 Internal Server Error"
    };
    write!(stream,"HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
}
