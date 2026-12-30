//! A two-grant loopback IGD. Only a release lookup can be held.
use super::*;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, ErrorKind},
};

const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

pub(super) struct Gateway {
    listener: TcpListener,
    pub(super) grants: BTreeMap<String, (u16, String)>,
    pub(super) deletes: usize,
    pub(super) entered: Option<Instant>,
    held: Option<(TcpStream, Instant)>,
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
        }
    }
    pub(super) fn address(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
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
        if request.starts_with("GET /root.xml ") {
            let body = format!(
                "<root><device><serviceList><service><serviceType>{SERVICE}</serviceType><controlURL>/control</controlURL></service></serviceList></device></root>"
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
            "GetExternalIPAddress" => (
                200,
                "<NewExternalIPAddress>198.51.100.10</NewExternalIPAddress>".into(),
            ),
            "GetSpecificPortMappingEntry" | "DeletePortMapping" | "AddPortMapping" => {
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
                if action == "AddPortMapping" {
                    assert!(!stopping);
                    assert_eq!(field("InternalClient"), "127.0.0.1");
                    assert_eq!(field("InternalPort"), port.to_string());
                    let marker = field("PortMappingDescription");
                    assert!(marker.starts_with("emulebb-"));
                    assert!(
                        self.grants
                            .insert(protocol.into(), (port, marker.into()))
                            .is_none()
                    );
                    (200, String::new())
                } else if action == "DeletePortMapping" {
                    assert!(stopping && mode == "restart", "unexpected gateway delete");
                    assert_eq!(self.grants.remove(protocol).unwrap().0, port);
                    self.deletes += 1;
                    (200, String::new())
                } else if let Some((expected, marker)) = self.grants.get(protocol) {
                    assert_eq!(*expected, port);
                    if stopping {
                        self.entered.get_or_insert_with(Instant::now);
                        if mode == "held" {
                            assert!(self.held.is_none());
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n ").unwrap();
                            self.held = Some((stream, Instant::now()));
                            return;
                        }
                    }
                    (
                        200,
                        format!(
                            "<NewInternalPort>{port}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{marker}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>"
                        ),
                    )
                } else {
                    (500,r#"<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></UPnPError></detail></s:Fault>"#.into())
                }
            }
            other => panic!("unexpected IGD action {other}"),
        };
        let soap = if code == 200 {
            format!(r#"<u:{action}Response xmlns:u="{SERVICE}">{fields}</u:{action}Response>"#)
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
