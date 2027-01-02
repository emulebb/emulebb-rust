use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, anyhow};
use rand::RngExt;
use tokio::net::UdpSocket;

use emulebb_kad_proto::Ed2kHash;

#[cfg(feature = "packet-diagnostics")]
use super::diagnostics::{Ed2kServerPacketCapture, Ed2kServerSendAttempt};
use super::{
    Ed2kServerUdpEvidence, Ed2kServerUdpTransport, Ed2kUdpSourceRequestTarget, OP_EDONKEYPROT,
    OP_GLOBSERVSTATREQ, OP_SERVER_DESC_REQ, ResolvedServerEntry, ServerUdpPacket,
    decode_server_udp_datagram, decode_server_udp_datagram_with_key,
    diagnostics::dump_ed2k_server_udp_packet, encode_server_list_request,
    encode_server_udp_crypt_ping, encode_server_udp_datagram, encode_udp_search_request,
    encode_udp_source_request_batch, legacy_udp::ServerListRequest,
    server_description::server_description_challenge, server_status::server_status_challenge,
    server_udp_crypt_ping_endpoint, server_udp_endpoint,
};

fn next_server_udp_receive_trace_id() -> u64 {
    static NEXT_TRACE_ID: AtomicU64 = AtomicU64::new(1);
    loop {
        let trace_id = NEXT_TRACE_ID.fetch_add(1, Ordering::Relaxed);
        if trace_id > 0 {
            return trace_id;
        }
    }
}

fn received_udp_evidence(from: SocketAddr, transport_mode: &str) -> Ed2kServerUdpEvidence {
    let transport = if transport_mode == "plaintext" {
        Ed2kServerUdpTransport::Plaintext
    } else {
        Ed2kServerUdpTransport::Obfuscated
    };
    Ed2kServerUdpEvidence::new(next_server_udp_receive_trace_id(), transport, from)
}

pub(super) async fn bind_server_udp_socket(
    binding: crate::networking::EgressBinding,
) -> Result<UdpSocket> {
    let bind_ip = binding.address;
    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .await
        .with_context(|| format!("failed to bind ED2K server UDP helper on {bind_ip}:0"))?;
    let bind_if_index = binding.interface_index("ED2K server UDP")?;
    // Egress-pin to the VPN tunnel interface (IP_UNICAST_IF) — solid VPN binding.
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(
        socket2::SockRef::from(&socket),
        bind_if_index,
    )
    .with_context(|| format!("failed to pin ED2K server UDP egress for {bind_ip}"))?;
    Ok(socket)
}

/// Bind on the first eligible probe, always using the runtime's admitted
/// route. A local bind failure does not consume a server's re-ask interval.
pub(super) struct StatusSocket {
    binding: crate::networking::EgressBinding,
    bound: Option<UdpSocket>,
    retry_at: Option<tokio::time::Instant>,
}

impl StatusSocket {
    pub(super) fn new(binding: crate::networking::EgressBinding) -> Self {
        Self {
            binding,
            bound: None,
            retry_at: None,
        }
    }

    pub(super) fn socket(&self) -> Option<&UdpSocket> {
        self.bound.as_ref()
    }

    pub(super) fn disconnect(&mut self) {
        self.bound = None;
    }

    pub(super) async fn get_or_bind(&mut self) -> Result<&UdpSocket, tokio::time::Instant> {
        self.get_or_bind_with(bind_server_udp_socket).await
    }

    async fn get_or_bind_with<F: Future<Output = Result<UdpSocket>>>(
        &mut self,
        bind: impl FnOnce(crate::networking::EgressBinding) -> F,
    ) -> Result<&UdpSocket, tokio::time::Instant> {
        use tokio::time::Instant;

        if let Some(at) = self.retry_at
            && Instant::now() < at
        {
            return Err(at);
        }
        match &mut self.bound {
            Some(socket) => Ok(socket),
            slot @ None => match bind(self.binding.clone()).await {
                Ok(socket) => {
                    self.retry_at = None;
                    Ok(slot.insert(socket))
                }
                Err(error) => {
                    if self.retry_at.is_none() {
                        tracing::warn!(
                            "eD2K status socket unavailable, will retry on the same route: {error:#}"
                        );
                    }
                    let next = Instant::now() + super::session_driver::SERVER_UDP_STATUS_TICK;
                    self.retry_at = Some(next);
                    Err(next)
                }
            },
        }
    }
}

pub(super) async fn send_server_udp_description_request(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
) -> Result<u32> {
    let challenge = server_description_challenge();
    send_server_udp_packet(socket, server, OP_SERVER_DESC_REQ, &challenge.to_le_bytes()).await?;
    Ok(challenge)
}

pub(super) async fn send_server_udp_packet(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    opcode: u8,
    payload: &[u8],
) -> Result<()> {
    let (endpoint, packet) = encode_server_udp_datagram(server, opcode, payload);
    let transport_mode = if packet.first().copied() == Some(OP_EDONKEYPROT) {
        "plaintext"
    } else {
        "obfuscated"
    };
    #[cfg(feature = "packet-diagnostics")]
    let send_attempt = {
        let mut clear_frame = Vec::with_capacity(payload.len() + 2);
        clear_frame.extend_from_slice(&[OP_EDONKEYPROT, opcode]);
        clear_frame.extend_from_slice(payload);
        Ed2kServerSendAttempt::udp(
            Some(server),
            endpoint,
            Ed2kServerPacketCapture {
                direction: "tx",
                transport_mode,
                obfuscated: Some(transport_mode == "obfuscated"),
                protocol_marker: Some(OP_EDONKEYPROT),
                opcode: Some(opcode),
                raw: &packet,
                clear_frame: Some(&clear_frame),
                payload: Some(payload),
                outcome: "attempted",
                note: None,
            },
        )
    };
    #[cfg(not(feature = "packet-diagnostics"))]
    dump_ed2k_server_udp_packet(server, "tx", endpoint, transport_mode, opcode, payload, 0);
    let send_result = socket.send_to(&packet, endpoint).await.with_context(|| {
        format!(
            "failed to send ED2K server UDP opcode=0x{opcode:02X} to {}",
            endpoint
        )
    });
    match send_result {
        Ok(sent_len) if sent_len == packet.len() => {
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.succeeded();
            Ok(())
        }
        Ok(sent_len) => {
            let error = anyhow!(
                "short ED2K server UDP send to {endpoint}: wrote {sent_len} of {} bytes",
                packet.len()
            );
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.failed(error.to_string());
            Err(error)
        }
        Err(error) => {
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.failed(format!("{error:#}"));
            Err(error)
        }
    }
}

/// Request the server's peer list using the client-safe `OP_SERVER_LIST_REQ2`
/// empty body. `OP_SERVER_LIST_REQ` is reserved for servers announcing their
/// own endpoint and is covered by the codec without making this client pretend
/// to be a server.
pub(super) async fn send_server_udp_list_request(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
) -> Result<()> {
    let (opcode, payload) = encode_server_list_request(ServerListRequest::Client);
    send_server_udp_packet(socket, server, opcode, &payload).await
}

/// Send `OP_GLOBSERVSTATREQ` with a fresh 4-byte challenge and return it so the
/// caller can store it and validate the echoed challenge in the response, exactly
/// as eMule's `CServerList::Process` (`SetChallenge`) does.
pub(super) async fn send_server_udp_status_request(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
) -> Result<u32> {
    let challenge = server_status_challenge();
    send_server_udp_packet(socket, server, OP_GLOBSERVSTATREQ, &challenge.to_le_bytes()).await?;
    Ok(challenge)
}

/// Send stock's raw crypt-ping discovery probe to `base_port + 12`. The random
/// non-zero challenge is both the echoed status challenge and the temporary
/// response decryption key; the request itself is intentionally not framed.
pub(super) async fn send_server_udp_crypt_status_request(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
) -> Result<u32> {
    anyhow::ensure!(
        server.udp_obfuscation_enabled,
        "ED2K server UDP obfuscation is disabled"
    );
    let challenge = loop {
        let value = rand::rng().random::<u32>();
        if value != 0 {
            break value;
        }
    };
    let padding_len = usize::from(rand::rng().random::<u8>() & 0x0F);
    let padding = (0..padding_len)
        .map(|_| rand::rng().random::<u8>())
        .collect::<Vec<_>>();
    let packet = encode_server_udp_crypt_ping(challenge, &padding);
    let endpoint = server_udp_crypt_ping_endpoint(server);
    #[cfg(feature = "packet-diagnostics")]
    let send_attempt = Ed2kServerSendAttempt::udp(
        Some(server),
        endpoint,
        Ed2kServerPacketCapture {
            direction: "tx",
            transport_mode: "crypt-ping",
            obfuscated: Some(false),
            protocol_marker: None,
            opcode: None,
            raw: &packet,
            clear_frame: None,
            payload: None,
            outcome: "attempted",
            note: Some(format!(
                "server UDP crypt-ping challenge={challenge} padding_len={padding_len}"
            )),
        },
    );
    let send_result = socket
        .send_to(&packet, endpoint)
        .await
        .with_context(|| format!("failed to send ED2K server UDP crypt-ping to {endpoint}"));
    match send_result {
        Ok(sent_len) if sent_len == packet.len() => {
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.succeeded();
            Ok(challenge)
        }
        Ok(sent_len) => {
            let error = anyhow!(
                "short ED2K server UDP crypt-ping send to {endpoint}: wrote {sent_len} of {} bytes",
                packet.len()
            );
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.failed(error.to_string());
            Err(error)
        }
        Err(error) => {
            #[cfg(feature = "packet-diagnostics")]
            send_attempt.failed(format!("{error:#}"));
            Err(error)
        }
    }
}

pub(super) async fn send_udp_keyword_search(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    search_payload: &[u8],
) -> Result<()> {
    let (opcode, payload) = encode_udp_search_request(server, search_payload);
    send_server_udp_packet(socket, server, opcode, &payload).await
}

pub(super) async fn send_udp_source_search(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    file_hash: Ed2kHash,
    file_size: u64,
) -> Result<bool> {
    let sent = send_udp_source_search_batch(
        socket,
        server,
        &[Ed2kUdpSourceRequestTarget {
            file_hash,
            file_size,
        }],
    )
    .await?;
    Ok(sent.is_some())
}

pub(super) struct SentUdpSourceBatch {
    pub(super) opcode: u8,
    pub(super) hashes: Vec<Ed2kHash>,
}

pub(super) async fn send_udp_source_search_batch(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    targets: &[Ed2kUdpSourceRequestTarget],
) -> Result<Option<SentUdpSourceBatch>> {
    let Some(encoded) = encode_udp_source_request_batch(server, targets) else {
        return Ok(None);
    };
    send_server_udp_packet(socket, server, encoded.opcode, &encoded.payload).await?;
    Ok(Some(SentUdpSourceBatch {
        opcode: encoded.opcode,
        hashes: encoded.included_hashes,
    }))
}

pub(super) async fn read_server_udp_packet(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
) -> Result<Option<ServerUdpPacket>> {
    read_server_udp_packet_with_key(socket, server, None).await
}

pub(super) async fn read_server_udp_packet_with_key(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    decryption_key: Option<u32>,
) -> Result<Option<ServerUdpPacket>> {
    // A busy TCP session repeatedly cancels this receive. Allocate a full
    // datagram only when the socket reports data ready.
    socket
        .readable()
        .await
        .context("failed to wait for eD2K server UDP data")?;
    let mut buffer = vec![0u8; 65_535];
    let (len, from) = socket
        .recv_from(&mut buffer)
        .await
        .context("failed to receive ED2K server UDP datagram")?;
    let transport_mode = if buffer[..len].first().copied() == Some(OP_EDONKEYPROT) {
        "plaintext"
    } else {
        "obfuscated"
    };
    let Some(packet) = decode_server_udp_datagram_with_key(server, &buffer[..len], decryption_key)
    else {
        #[cfg(feature = "packet-diagnostics")]
        dump_ed2k_server_udp_packet(
            Some(server),
            from,
            0,
            Ed2kServerPacketCapture {
                direction: "rx",
                transport_mode,
                obfuscated: Some(transport_mode == "obfuscated"),
                protocol_marker: None,
                opcode: None,
                raw: &buffer[..len],
                clear_frame: None,
                payload: None,
                outcome: "dropped",
                note: Some(format!(
                    "server UDP datagram decode failed decryption_key={decryption_key:?}"
                )),
            },
        );
        return Ok(None);
    };
    if packet.len() < 2 || packet[0] != OP_EDONKEYPROT {
        #[cfg(feature = "packet-diagnostics")]
        dump_ed2k_server_udp_packet(
            Some(server),
            from,
            0,
            Ed2kServerPacketCapture {
                direction: "rx",
                transport_mode,
                obfuscated: Some(transport_mode == "obfuscated"),
                protocol_marker: packet.first().copied(),
                opcode: packet.get(1).copied(),
                raw: &buffer[..len],
                clear_frame: Some(&packet),
                payload: None,
                outcome: "dropped",
                note: Some(format!(
                    "server UDP decoded frame is invalid decryption_key={decryption_key:?}"
                )),
            },
        );
        return Ok(None);
    }
    let opcode = packet[1];
    let payload = packet[2..].to_vec();
    let evidence = received_udp_evidence(from, transport_mode);
    #[cfg(feature = "packet-diagnostics")]
    dump_ed2k_server_udp_packet(
        Some(server),
        from,
        evidence.trace_id(),
        Ed2kServerPacketCapture {
            direction: "rx",
            transport_mode,
            obfuscated: Some(transport_mode == "obfuscated"),
            protocol_marker: Some(OP_EDONKEYPROT),
            opcode: Some(opcode),
            raw: &buffer[..len],
            clear_frame: Some(&packet),
            payload: Some(&payload),
            outcome: "accepted",
            note: decryption_key.map(|key| format!("server UDP response decryption_key={key}")),
        },
    );
    #[cfg(not(feature = "packet-diagnostics"))]
    dump_ed2k_server_udp_packet(
        server,
        "rx",
        from,
        transport_mode,
        opcode,
        &payload,
        evidence.trace_id(),
    );
    Ok(Some(ServerUdpPacket {
        opcode,
        payload,
        evidence,
    }))
}

/// Read boundary for shared keyword and source walks. A single-server
/// request still reports an unreachable destination immediately.
pub(super) trait SearchDatagrams {
    fn receive(
        &self,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;
}

impl SearchDatagrams for UdpSocket {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buffer).await
    }
}

/// WHY: a delayed port-unreachable notification (Winsock WSAECONNRESET)
/// concerns an earlier destination, not every server sharing this socket.
/// Back off inside the caller's cancellable deadline. Never restart its
/// timer here or spin on a permanently failing socket.
async fn receive_search_datagram(
    socket: &impl SearchDatagrams,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    for delay_ms in [1, 2, 4, 8, 16, 32, 64, 128] {
        match socket.receive(buffer).await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            result => return result,
        }
    }
    socket.receive(buffer).await
}

pub(super) async fn read_server_udp_packet_from_any(
    socket: &impl SearchDatagrams,
    servers: &[ResolvedServerEntry],
) -> Result<Option<(ResolvedServerEntry, ServerUdpPacket)>> {
    let mut buffer = vec![0u8; 65_535];
    let (len, from) = receive_search_datagram(socket, &mut buffer)
        .await
        .context("failed to receive ED2K server UDP datagram")?;
    let transport_mode = if buffer[..len].first().copied() == Some(OP_EDONKEYPROT) {
        "plaintext"
    } else {
        "obfuscated"
    };
    #[cfg(feature = "packet-diagnostics")]
    let mut candidate_count = 0usize;
    #[cfg(feature = "packet-diagnostics")]
    let mut rejected_clear_frame = None;
    for server in udp_response_candidate_servers(servers, from) {
        #[cfg(feature = "packet-diagnostics")]
        {
            candidate_count += 1;
        }
        let Some(packet) = decode_server_udp_datagram(server, &buffer[..len]) else {
            continue;
        };
        if packet.len() < 2 || packet[0] != OP_EDONKEYPROT {
            #[cfg(feature = "packet-diagnostics")]
            if rejected_clear_frame.is_none() {
                rejected_clear_frame = Some(packet);
            }
            continue;
        }
        let opcode = packet[1];
        let payload = packet[2..].to_vec();
        let evidence = received_udp_evidence(from, transport_mode);
        #[cfg(feature = "packet-diagnostics")]
        dump_ed2k_server_udp_packet(
            Some(server),
            from,
            evidence.trace_id(),
            Ed2kServerPacketCapture {
                direction: "rx",
                transport_mode,
                obfuscated: Some(transport_mode == "obfuscated"),
                protocol_marker: Some(OP_EDONKEYPROT),
                opcode: Some(opcode),
                raw: &buffer[..len],
                clear_frame: Some(&packet),
                payload: Some(&payload),
                outcome: "accepted",
                note: None,
            },
        );
        #[cfg(not(feature = "packet-diagnostics"))]
        dump_ed2k_server_udp_packet(
            server,
            "rx",
            from,
            transport_mode,
            opcode,
            &payload,
            evidence.trace_id(),
        );
        return Ok(Some((
            server.clone(),
            ServerUdpPacket {
                opcode,
                payload,
                evidence,
            },
        )));
    }
    #[cfg(feature = "packet-diagnostics")]
    dump_ed2k_server_udp_packet(
        None,
        from,
        0,
        Ed2kServerPacketCapture {
            direction: "rx",
            transport_mode,
            obfuscated: Some(transport_mode == "obfuscated"),
            protocol_marker: rejected_clear_frame
                .as_deref()
                .and_then(|packet| packet.first().copied()),
            opcode: rejected_clear_frame
                .as_deref()
                .and_then(|packet| packet.get(1).copied()),
            raw: &buffer[..len],
            clear_frame: rejected_clear_frame.as_deref(),
            payload: None,
            outcome: "dropped",
            note: Some(format!(
                "server UDP datagram rejected by {candidate_count} candidate decoder(s)"
            )),
        },
    );
    Ok(None)
}

fn udp_response_candidate_servers(
    servers: &[ResolvedServerEntry],
    from: SocketAddr,
) -> impl Iterator<Item = &ResolvedServerEntry> {
    let exact = servers
        .iter()
        .any(|server| server_udp_endpoint(server) == from);
    let matches = move |server: &&ResolvedServerEntry| {
        if exact {
            server_udp_endpoint(server) == from
        } else {
            from.ip() == IpAddr::V4(server.ip)
        }
    };
    let mut candidates = servers.iter().filter(matches);
    // Preserve replies from a different port when the sender IP still names
    // one server. Shared addresses require an unambiguous port or alias.
    let endpoint = candidates.next().map(ResolvedServerEntry::base_endpoint);
    let unambiguous = candidates.all(|server| Some(server.base_endpoint()) == endpoint);
    servers
        .iter()
        .filter(move |server| unambiguous && matches(server))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::{net::UdpSocket, time::timeout};

    use super::super::{
        ConfiguredServerEntry, Ed2kServerUdpTransport, OP_EDONKEYPROT, OP_SERVER_DESC_REQ,
        OP_SERVER_DESC_RES, ResolvedServerEntry,
    };
    use super::{read_server_udp_packet, send_server_udp_packet, udp_response_candidate_servers};

    fn resolved(ip: Ipv4Addr, port: u16) -> ResolvedServerEntry {
        ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: ConfiguredServerEntry {
                host: ip.to_string(),
                port,
                name: None,
                description: None,
                dynamic_host: None,
                udp_flags: 0,
                udp_key: 0,
                udp_key_ip: 0,
                obfuscation_port_tcp: 0,
                obfuscation_port_udp: 0,
                soft_files: 0,
                hard_files: 0,
                priority: "normal".to_string(),
                tried_tcp_obfuscation: false,
                static_server: false,
            },
            ip,
        }
    }

    #[test]
    fn udp_response_candidates_match_queried_server_ip() {
        let first = resolved(Ipv4Addr::new(192, 0, 2, 10), 4661);
        let second = resolved(Ipv4Addr::new(192, 0, 2, 20), 4661);
        let queried = vec![first, second];

        let matched =
            udp_response_candidate_servers(&queried, (Ipv4Addr::new(192, 0, 2, 20), 4236).into())
                .collect::<Vec<_>>();

        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].ip, Ipv4Addr::new(192, 0, 2, 20));
        assert!(
            udp_response_candidate_servers(
                &queried,
                (Ipv4Addr::new(198, 51, 100, 20), 4236).into(),
            )
            .next()
            .is_none()
        );
    }

    #[test]
    fn udp_response_candidates_disambiguate_servers_sharing_an_ip() {
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let queried = [resolved(ip, 4661), resolved(ip, 5000)];
        let mut matched = udp_response_candidate_servers(&queried, (ip, 5004).into());
        assert_eq!(matched.next().unwrap().base_endpoint(), (ip, 5000).into());
        assert!(matched.next().is_none());
        assert!(
            udp_response_candidate_servers(&queried, (ip, 4236).into())
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn server_udp_send_reaches_the_resolved_udp_endpoint() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let receiver_port = receiver.local_addr().unwrap().port();
        let server = resolved(Ipv4Addr::LOCALHOST, receiver_port.checked_sub(4).unwrap());
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let payload = [0xAA, 0xBB];

        send_server_udp_packet(&sender, &server, OP_SERVER_DESC_REQ, &payload)
            .await
            .unwrap();

        let mut datagram = [0u8; 16];
        let (len, _) = timeout(Duration::from_secs(1), receiver.recv_from(&mut datagram))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &datagram[..len],
            &[OP_EDONKEYPROT, OP_SERVER_DESC_REQ, 0xAA, 0xBB]
        );
    }

    #[tokio::test]
    async fn restored_server_udp_key_respects_obfuscation_preference_for_each_request() {
        use super::super::{
            EMULE_UDP_CRYPT_HEADER_LEN, EMULE_UDP_CRYPT_MAGIC_CLIENT_SERVER,
            EMULE_UDP_CRYPT_MAGIC_SYNC_SERVER, OP_GLOBGETSOURCES, OP_GLOBSEARCHREQ,
            OP_GLOBSERVSTATREQ, SERVER_UDP_FLAG_UDPOBFUSCATION, configured_server_entries,
            resolve_server_entry, udp::derive_server_udp_cipher,
        };
        use crate::config::{Ed2kRuntimeConfig, Ed2kServerEntry};
        use emulebb_kad_proto::Ed2kHash;

        let ip = Ipv4Addr::LOCALHOST;
        let plain = UdpSocket::bind((ip, 0)).await.unwrap();
        let crypt = UdpSocket::bind((ip, 0)).await.unwrap();
        let sender = UdpSocket::bind((ip, 0)).await.unwrap();
        let key = 0x1234_5678;
        let public_ip = Ipv4Addr::new(198, 51, 100, 9);
        let restored_entry = Ed2kServerEntry {
            host: ip.to_string(),
            port: plain.local_addr().unwrap().port().checked_sub(4).unwrap(),
            udp_flags: SERVER_UDP_FLAG_UDPOBFUSCATION,
            udp_key: key,
            udp_key_ip: u32::from_le_bytes(public_ip.octets()),
            obfuscation_port_udp: crypt.local_addr().unwrap().port(),
            ..Ed2kServerEntry::default()
        };
        let file = Ed2kHash::from_bytes([0x5a; 16]);

        for enabled in [false, true] {
            let config = Ed2kRuntimeConfig {
                obfuscation_enabled: enabled,
                server_entries: vec![restored_entry.clone()],
                ..Ed2kRuntimeConfig::default()
            };
            let configured = configured_server_entries(&config).unwrap();
            let server = resolve_server_entry(&configured[0], ip, &config)
                .await
                .unwrap();
            assert!(server.entry.udp_key_is_valid_for(Some(public_ip)));

            if !enabled {
                assert!(
                    super::send_server_udp_crypt_status_request(&sender, &server)
                        .await
                        .is_err()
                );
            }
            let challenge = super::send_server_udp_status_request(&sender, &server)
                .await
                .unwrap();
            super::send_udp_keyword_search(&sender, &server, b"sample")
                .await
                .unwrap();
            assert!(
                super::send_udp_source_search(&sender, &server, file, 42)
                    .await
                    .unwrap()
            );

            let expected = [
                (OP_GLOBSERVSTATREQ, challenge.to_le_bytes().to_vec()),
                (OP_GLOBSEARCHREQ, b"sample".to_vec()),
                (OP_GLOBGETSOURCES, file.0.to_vec()),
            ];
            let receiver = if enabled { &crypt } else { &plain };
            for (opcode, payload) in expected {
                let mut buffer = [0u8; 128];
                let (len, _) = timeout(Duration::from_secs(1), receiver.recv_from(&mut buffer))
                    .await
                    .unwrap_or_else(|_| {
                        panic!("missing opcode {opcode:#04x} with obfuscation {enabled}")
                    })
                    .unwrap();
                let mut packet = &mut buffer[..len];
                if enabled {
                    assert_ne!(packet[0], OP_EDONKEYPROT);
                    let key_part = u16::from_le_bytes(packet[1..3].try_into().unwrap());
                    let mut cipher = derive_server_udp_cipher(
                        key,
                        key_part,
                        EMULE_UDP_CRYPT_MAGIC_CLIENT_SERVER,
                    );
                    cipher.apply(&mut packet[3..]);
                    assert_eq!(
                        packet[3..7],
                        EMULE_UDP_CRYPT_MAGIC_SYNC_SERVER.to_le_bytes()
                    );
                    packet = &mut packet[EMULE_UDP_CRYPT_HEADER_LEN..];
                }
                assert_eq!(packet[..2], [OP_EDONKEYPROT, opcode]);
                assert_eq!(packet[2..], payload);
            }
        }
    }

    #[tokio::test]
    async fn accepted_udp_reply_carries_positive_wire_evidence() {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_peer = server_socket.local_addr().unwrap();
        let server = resolved(
            Ipv4Addr::LOCALHOST,
            server_peer.port().checked_sub(4).unwrap(),
        );
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_endpoint = client.local_addr().unwrap();

        server_socket
            .send_to(
                &[OP_EDONKEYPROT, OP_SERVER_DESC_RES, 0xAA, 0xBB],
                client_endpoint,
            )
            .await
            .unwrap();
        let packet = timeout(
            Duration::from_secs(1),
            read_server_udp_packet(&client, &server),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();

        assert_eq!(packet.opcode, OP_SERVER_DESC_RES);
        assert_eq!(packet.payload, [0xAA, 0xBB]);
        assert!(packet.evidence.trace_id() > 0);
        assert_eq!(
            packet.evidence.transport(),
            Ed2kServerUdpTransport::Plaintext
        );
        assert!(!packet.evidence.transport().obfuscated());
        assert_eq!(packet.evidence.peer(), server_peer);
    }
}

#[cfg(test)]
mod route_intent_tests {
    use super::*;
    use crate::networking::{EgressBinding, EgressRoute};
    use std::net::Ipv4Addr;

    #[tokio::test(start_paused = true)]
    async fn metadata_poll_retries_local_bind_only_when_due_on_the_same_route() {
        use super::super::session_driver::SERVER_UDP_STATUS_TICK;
        use tokio::time::{Instant, advance};
        let binding = EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute);
        let mut status = StatusSocket::new(binding.clone());
        let first = Instant::now();
        let deadline = status
            .get_or_bind_with(|route| async move {
                assert_eq!(route, binding);
                Err(anyhow!("temporarily unavailable"))
            })
            .await
            .unwrap_err();
        assert_eq!(deadline, first + SERVER_UDP_STATUS_TICK);
        advance(SERVER_UDP_STATUS_TICK - std::time::Duration::from_secs(1)).await;
        assert_eq!(status.get_or_bind().await.unwrap_err(), deadline);
        assert!(status.socket().is_none());
        advance(std::time::Duration::from_secs(1)).await;
        let bound = status.get_or_bind().await.unwrap().local_addr().unwrap();
        assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            status.get_or_bind().await.unwrap().local_addr().unwrap(),
            bound
        );
        status.disconnect();
        assert!(status.socket().is_none());
        assert!(status.get_or_bind().await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn metadata_poll_cannot_relax_an_unavailable_interface_on_retry() {
        let mut status = StatusSocket::new(EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            EgressRoute::UnavailableInterface,
        ));
        for _ in 0..3 {
            let retry_at = status.get_or_bind().await.unwrap_err();
            assert!(status.socket().is_none());
            assert!(retry_at > tokio::time::Instant::now());
            tokio::time::sleep_until(retry_at).await;
        }
    }

    #[tokio::test]
    async fn direct_server_udp_keeps_source_address_and_exchanges_datagrams() {
        let socket = bind_server_udp_socket(EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            EgressRoute::DirectSystemRoute,
        ))
        .await
        .expect("direct UDP bind");
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("receiver");
        socket
            .send_to(b"test", receiver.local_addr().unwrap())
            .await
            .unwrap();
        let mut bytes = [0; 4];
        let (count, from) = receiver.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..count], b"test");
        assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
}

#[cfg(test)]
pub(super) mod search_tests;
