use std::{
    collections::VecDeque,
    fmt, io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

#[cfg(feature = "packet-diagnostics")]
use std::sync::{Arc, Weak};

use anyhow::{Context, Result};
#[cfg(feature = "packet-diagnostics")]
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};

use super::{
    MAX_ED2K_PACKET_LEN, OP_EDONKEYPROT, OP_EMULEPROT, OP_PACKEDPROT, Rc4KeyStream,
    TCP_PACKET_HEADER_LEN, accept_incoming_obfuscation_handshake, decode_peer_payload,
    is_plain_ed2k_protocol_marker, negotiate_outgoing_obfuscation_handshake,
    should_enable_outgoing_obfuscation,
};
#[cfg(feature = "packet-diagnostics")]
use super::{OP_HELLO, OP_HELLOANSWER, decode_hello_answer_profile, decode_hello_profile};

#[cfg(feature = "packet-diagnostics")]
fn diagnostic_remote_peer_hash(packet: &EmuleTcpPacket) -> Option<[u8; 16]> {
    match (packet.protocol, packet.opcode) {
        (OP_EDONKEYPROT, OP_HELLO) => decode_hello_profile(&packet.payload).ok(),
        (OP_EDONKEYPROT, OP_HELLOANSWER) => decode_hello_answer_profile(&packet.payload).ok(),
        _ => None,
    }
    .map(|profile| profile.identity.user_hash)
}

/// Attached only when the socket's actual connect call returned a refusal.
#[derive(Debug)]
pub(super) struct PeerTcpConnectRefused(SocketAddr);

impl fmt::Display for PeerTcpConnectRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TCP connection refused by {}", self.0)
    }
}

/// One decoded eD2k TCP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmuleTcpPacket {
    /// Protocol marker byte.
    pub protocol: u8,
    /// Packet opcode.
    pub opcode: u8,
    /// Packet payload without the framing header.
    pub payload: Vec<u8>,
}

#[derive(Debug)]
enum PeerTcpFrame {
    Packet(EmuleTcpPacket),
    DroppedPacked(anyhow::Error),
}

#[cfg(feature = "packet-diagnostics")]
#[derive(Debug, Default)]
struct Ed2kTcpReadCapture {
    raw: Vec<u8>,
    clear_frame: Vec<u8>,
}

#[cfg(feature = "packet-diagnostics")]
struct Ed2kTcpReadCaptureGuard<'a> {
    flow: &'static str,
    remote_addr: SocketAddr,
    transport_mode: Ed2kTransportMode,
    phase: &'a str,
    peer_hash: Option<[u8; 16]>,
    capture: Arc<Mutex<Ed2kTcpReadCapture>>,
    completed: bool,
}

#[cfg(feature = "packet-diagnostics")]
impl Ed2kTcpReadCaptureGuard<'_> {
    fn emit_packet(&mut self, packet: &EmuleTcpPacket) {
        self.completed = true;
        let capture = self.capture.lock();
        super::dump::dump_ed2k_tcp_recv_capture(
            self.flow,
            self.remote_addr,
            self.transport_mode,
            self.phase,
            self.peer_hash,
            packet,
            &capture.raw,
            &capture.clear_frame,
        );
    }

    fn emit_terminal(&mut self, outcome: &'static str, detail: String) {
        self.completed = true;
        let capture = self.capture.lock();
        super::dump::dump_ed2k_tcp_recv_terminal(
            self.flow,
            self.remote_addr,
            self.transport_mode,
            self.phase,
            self.peer_hash,
            &capture.raw,
            &capture.clear_frame,
            outcome,
            detail,
        );
    }
}

#[cfg(feature = "packet-diagnostics")]
impl Drop for Ed2kTcpReadCaptureGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.emit_terminal(
                "recv_cancelled",
                "peer receive future cancelled before completion".to_string(),
            );
        }
    }
}

#[cfg(feature = "packet-diagnostics")]
struct Ed2kTcpSendCapture<'a> {
    flow: &'static str,
    remote_addr: SocketAddr,
    transport_mode: Ed2kTransportMode,
    phase: &'a str,
    peer_hash: Option<[u8; 16]>,
    clear_frame: &'a [u8],
    raw: Vec<u8>,
    attempted_len: usize,
    completed: bool,
}

#[cfg(feature = "packet-diagnostics")]
impl Ed2kTcpSendCapture<'_> {
    fn record_written(&mut self, bytes: &[u8]) {
        self.raw.extend_from_slice(bytes);
    }

    fn emit(&mut self, outcome: &'static str, detail: Option<String>) {
        self.completed = true;
        super::dump::dump_ed2k_tcp_send_capture(
            self.flow,
            self.remote_addr,
            self.transport_mode,
            self.phase,
            self.peer_hash,
            self.clear_frame,
            &self.raw,
            self.attempted_len,
            outcome,
            detail,
        );
    }
}

#[cfg(feature = "packet-diagnostics")]
impl Drop for Ed2kTcpSendCapture<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.emit(
                "send_cancelled",
                Some("peer send future cancelled before completion".to_string()),
            );
        }
    }
}

pub(super) struct Ed2kTcpDiagnosticFrameWriter<'transport, 'frame> {
    transport: &'transport mut Ed2kTransport,
    clear_frame: &'frame [u8],
    wire_written: usize,
    #[cfg(feature = "packet-diagnostics")]
    capture: Ed2kTcpSendCapture<'frame>,
}

impl Ed2kTcpDiagnosticFrameWriter<'_, '_> {
    pub(super) fn wire_bytes_written(&self) -> usize {
        self.wire_written
    }

    pub(super) async fn write_chunk(&mut self, clear_chunk: &[u8]) -> Result<()> {
        let clear_end = self.wire_written.saturating_add(clear_chunk.len());
        if clear_end > self.clear_frame.len()
            || self.clear_frame[self.wire_written..clear_end] != *clear_chunk
        {
            let error = anyhow::anyhow!(
                "eD2k diagnostic frame chunk does not match the declared clear frame"
            );
            #[cfg(feature = "packet-diagnostics")]
            self.capture.emit("send_failed", Some(error.to_string()));
            return Err(error);
        }

        let obfuscated = self.transport.send_cipher.is_some();
        if let Some(cipher) = self.transport.send_cipher.as_mut() {
            self.transport.write_buf.clear();
            self.transport.write_buf.extend_from_slice(clear_chunk);
            cipher.apply(&mut self.transport.write_buf);
        }
        let wire_chunk = if obfuscated {
            self.transport.write_buf.as_slice()
        } else {
            clear_chunk
        };
        let mut written = 0;
        while written < wire_chunk.len() {
            match write_or_stop(
                self.transport.write_stop.as_ref(),
                self.transport.stream.write(&wire_chunk[written..]),
            )
            .await
            {
                Ok(0) => {
                    let error = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write complete eD2k frame",
                    );
                    #[cfg(feature = "packet-diagnostics")]
                    self.capture.emit("send_failed", Some(error.to_string()));
                    return Err(error.into());
                }
                Ok(count) => {
                    #[cfg(feature = "packet-diagnostics")]
                    self.capture
                        .record_written(&wire_chunk[written..written + count]);
                    written += count;
                    self.wire_written += count;
                }
                Err(error) => {
                    #[cfg(feature = "packet-diagnostics")]
                    self.capture.emit("send_failed", Some(error.to_string()));
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        #[cfg(feature = "packet-diagnostics")]
        let mut capture = self.capture;
        if self.wire_written != self.clear_frame.len() {
            let error = anyhow::anyhow!(
                "eD2k diagnostic frame ended after {} of {} clear bytes",
                self.wire_written,
                self.clear_frame.len()
            );
            #[cfg(feature = "packet-diagnostics")]
            capture.emit("send_failed", Some(error.to_string()));
            return Err(error);
        }
        #[cfg(feature = "packet-diagnostics")]
        capture.emit("send_succeeded", None);
        Ok(())
    }
}

/// One socket-read granularity for the buffered receive path. Headers are 6
/// bytes and control packets tens of bytes, so one recv typically batches many
/// packets (plus a data packet's tail); the old unbuffered path paid two
/// syscalls per packet for the 1-byte marker + 5-byte header alone.
const READ_BUFFER_CHUNK: usize = 32 * 1024;

#[derive(Debug)]
pub(super) struct Ed2kTransport {
    pub(super) aich_request_history: super::download::AichRequestHistory,
    pub(super) stream: TcpStream,
    pub(super) prefetched: VecDeque<u8>,
    pub(super) receive_cipher: Option<Rc4KeyStream>,
    pub(super) send_cipher: Option<Rc4KeyStream>,
    pub(super) mode: Ed2kTransportMode,
    /// Buffered inbound bytes, already decrypted (RC4 is a stream cipher, so
    /// the keystream is applied once, in arrival order, at fill time).
    /// `read_pos` marks how far the buffer has been consumed.
    read_buf: Vec<u8>,
    read_pos: usize,
    /// Exact socket bytes aligned with `read_buf`. The protocol reader decrypts
    /// `read_buf` in place, so diagnostics retain this parallel copy while the
    /// packet-diagnostics feature is enabled.
    #[cfg(feature = "packet-diagnostics")]
    read_wire_buf: Vec<u8>,
    #[cfg(feature = "packet-diagnostics")]
    read_capture: Option<Weak<Mutex<Ed2kTcpReadCapture>>>,
    #[cfg(feature = "packet-diagnostics")]
    diagnostic_peer_hash: Option<[u8; 16]>,
    /// Reusable ciphertext scratch for obfuscated sends, so every write does
    /// not allocate a fresh copy of the packet.
    write_buf: Vec<u8>,
    /// A returning grant drains cooperatively. A peer that stops reading
    /// must not pin file retirement while the listener owns the stream.
    pub(super) write_stop: Option<tokio_util::sync::CancellationToken>,
}

async fn write_or_stop<T>(
    stop: Option<&tokio_util::sync::CancellationToken>,
    write: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let Some(stop) = stop else {
        return write.await;
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "eD2k grant retired")),
        result = write => result,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ed2kTransportMode {
    Plaintext,
    Obfuscated,
}

impl Ed2kTransportMode {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Obfuscated => "obfuscated",
        }
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(crate) const fn is_obfuscated(self) -> bool {
        matches!(self, Self::Obfuscated)
    }
}

impl Ed2kTransport {
    /// Wait for actual frame bytes without consuming them from the receive buffer.
    pub(super) async fn prefetch_frame(&mut self) -> std::io::Result<()> {
        if !self.prefetched.is_empty() || self.read_pos < self.read_buf.len() {
            return Ok(());
        }
        self.fill_read_buf().await.map(|_| ())
    }

    pub(super) fn from_parts(
        stream: TcpStream,
        prefetched: VecDeque<u8>,
        receive_cipher: Option<Rc4KeyStream>,
        send_cipher: Option<Rc4KeyStream>,
        mode: Ed2kTransportMode,
    ) -> Self {
        Self {
            stream,
            prefetched,
            receive_cipher,
            send_cipher,
            mode,
            aich_request_history: Default::default(),
            read_buf: Vec::new(),
            read_pos: 0,
            #[cfg(feature = "packet-diagnostics")]
            read_wire_buf: Vec::new(),
            #[cfg(feature = "packet-diagnostics")]
            read_capture: None,
            #[cfg(feature = "packet-diagnostics")]
            diagnostic_peer_hash: None,
            write_buf: Vec::new(),
            write_stop: None,
        }
    }

    #[cfg(feature = "packet-diagnostics")]
    fn with_diagnostic_peer_hash(mut self, peer_hash: Option<[u8; 16]>) -> Self {
        self.diagnostic_peer_hash = peer_hash;
        self
    }

    #[cfg(not(feature = "packet-diagnostics"))]
    fn with_diagnostic_peer_hash(self, _peer_hash: Option<[u8; 16]>) -> Self {
        self
    }

    pub(super) async fn connect_outgoing(
        flow: &'static str,
        binding: crate::networking::EgressBinding,
        peer_addr: SocketAddr,
        local_connect_options: u8,
        peer_user_hash: Option<[u8; 16]>,
        peer_connect_options: Option<u8>,
        timeout: Duration,
    ) -> Result<Self> {
        let obfuscated = should_enable_outgoing_obfuscation(
            local_connect_options,
            peer_user_hash,
            peer_connect_options,
        )?;
        let bind_ip = binding.address;
        let socket = match peer_addr {
            SocketAddr::V4(_) => {
                TcpSocket::new_v4().context("failed to create outgoing eD2k TCP socket")?
            }
            SocketAddr::V6(_) => {
                anyhow::bail!("IPv6 callback peer connections are not supported yet: {peer_addr}")
            }
        };
        let bind_if_index = binding.interface_index("eD2k TCP")?;
        socket
            .bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
            .with_context(|| format!("failed to bind outgoing eD2k socket to {bind_ip}"))?;
        // Pin egress to the VPN tunnel interface (IP_UNICAST_IF) before connect so
        // the SYN + payload leave via the tunnel, not just bound by source IP —
        // solid VPN binding (eMule ApplyConfiguredIpv4UnicastInterface).
        emulebb_kad_dht::socket_opts::pin_egress_to_interface(
            socket2::SockRef::from(&socket),
            bind_if_index,
        )
        .with_context(|| {
            format!("failed to pin eD2k egress to the bind interface for {bind_ip}")
        })?;
        #[cfg(feature = "packet-diagnostics")]
        super::diag_event::emit_download_tcp_dial(flow, peer_addr, "started");
        let dial = tokio::time::timeout(timeout, socket.connect(peer_addr)).await;
        #[cfg(feature = "packet-diagnostics")]
        super::diag_event::emit_download_tcp_dial(
            flow,
            peer_addr,
            match &dial {
                Ok(Ok(_)) => "connected",
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => "refused",
                Ok(Err(_)) => "failed",
                Err(_) => "timed-out",
            },
        );
        let mut stream =
            match dial.with_context(|| format!("timed out connecting to eD2k peer {peer_addr}"))? {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    return Err(error).context(PeerTcpConnectRefused(peer_addr));
                }
                result => result?,
            };
        stream
            .set_nodelay(true)
            .with_context(|| format!("failed to enable TCP_NODELAY for peer {peer_addr}"))?;

        if obfuscated {
            let peer_user_hash = peer_user_hash.expect("validated above");
            let (receive_cipher, send_cipher) = tokio::time::timeout(
                timeout,
                negotiate_outgoing_obfuscation_handshake(
                    &mut stream,
                    peer_user_hash,
                    flow,
                    peer_addr,
                ),
            )
            .await
            .with_context(|| {
                format!("timed out negotiating eD2k obfuscation with peer {peer_addr}")
            })??;
            return Ok(Self::from_parts(
                stream,
                VecDeque::new(),
                Some(receive_cipher),
                Some(send_cipher),
                Ed2kTransportMode::Obfuscated,
            )
            .with_diagnostic_peer_hash(Some(peer_user_hash)));
        }

        Ok(Self::from_parts(
            stream,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        )
        .with_diagnostic_peer_hash(peer_user_hash))
    }

    pub(super) async fn accept(
        mut stream: TcpStream,
        obfuscation_user_hash: Option<[u8; 16]>,
    ) -> Result<Self> {
        let peer_addr = stream
            .peer_addr()
            .context("failed to resolve incoming eD2K peer address")?;
        let mut first_byte = [0u8; 1];
        match stream.read_exact(&mut first_byte).await {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(Self::from_parts(
                    stream,
                    VecDeque::new(),
                    None,
                    None,
                    Ed2kTransportMode::Plaintext,
                ));
            }
            Err(error) => return Err(error.into()),
        }

        if is_plain_ed2k_protocol_marker(first_byte[0]) {
            let mut prefetched = VecDeque::with_capacity(1);
            prefetched.push_back(first_byte[0]);
            return Ok(Self::from_parts(
                stream,
                prefetched,
                None,
                None,
                Ed2kTransportMode::Plaintext,
            ));
        }

        // WHY: Stock accepts only clear protocol markers when obfuscation is disabled.
        let local_user_hash =
            obfuscation_user_hash.context("inbound eD2K peer obfuscation disabled")?;
        let (receive_cipher, send_cipher) = accept_incoming_obfuscation_handshake(
            &mut stream,
            local_user_hash,
            first_byte[0],
            "listener",
            peer_addr,
        )
        .await?;
        Ok(Self::from_parts(
            stream,
            VecDeque::new(),
            Some(receive_cipher),
            Some(send_cipher),
            Ed2kTransportMode::Obfuscated,
        ))
    }

    async fn read_frame(&mut self) -> Result<Option<PeerTcpFrame>> {
        let Some(protocol) = self.read_u8().await? else {
            return Ok(None);
        };

        let mut header_rest = [0u8; TCP_PACKET_HEADER_LEN - 1];
        self.read_exact(&mut header_rest).await?;
        let packet_length = u32::from_le_bytes([
            header_rest[0],
            header_rest[1],
            header_rest[2],
            header_rest[3],
        ]);
        let opcode = header_rest[4];
        if !matches!(protocol, OP_EDONKEYPROT | OP_PACKEDPROT | OP_EMULEPROT) {
            anyhow::bail!("invalid eD2k peer protocol header 0x{protocol:02X}");
        }
        if packet_length == 0 {
            anyhow::bail!("invalid eD2k packet length 0");
        }

        let payload_len = usize::try_from(packet_length - 1).context("packet length overflow")?;
        if payload_len > MAX_ED2K_PACKET_LEN {
            anyhow::bail!(
                "oversized eD2k peer packet length {payload_len} exceeds {MAX_ED2K_PACKET_LEN}"
            );
        }
        let mut payload = vec![0u8; payload_len];
        self.read_exact(&mut payload).await?;
        // WHY: A complete bounded frame consumes exactly its on-wire length.
        // Stock can discard a bad packed payload and resume at the next header.
        let frame = match decode_peer_payload(protocol, payload) {
            Ok((protocol, payload)) => PeerTcpFrame::Packet(EmuleTcpPacket {
                protocol,
                opcode,
                payload,
            }),
            Err(error) if protocol == OP_PACKEDPROT => {
                tracing::debug!(
                    opcode,
                    compressed_len = payload_len,
                    %error,
                    "discarding malformed packed eD2K peer frame"
                );
                PeerTcpFrame::DroppedPacked(error)
            }
            Err(error) => return Err(error),
        };
        Ok(Some(frame))
    }

    #[cfg(any(test, not(feature = "packet-diagnostics")))]
    pub(super) async fn read_packet(&mut self) -> Result<Option<EmuleTcpPacket>> {
        loop {
            match self.read_frame().await? {
                Some(PeerTcpFrame::Packet(packet)) => return Ok(Some(packet)),
                Some(PeerTcpFrame::DroppedPacked(_error)) => {}
                None => return Ok(None),
            }
        }
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(super) async fn read_packet_diagnostic(
        &mut self,
        flow: &'static str,
        remote_addr: SocketAddr,
        phase: &str,
    ) -> Result<Option<EmuleTcpPacket>> {
        loop {
            let capture = Arc::new(Mutex::new(Ed2kTcpReadCapture::default()));
            self.read_capture = Some(Arc::downgrade(&capture));
            let mut guard = Ed2kTcpReadCaptureGuard {
                flow,
                remote_addr,
                transport_mode: self.mode,
                phase,
                peer_hash: self.diagnostic_peer_hash,
                capture,
                completed: false,
            };
            let result = self.read_frame().await;
            self.read_capture = None;
            match result {
                Ok(Some(PeerTcpFrame::Packet(packet))) => {
                    if let Some(peer_hash) = diagnostic_remote_peer_hash(&packet) {
                        self.diagnostic_peer_hash = Some(peer_hash);
                        guard.peer_hash = Some(peer_hash);
                    }
                    guard.emit_packet(&packet);
                    return Ok(Some(packet));
                }
                Ok(Some(PeerTcpFrame::DroppedPacked(error))) => {
                    guard.emit_terminal("dropped", format!("{error:#}"));
                }
                Ok(None) => {
                    guard.emit_terminal(
                        "recv_closed",
                        "peer closed stream on a packet boundary".to_string(),
                    );
                    return Ok(None);
                }
                Err(error) => {
                    guard.emit_terminal("dropped", format!("{error:#}"));
                    return Err(error);
                }
            }
        }
    }

    #[cfg(not(feature = "packet-diagnostics"))]
    pub(super) async fn read_packet_diagnostic(
        &mut self,
        _flow: &'static str,
        _remote_addr: SocketAddr,
        _phase: &str,
    ) -> Result<Option<EmuleTcpPacket>> {
        self.read_packet().await
    }

    #[cfg(test)]
    pub(super) async fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        if let Some(cipher) = self.send_cipher.as_mut() {
            self.write_buf.clear();
            self.write_buf.extend_from_slice(bytes);
            cipher.apply(&mut self.write_buf);
            write_or_stop(
                self.write_stop.as_ref(),
                self.stream.write_all(&self.write_buf),
            )
            .await?;
        } else {
            write_or_stop(self.write_stop.as_ref(), self.stream.write_all(bytes)).await?;
        }
        Ok(())
    }

    pub(super) async fn write_all_diagnostic(
        &mut self,
        flow: &'static str,
        remote_addr: SocketAddr,
        phase: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let mut writer = self.diagnostic_frame_writer(flow, remote_addr, phase, bytes);
        writer.write_chunk(bytes).await?;
        writer.finish()
    }

    #[cfg(feature = "packet-diagnostics")]
    pub(super) fn diagnostic_frame_writer<'transport, 'frame>(
        &'transport mut self,
        flow: &'static str,
        remote_addr: SocketAddr,
        phase: &'frame str,
        clear_frame: &'frame [u8],
    ) -> Ed2kTcpDiagnosticFrameWriter<'transport, 'frame> {
        let attempted_len = clear_frame.len();
        let transport_mode = self.mode;
        let peer_hash = self.diagnostic_peer_hash;
        Ed2kTcpDiagnosticFrameWriter {
            transport: self,
            clear_frame,
            wire_written: 0,
            capture: Ed2kTcpSendCapture {
                flow,
                remote_addr,
                transport_mode,
                phase,
                peer_hash,
                clear_frame,
                raw: Vec::with_capacity(attempted_len),
                attempted_len,
                completed: false,
            },
        }
    }

    #[cfg(not(feature = "packet-diagnostics"))]
    pub(super) fn diagnostic_frame_writer<'transport, 'frame>(
        &'transport mut self,
        _flow: &'static str,
        _remote_addr: SocketAddr,
        _phase: &'frame str,
        clear_frame: &'frame [u8],
    ) -> Ed2kTcpDiagnosticFrameWriter<'transport, 'frame> {
        Ed2kTcpDiagnosticFrameWriter {
            transport: self,
            clear_frame,
            wire_written: 0,
        }
    }

    /// Pull the next chunk off the socket into the (fully consumed) read
    /// buffer, decrypting it in place. Returns the byte count; 0 means EOF.
    ///
    /// Cancellation-safe: sessions wrap `read_packet` in timeouts and keep
    /// reading the same transport afterwards, so the buffer must never hold
    /// uninitialized "valid" bytes across a cancelled await. `read_buf`
    /// appends into spare capacity and only advances the length when the read
    /// completes; a cancelled fill leaves the (empty) buffer untouched.
    async fn fill_read_buf(&mut self) -> io::Result<usize> {
        debug_assert_eq!(self.read_pos, self.read_buf.len());
        self.read_buf.clear();
        self.read_pos = 0;
        self.read_buf.reserve(READ_BUFFER_CHUNK);
        let received = self.stream.read_buf(&mut self.read_buf).await?;
        #[cfg(feature = "packet-diagnostics")]
        {
            self.read_wire_buf.clear();
            self.read_wire_buf.extend_from_slice(&self.read_buf);
        }
        if received > 0
            && let Some(cipher) = self.receive_cipher.as_mut()
        {
            cipher.apply(&mut self.read_buf);
        }
        Ok(received)
    }

    #[cfg(feature = "packet-diagnostics")]
    fn active_read_capture(&self) -> Option<Arc<Mutex<Ed2kTcpReadCapture>>> {
        self.read_capture.as_ref()?.upgrade()
    }

    async fn read_u8(&mut self) -> Result<Option<u8>> {
        if let Some(byte) = self.prefetched.pop_front() {
            #[cfg(feature = "packet-diagnostics")]
            if let Some(capture) = self.active_read_capture() {
                let mut capture = capture.lock();
                capture.raw.push(byte);
                capture.clear_frame.push(byte);
            }
            return Ok(Some(byte));
        }
        if self.read_pos == self.read_buf.len() {
            match self.fill_read_buf().await {
                // EOF on a packet boundary is a clean close.
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let byte = self.read_buf[self.read_pos];
        #[cfg(feature = "packet-diagnostics")]
        if let Some(capture) = self.active_read_capture() {
            let mut capture = capture.lock();
            capture.raw.push(self.read_wire_buf[self.read_pos]);
            capture.clear_frame.push(byte);
        }
        self.read_pos += 1;
        Ok(Some(byte))
    }

    async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<()> {
        let mut offset = 0usize;
        while offset < bytes.len() {
            if let Some(byte) = self.prefetched.pop_front() {
                bytes[offset] = byte;
                #[cfg(feature = "packet-diagnostics")]
                if let Some(capture) = self.active_read_capture() {
                    let mut capture = capture.lock();
                    capture.raw.push(byte);
                    capture.clear_frame.push(byte);
                }
                offset += 1;
            } else {
                break;
            }
        }
        while offset < bytes.len() {
            let buffered = self.read_buf.len() - self.read_pos;
            if buffered == 0 {
                // A large remainder (payload body) skips the copy through the
                // buffer: read it directly and decrypt in place.
                if bytes.len() - offset >= READ_BUFFER_CHUNK {
                    while offset < bytes.len() {
                        let received = self.stream.read(&mut bytes[offset..]).await?;
                        if received == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eD2k stream closed mid-frame",
                            )
                            .into());
                        }
                        #[cfg(feature = "packet-diagnostics")]
                        let capture = self.active_read_capture();
                        #[cfg(feature = "packet-diagnostics")]
                        let raw = capture
                            .as_ref()
                            .map(|_| bytes[offset..offset + received].to_vec());
                        if let Some(cipher) = self.receive_cipher.as_mut() {
                            cipher.apply(&mut bytes[offset..offset + received]);
                        }
                        #[cfg(feature = "packet-diagnostics")]
                        if let (Some(capture), Some(raw)) = (capture, raw) {
                            let mut capture = capture.lock();
                            capture.raw.extend_from_slice(&raw);
                            capture
                                .clear_frame
                                .extend_from_slice(&bytes[offset..offset + received]);
                        }
                        offset += received;
                    }
                    return Ok(());
                }
                if self.fill_read_buf().await? == 0 {
                    // Mid-frame EOF: same error shape the unbuffered
                    // `read_exact` produced.
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "eD2k stream closed mid-frame",
                    )
                    .into());
                }
                continue;
            }
            let take = buffered.min(bytes.len() - offset);
            bytes[offset..offset + take]
                .copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
            #[cfg(feature = "packet-diagnostics")]
            if let Some(capture) = self.active_read_capture() {
                let mut capture = capture.lock();
                capture
                    .raw
                    .extend_from_slice(&self.read_wire_buf[self.read_pos..self.read_pos + take]);
                capture
                    .clear_frame
                    .extend_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
            }
            self.read_pos += take;
            offset += take;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::OP_HELLO;
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn queued_grant_cancellation_wins_over_a_stalled_or_writable_socket() {
        let stop = tokio_util::sync::CancellationToken::new();
        let write = write_or_stop(Some(&stop), std::future::pending::<io::Result<usize>>());
        tokio::pin!(write);
        tokio::select! {
            biased;
            result = &mut write => panic!("write completed before cancellation: {result:?}"),
            () = std::future::ready(()) => stop.cancel(),
        }
        assert_eq!(
            write.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        let (mut transport, peer) = transport_with_prefetched(Vec::new()).await;
        transport.write_stop = Some(stop.clone());
        assert!(transport.write_all(b"stale").await.is_err());
        assert!(
            transport
                .write_all_diagnostic("test", peer.local_addr().unwrap(), "send", b"stale")
                .await
                .is_err()
        );
    }

    /// Build a plaintext transport whose `read_packet` consumes only the
    /// `prefetched` bytes (the cap/header validation happens before any payload
    /// read). The TcpStream is a parked loopback connection used purely to
    /// satisfy the struct field; its contents are never read in these cases.
    async fn transport_with_prefetched(prefetched: Vec<u8>) -> (Ed2kTransport, TcpStream) {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        let stream = connect.await.unwrap();
        (
            Ed2kTransport::from_parts(
                stream,
                prefetched.into(),
                None,
                None,
                Ed2kTransportMode::Plaintext,
            ),
            // Returned so the caller controls the peer side (e.g. drop it to
            // force EOF on a payload read).
            server,
        )
    }

    #[cfg(feature = "packet-diagnostics")]
    fn start_test_read_capture(transport: &mut Ed2kTransport) -> Arc<Mutex<Ed2kTcpReadCapture>> {
        let capture = Arc::new(Mutex::new(Ed2kTcpReadCapture::default()));
        transport.read_capture = Some(Arc::downgrade(&capture));
        capture
    }

    fn header(protocol: u8, packet_length: u32, opcode: u8) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(TCP_PACKET_HEADER_LEN);
        bytes.push(protocol);
        bytes.extend_from_slice(&packet_length.to_le_bytes());
        bytes.push(opcode);
        bytes
    }

    #[tokio::test]
    async fn buffered_reads_frame_multiple_packets_from_one_burst() {
        use tokio::io::AsyncWriteExt as _;
        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        // Two packets sent as one burst: the buffered reader must frame both
        // (the second packet's bytes arrive inside the first fill).
        let mut burst = header(OP_EDONKEYPROT, 4, OP_HELLO);
        burst.extend_from_slice(&[1, 2, 3]);
        burst.extend(header(OP_EMULEPROT, 3, 0x42));
        burst.extend_from_slice(&[9, 8]);
        server.write_all(&burst).await.unwrap();

        let first = transport.read_packet().await.unwrap().unwrap();
        assert_eq!((first.protocol, first.opcode), (OP_EDONKEYPROT, OP_HELLO));
        assert_eq!(first.payload, vec![1, 2, 3]);
        let second = transport.read_packet().await.unwrap().unwrap();
        assert_eq!((second.protocol, second.opcode), (OP_EMULEPROT, 0x42));
        assert_eq!(second.payload, vec![9, 8]);

        // Clean EOF at a packet boundary stays a clean close.
        drop(server);
        assert!(transport.read_packet().await.unwrap().is_none());
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn diagnostic_capture_preserves_obfuscated_wire_and_clear_frame() {
        use super::super::derive_obfuscation_key;
        use tokio::io::AsyncWriteExt as _;

        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let user_hash = [0x31; 16];
        let random_key_part = [0x41, 0x42, 0x43, 0x44];
        let mut sender_cipher = derive_obfuscation_key(user_hash, 0x12, random_key_part);
        transport.receive_cipher = Some(derive_obfuscation_key(user_hash, 0x12, random_key_part));
        transport.mode = Ed2kTransportMode::Obfuscated;

        let mut clear_frame = header(OP_EDONKEYPROT, 4, OP_HELLO);
        clear_frame.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let mut raw = clear_frame.clone();
        sender_cipher.apply(&mut raw);
        server.write_all(&raw).await.unwrap();

        let capture = start_test_read_capture(&mut transport);
        let packet = transport.read_packet().await.unwrap().unwrap();
        transport.read_capture = None;
        let capture = capture.lock();

        assert_eq!(packet.payload, vec![0xAA, 0xBB, 0xCC]);
        assert_eq!(capture.raw, raw);
        assert_eq!(capture.clear_frame, clear_frame);
        assert_ne!(capture.raw, capture.clear_frame);
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn diagnostic_capture_preserves_rejected_packed_frame() {
        use tokio::io::AsyncWriteExt as _;

        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let mut frame = header(OP_PACKEDPROT, 4, OP_HELLO);
        frame.extend_from_slice(&[0x01, 0x02, 0x03]);
        server.write_all(&frame).await.unwrap();

        let capture = start_test_read_capture(&mut transport);
        let Some(PeerTcpFrame::DroppedPacked(error)) = transport.read_frame().await.unwrap() else {
            panic!("invalid packed payload must be discarded");
        };
        transport.read_capture = None;
        let capture = capture.lock();

        assert!(
            error.to_string().contains("zlib"),
            "unexpected error: {error}"
        );
        assert_eq!(capture.raw, frame);
        assert_eq!(capture.clear_frame, frame);
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn diagnostic_capture_preserves_partial_large_payload_before_eof() {
        use tokio::io::AsyncWriteExt as _;

        let payload_len = READ_BUFFER_CHUNK;
        let packet_length = u32::try_from(payload_len + 1).unwrap();
        let header = header(OP_EDONKEYPROT, packet_length, OP_HELLO);
        let partial_payload = vec![0x5A; 1024];
        let (mut transport, mut server) = transport_with_prefetched(header.clone()).await;
        server.write_all(&partial_payload).await.unwrap();
        drop(server);

        let capture = start_test_read_capture(&mut transport);
        let error = transport
            .read_packet()
            .await
            .expect_err("partial large payload must end with EOF");
        transport.read_capture = None;
        let capture = capture.lock();
        let mut expected = header;
        expected.extend_from_slice(&partial_payload);

        assert!(
            error.to_string().contains("closed mid-frame"),
            "unexpected error: {error}"
        );
        assert_eq!(capture.raw, expected);
        assert_eq!(capture.clear_frame, expected);
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn diagnostic_send_writes_exact_obfuscated_frame() {
        use super::super::derive_obfuscation_key;
        use tokio::io::AsyncReadExt as _;

        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let user_hash = [0x51; 16];
        let random_key_part = [0x61, 0x62, 0x63, 0x64];
        let mut expected_cipher = derive_obfuscation_key(user_hash, 0x12, random_key_part);
        transport.send_cipher = Some(derive_obfuscation_key(user_hash, 0x12, random_key_part));
        transport.mode = Ed2kTransportMode::Obfuscated;

        let mut clear_frame = header(OP_EDONKEYPROT, 4, OP_HELLO);
        clear_frame.extend_from_slice(&[0xCA, 0xFE, 0x01]);
        let mut expected_raw = clear_frame.clone();
        expected_cipher.apply(&mut expected_raw);
        let remote_addr = server.local_addr().unwrap();

        transport
            .write_all_diagnostic("test", remote_addr, "send", &clear_frame)
            .await
            .unwrap();
        let mut actual_raw = vec![0u8; expected_raw.len()];
        server.read_exact(&mut actual_raw).await.unwrap();

        assert_eq!(actual_raw, expected_raw);
        assert_ne!(actual_raw, clear_frame);
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn diagnostic_frame_writer_preserves_one_obfuscated_frame_across_chunks() {
        use super::super::derive_obfuscation_key;
        use tokio::io::AsyncReadExt as _;

        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let user_hash = [0x71; 16];
        let random_key_part = [0x81, 0x82, 0x83, 0x84];
        let mut expected_cipher = derive_obfuscation_key(user_hash, 0x12, random_key_part);
        transport.send_cipher = Some(derive_obfuscation_key(user_hash, 0x12, random_key_part));
        transport.mode = Ed2kTransportMode::Obfuscated;

        let mut clear_frame = header(OP_EDONKEYPROT, 8, OP_HELLO);
        clear_frame.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70]);
        let mut expected_raw = clear_frame.clone();
        expected_cipher.apply(&mut expected_raw);
        let remote_addr = server.local_addr().unwrap();

        let mut writer =
            transport.diagnostic_frame_writer("test", remote_addr, "send", &clear_frame);
        for chunk in clear_frame.chunks(3) {
            writer.write_chunk(chunk).await.unwrap();
        }
        writer.finish().unwrap();

        let mut actual_raw = vec![0u8; expected_raw.len()];
        server.read_exact(&mut actual_raw).await.unwrap();
        assert_eq!(actual_raw, expected_raw);
    }

    #[tokio::test]
    async fn timed_out_idle_read_keeps_the_transport_usable() {
        use tokio::io::AsyncWriteExt as _;
        // Sessions wrap read_packet in timeouts and keep reading afterwards
        // (queue-waiting peers). A cancelled idle wait must not corrupt the
        // read buffer: the next read still frames the next packet exactly.
        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            transport.read_packet(),
        )
        .await;
        assert!(timed_out.is_err(), "idle read must time out");

        let mut packet = header(OP_EDONKEYPROT, 2, OP_HELLO);
        packet.push(0x7F);
        server.write_all(&packet).await.unwrap();
        let read = transport.read_packet().await.unwrap().unwrap();
        assert_eq!((read.protocol, read.opcode), (OP_EDONKEYPROT, OP_HELLO));
        assert_eq!(read.payload, vec![0x7F]);
    }

    #[cfg(feature = "packet-diagnostics")]
    #[tokio::test]
    async fn cancelled_diagnostic_read_releases_capture_and_keeps_transport_usable() {
        use tokio::io::AsyncWriteExt as _;

        let (mut transport, mut server) = transport_with_prefetched(Vec::new()).await;
        let remote_addr = server.local_addr().unwrap();
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            transport.read_packet_diagnostic("test", remote_addr, "session"),
        )
        .await;
        assert!(timed_out.is_err(), "idle diagnostic read must time out");
        assert!(
            transport
                .read_capture
                .as_ref()
                .is_some_and(|capture| capture.upgrade().is_none()),
            "cancelled capture must not remain writable"
        );

        let mut packet = header(OP_EDONKEYPROT, 2, OP_HELLO);
        packet.push(0x7F);
        server.write_all(&packet).await.unwrap();
        let read = transport
            .read_packet_diagnostic("test", remote_addr, "session")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((read.protocol, read.opcode), (OP_EDONKEYPROT, OP_HELLO));
        assert_eq!(read.payload, vec![0x7F]);
        assert!(transport.read_capture.is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_declared_packet_length_without_allocating() {
        // A hostile peer declares packet_length = 0xFFFFFFFF (~4GB). The cap
        // must reject it before the payload buffer is allocated.
        let (mut transport, _server) =
            transport_with_prefetched(header(OP_EDONKEYPROT, u32::MAX, OP_HELLO)).await;
        let err = transport
            .read_packet()
            .await
            .expect_err("oversized declared length must be rejected");
        assert!(
            err.to_string()
                .contains("oversized eD2k peer packet length"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn accepts_declared_length_at_the_cap_boundary() {
        // packet_length = MAX_ED2K_PACKET_LEN + 1 -> payload_len == cap, allowed
        // by the bound (it only rejects payload_len > cap). The payload read
        // then fails on the closed parked stream, proving we got past the cap.
        let packet_length = u32::try_from(MAX_ED2K_PACKET_LEN + 1).unwrap();
        let (mut transport, server) =
            transport_with_prefetched(header(OP_EDONKEYPROT, packet_length, OP_HELLO)).await;
        // Close the peer side so the (allowed) payload read fails with EOF
        // instead of blocking forever.
        drop(server);
        let err = transport
            .read_packet()
            .await
            .expect_err("payload read should fail on the closed peer");
        // The failure must come from the payload read, NOT the oversized cap.
        assert!(
            !err.to_string()
                .contains("oversized eD2k peer packet length"),
            "boundary length must not trip the cap: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_unknown_protocol_header() {
        // Protocol byte not in {0xE3, 0xD4, 0xC5} -> drop (ERR_WRONGHEADER).
        let (mut transport, _server) = transport_with_prefetched(header(0x12, 5, OP_HELLO)).await;
        let err = transport
            .read_packet()
            .await
            .expect_err("bad protocol header must be rejected");
        assert!(
            err.to_string()
                .contains("invalid eD2k peer protocol header"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn rejects_zero_packet_length() {
        let (mut transport, _server) =
            transport_with_prefetched(header(OP_EDONKEYPROT, 0, OP_HELLO)).await;
        let err = transport
            .read_packet()
            .await
            .expect_err("zero packet length must be rejected");
        assert!(
            err.to_string().contains("invalid eD2k packet length 0"),
            "unexpected error: {err}"
        );
    }
}
