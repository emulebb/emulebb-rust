use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Result, bail};
use tracing::{debug, error, info, warn};

use crate::ed2k_string::Ed2kStringEncoding;
use crate::ed2k_tcp::{Ed2kCallbackSessionOrigin, Ed2kCallbackSessionRequest};
use crate::reachability::ServerReachabilityWriter;

use super::offer_policy::{OfferFilesCapabilityAdvertisement, OfferFilesPolicy};
use super::server_description::valid_dynamic_host;
use super::server_events::Ed2kServerListEvent;
use super::tag_codec::{DecodedTag, DecodedTagName, DecodedTagValue, decode_tag_details};
use super::types::{CallbackRequest, ServerSessionContext};
use super::{
    Ed2kPacket, OP_CALLBACK_FAIL, OP_CALLBACKREQUESTED, OP_IDCHANGE, OP_QUERY_MORE_RESULT,
    OP_REJECT, OP_SEARCHREQUEST, OP_SEARCHRESULT, OP_SERVERIDENT, OP_SERVERLIST, OP_SERVERMESSAGE,
    OP_SERVERSTATUS, ProbeSearchState, SERVER_TCP_FLAG_UNICODE, ST_DESCRIPTION, ST_HARDFILES,
    ST_SERVERNAME, ST_SOFTFILES, ServerSession, ServerSessionPhase, TAGTYPE_UINT32,
    decode_ed2k_string, decode_search_result_page, decode_server_list,
    dump_ed2k_server_callback_applied, dump_ed2k_server_ident_applied,
    dump_ed2k_server_status_applied, encode_search_request, format_connect_options,
    format_server_flags, ipv4_from_client_id, is_low_id, log_search_result_page,
    send_connected_server_startup, wait_for_offer_files_settle,
};

pub(super) fn log_uncorrelated_server_reject(endpoint: SocketAddr, payload_len: usize) {
    warn!(
        "ED2K server {} sent uncorrelated OP_REJECT payload_len={}; preserving session and pending operations",
        endpoint, payload_len
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CallbackRefusal {
    Untagged,
    Target(u32),
}

pub(super) fn decode_callback_refusal(payload: &[u8]) -> Option<CallbackRefusal> {
    match payload {
        [] => Some(CallbackRefusal::Untagged),
        // Current eD2K-server and eNode-go name the LowID for classic callback
        // reasons: target gone (5), target unreachable (7), or rate limited (8).
        [a, b, c, d, 5 | 7 | 8] => Some(CallbackRefusal::Target(u32::from_le_bytes([
            *a, *b, *c, *d,
        ]))),
        _ => None,
    }
}

#[derive(Debug)]
struct TcpServerStatus {
    users: u32,
    files: u32,
}

impl TcpServerStatus {
    fn decode(payload: &[u8]) -> Option<Self> {
        let (users, rest) = payload.split_first_chunk::<4>()?;
        Some(Self {
            users: u32::from_le_bytes(*users),
            files: u32::from_le_bytes(*rest.first_chunk()?),
        })
    }

    async fn apply(self, session: &ServerSession, context: &ServerSessionContext) -> Result<()> {
        let Self { users, files } = self;
        {
            let mut guard = session.state.write().await;
            if !context.activation.is_active()
                || context.session_cancel.is_cancelled()
                || context.shutdown.load(std::sync::atomic::Ordering::Acquire)
            {
                bail!("ED2K server route retired during status update");
            }
            guard.server_users = Some(users);
            guard.server_files = Some(files);
        }
        dump_ed2k_server_status_applied(session, users, files);
        debug!(
            "ED2K server status from {}: users={} files={}",
            session.endpoint, users, files
        );
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(super) struct PendingServerMetadata {
    frames: Vec<Ed2kPacket>,
    status: Option<TcpServerStatus>,
}

impl PendingServerMetadata {
    fn retain(&mut self, packet: Ed2kPacket) {
        const MAX_FRAMES: usize = 8;
        const MAX_BYTES: usize = 64 * 1024;
        // WHY: Some servers send status before IDCHANGE. Keep the latest
        // complete pair private until activation, independent of banner limits.
        if packet.opcode == OP_SERVERSTATUS {
            if let Some(status) = TcpServerStatus::decode(&packet.payload) {
                self.status = Some(status);
            }
            return;
        }
        if matches!(packet.opcode, OP_SERVERIDENT | OP_SERVERMESSAGE)
            && self.frames.len() < MAX_FRAMES
            && self
                .frames
                .iter()
                .map(|saved| saved.payload.len())
                .sum::<usize>()
                + packet.payload.len()
                <= MAX_BYTES
        {
            self.frames.push(packet);
        }
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
pub(super) async fn handle_server_packet(
    session: &mut ServerSession,
    packet: Ed2kPacket,
    context: &ServerSessionContext,
    reachability_writer: &ServerReachabilityWriter,
    allow_probe_search: bool,
) -> Result<()> {
    if !context.activation.is_active() && packet.opcode != OP_IDCHANGE {
        session.pending_metadata.retain(packet);
        return Ok(());
    }
    match packet.opcode {
        OP_IDCHANGE => {
            let id_change = decode_id_change_payload(&packet.payload)?;
            session.inbound_probe = None;
            if id_change.client_id == 0 {
                // WHY: Stock leaves an established assignment intact. Its login
                // deadline is already retired, so returning to pending would
                // strand the active socket.
                if session.login_accepted {
                    if id_change.server_flags.is_some() {
                        let flags = session.accepted_server_flags(id_change.server_flags);
                        session.server_flags = flags;
                        session.state.write().await.server_flags = flags;
                    }
                    return Ok(());
                }
                if context.activation.is_active() {
                    // `last_client_id` is successful-login history. A zero ID
                    // rejects this login attempt but cannot erase that history.
                    reachability_writer.clear_server_public_ip();
                    reachability_writer.publish_peer_assignment(session.trace_id, None);
                }
                {
                    let mut guard = session.state.write().await;
                    // Stock stays in CS_WAITFORLOGIN after a zero ID and lets
                    // CONSERVTIMEOUT retire the pending attempt.
                    guard.connecting = true;
                    guard.connected = false;
                    guard.client_id = None;
                    guard.server_flags = id_change.server_flags;
                }
                session.assigned_client_id = None;
                session.server_flags = id_change.server_flags;
                session.login_accepted = false;
                info!(
                    "ED2K server {} returned zero client_id in OP_IDCHANGE; login not accepted",
                    session.endpoint
                );
                return Ok(());
            }
            let server_flags = session.accepted_server_flags(id_change.server_flags);
            let first_login = !session.login_accepted;
            let previous = session.assigned_client_id;
            let selected = session.firewall_recheck.is_some();
            let mut listener_updated = false;
            let crypt_port = session
                .receive_cipher
                .is_some()
                .then_some(session.endpoint.port());
            {
                let mut guard = session.state.write().await;
                if !session.login_accepted {
                    // `trace_id` is allocated from the process-global server
                    // session counter. Do not increment the attempt-local state:
                    // parallel transports and reconnects begin from independent
                    // snapshots and could otherwise reuse generation 1.
                    guard.session_generation = session.trace_id;
                    guard.offer_files_publication.reset();
                } else if let (Some(check), Some(previous)) =
                    (&mut session.firewall_recheck, previous)
                {
                    // Assignment and callback admission share the same writer
                    // lock. A stale listener cannot inherit a new server ID.
                    let Some(observed) =
                        reachability_writer.tcp_recheck_observation(check.assigned().bound_port())
                    else {
                        bail!("ED2K server route retired during ID update");
                    };
                    if guard.session_generation != session.trace_id
                        || !context.activation.is_active()
                        || context.session_cancel.is_cancelled()
                    {
                        bail!("ED2K server session superseded during ID update");
                    }
                    listener_updated = check.assignment(
                        previous,
                        id_change.client_id,
                        &observed,
                        tokio::time::Instant::now(),
                    );
                    if listener_updated {
                        guard.login_callback = Some(check.assigned().clone());
                    }
                    tracing::debug!(
                        generation = session.trace_id,
                        listener_generation = observed.endpoint.tcp_revision(),
                        independently_verified = observed.confirmed,
                        recheck_count = check.requests(),
                        was_low_id = is_low_id(previous),
                        low_id = is_low_id(id_change.client_id),
                        listener_updated,
                        "ED2K selected server assignment"
                    );
                }
                guard.connecting = false;
                guard.connected = true;
                guard.client_id = Some(id_change.client_id);
                guard.server_flags = server_flags;
                if crypt_port.is_some() {
                    guard.server_obfuscation_port_tcp = crypt_port;
                }
            }
            // A selected background socket stays connected across ID changes.
            // Keep the one-shot path independent of the background publisher.
            let connected_transition =
                first_login || (!selected && previous != Some(id_change.client_id));
            info!(
                "ED2K server assigned client_id={} high_id={} server_flags={} reported_client_ip={}",
                id_change.client_id,
                !is_low_id(id_change.client_id),
                format_server_flags(server_flags.unwrap_or_default()),
                id_change
                    .reported_client_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            session.assigned_client_id = Some(id_change.client_id);
            session.server_flags = server_flags;
            session.login_accepted = true;
            session.pending_login_deadline = None;
            if !context.activation.wait_until_active().await {
                bail!("ED2K server attempt retired before session activation");
            }
            // Take the state lock before checking route ownership. The
            // selected session must not yield between that check and publishing
            // a newly advertised listener. A proven transport always wins.
            let advertised =
                match id_change.advertised_tcp_listener(context.hello_identity.connect_options) {
                    Some(port) if crypt_port.is_none() => Some((port, session.state.write().await)),
                    _ => None,
                };
            // Learn our public IP exactly as eMule does (theApp.SetPublicIP).
            // HighID: the OP_IDCHANGE client_id IS our public IPv4. LowID: we are
            // firewalled, but the server may still report our real external IP
            // (ServerSocket.cpp: `if IsLowID(clientid) && reportedIP != 0
            // SetPublicIP(reportedIP)`), used only when it is itself non-LowID.
            let reported = if is_low_id(id_change.client_id) {
                id_change
                    .reported_client_ip
                    .filter(|ip| !is_low_id(u32::from_le_bytes(ip.octets())))
            } else {
                Some(ipv4_from_client_id(id_change.client_id))
            };
            let update = match reported {
                Some(ip) => reachability_writer.set_server_public_ip(ip),
                None => reachability_writer.clear_server_public_ip(),
            };
            // WHY: Reporting our exit can synchronously revoke VPN Guard.
            // Task abort takes effect only after yielding, so stop this poll
            // before login side effects, server-list requests or queued work.
            if update == crate::reachability::ReachabilityUpdate::RejectedStale
                || !context.activation.is_active()
                || context.shutdown.load(std::sync::atomic::Ordering::Acquire)
                || context.session_cancel.is_cancelled()
            {
                bail!("ED2K server route retired during login");
            }
            if let (Some(check), Some(ip)) = (&mut session.firewall_recheck, reported) {
                check.accepted_server_address(ip);
            }
            let learned_port = advertised.and_then(|(port, mut state)| {
                if state.server_obfuscation_port_tcp.is_some()
                    || !context
                        .tcp_history
                        .record_advertised(&session.directory_key, port)
                {
                    return None;
                }
                state.server_obfuscation_port_tcp = Some(port);
                Some(port)
            });
            if first_login {
                session.enable_dead_peer_detection();
            }
            let was_low = previous.is_some_and(is_low_id);
            let now_low = is_low_id(id_change.client_id);
            // The server can revise an assignment without attributing it to
            // the current listener. Only a winning login or a matched recheck
            // can authorize a new HighID on a separate established peer.
            if first_login || listener_updated || previous != Some(id_change.client_id) {
                let authorized = first_login || listener_updated || now_low;
                reachability_writer.publish_peer_assignment(
                    session.trace_id,
                    authorized.then_some(id_change.client_id),
                );
            }
            if selected
                && (was_low != now_low
                    || (!now_low && (listener_updated || previous != Some(id_change.client_id))))
                && session
                    .firewall_recheck
                    .as_ref()
                    .is_some_and(|check| check.assigned().tcp_assignment_current())
            {
                session.refresh_listener_offers();
            }
            context
                .last_client_id
                .store(id_change.client_id, std::sync::atomic::Ordering::Relaxed);
            context.smart_id.record_assignment(id_change.client_id);
            if connected_transition && let Some(port) = crypt_port {
                // Retired parallel attempts must not promote a port.
                context
                    .tcp_history
                    .record_accepted(&session.directory_key, port);
            }
            // eMule `CServerList::ServerStats`: a successful connect resets the
            // server's fail-count. Report the login so the core clears it.
            if let Some(sender) = context.server_list_events.as_ref() {
                if connected_transition {
                    let _ = sender.send(Ed2kServerListEvent::ConnectSucceeded {
                        endpoint: session.directory_key.clone(),
                        obfuscation_tcp_port: crypt_port,
                    });
                }
                if let Some(port) = learned_port {
                    let _ = sender.send(Ed2kServerListEvent::TcpListenerAdvertised {
                        endpoint: session.directory_key.clone(),
                        port,
                    });
                }
            }
            if connected_transition {
                let pending = std::mem::take(&mut session.pending_metadata);
                if let Some(status) = pending.status {
                    status.apply(session, context).await?;
                }
                for saved in pending.frames {
                    if saved.opcode == OP_SERVERIDENT {
                        apply_server_ident(session, &saved.payload, false, context).await;
                    } else if let Err(error) =
                        apply_server_message(session, context, &saved.payload).await
                    {
                        debug!(%error, endpoint = %session.endpoint, "ignoring malformed pre-login eD2K server message");
                    }
                }
                send_connected_server_startup(
                    session,
                    &context.shared_catalog,
                    context.bind_ip,
                    context.hello_identity.tcp_port,
                    context.add_servers_from_server,
                )
                .await?;
            }
            if allow_probe_search && !selected {
                maybe_send_probe_search(session, context).await?;
            }
        }
        OP_SEARCHRESULT => {
            let ProbeSearchState::Active { received_pages } = session.probe_search_state else {
                debug!(
                    endpoint = %session.endpoint,
                    probe_state = ?session.probe_search_state,
                    payload_len = packet.payload.len(),
                    "ignoring uncorrelated ED2K OP_SEARCHRESULT"
                );
                return Ok(());
            };
            let page = match decode_search_result_page(&packet.payload) {
                Ok(page) => page,
                Err(error) => {
                    warn!(
                        "ignoring malformed ED2K probe OP_SEARCHRESULT from {} payload_len={}: {error}",
                        session.endpoint,
                        packet.payload.len()
                    );
                    return Ok(());
                }
            };
            session.note_keyword_page();
            log_search_result_page(session.endpoint, &page.files);
            let received_pages = received_pages + 1;
            if page.should_request_more(received_pages) {
                session.probe_search_state = ProbeSearchState::Active { received_pages };
                session.set_phase(
                    ServerSessionPhase::AwaitingMore,
                    "probe search reported more results; requesting another page",
                );
                session.send_packet(OP_QUERY_MORE_RESULT, &[]).await?;
            } else {
                session.probe_search_state = ProbeSearchState::Completed;
                session.set_phase(ServerSessionPhase::Completed, "probe search completed");
            }
        }
        OP_SERVERSTATUS => {
            if let Some(status) = TcpServerStatus::decode(&packet.payload) {
                status.apply(session, context).await?;
            }
        }
        OP_SERVERIDENT => {
            let post_login = session.login_accepted;
            apply_server_ident(session, &packet.payload, post_login, context).await;
            if allow_probe_search {
                maybe_send_probe_search(session, context).await?;
            }
        }
        OP_SERVERLIST => {
            // Decode the `(ip, port)` server entries and report them to the core
            // for merge+dedup into the server list (eMule
            // `CServerSocket::ProcessPacket` OP_SERVERLIST -> AddServer, gated by
            // `GetAddServersFromServer`). The core owns the persisted store and
            // the "add servers from server" preference.
            let discovered = decode_server_list(&packet.payload);
            debug!(
                "ED2K server {} returned {} server list entries ({} usable)",
                session.endpoint,
                packet.payload.first().copied().unwrap_or_default(),
                discovered.len()
            );
            // eMule accepts servers from OP_SERVERLIST only when
            // `GetAddServersFromServer()` is set (the same preference that gates
            // the OP_GETSERVERLIST request). With the stock default (false) an
            // unsolicited OP_SERVERLIST reply is decoded for logging but never
            // merged into the local server list.
            if context.add_servers_from_server
                && !discovered.is_empty()
                && let Some(sender) = context.server_list_events.as_ref()
            {
                let _ = sender.send(Ed2kServerListEvent::DiscoveredServers(discovered));
            }
            if allow_probe_search {
                maybe_send_probe_search(session, context).await?;
            }
        }
        OP_SERVERMESSAGE => {
            apply_server_message(session, context, &packet.payload).await?;
            if allow_probe_search {
                maybe_send_probe_search(session, context).await?;
            }
        }
        OP_CALLBACKREQUESTED => {
            if let Some(callback) = decode_callback_request(&packet.payload)? {
                debug!(
                    "ED2K server requested callback from peer {} transport_hint={} payload_len={}",
                    callback.peer_addr,
                    callback
                        .connect_options
                        .map(format_connect_options)
                        .unwrap_or_else(|| "plaintext".to_string()),
                    packet.payload.len()
                );
                if let Err(error) =
                    context
                        .callback_sessions
                        .try_start(Ed2kCallbackSessionRequest {
                            peer_addr: callback.peer_addr,
                            expected_user_hash: callback.user_hash,
                            peer_connect_options: callback.connect_options,
                            timeout: context.connect_timeout,
                            origin: Ed2kCallbackSessionOrigin::Server,
                        })
                {
                    debug!(
                        "ED2K callback peer dispatch failed peer={}: {error}",
                        callback.peer_addr
                    );
                } else {
                    dump_ed2k_server_callback_applied(session, callback, packet.payload.len());
                }
            }
        }
        OP_CALLBACK_FAIL => {
            let attributed = decode_callback_refusal(&packet.payload).is_some_and(|refusal| {
                session
                    .callback_requests
                    .refuse(refusal, tokio::time::Instant::now())
            });
            debug!(
                endpoint = %session.endpoint,
                attributed,
                payload_len = packet.payload.len(),
                "ED2K server callback failed notification"
            );
        }
        OP_REJECT => {
            // OP_REJECT is a null, uncorrelated server notice. Stock eMule and
            // aMule log it and keep the socket alive; neither attributes it to
            // an in-flight request. Doing so from the latest transmitted opcode
            // is unsafe because several commands can be outstanding and an
            // earlier rejection can already be queued in TCP while a later
            // command is sent. Typed replies and per-request deadlines remain
            // the only authorities for completing background operations.
            log_uncorrelated_server_reject(session.endpoint, packet.payload.len());
        }
        opcode => {
            debug!(
                "ignoring unsupported ED2K server opcode=0x{:02X} from {} payload_len={}",
                opcode,
                session.endpoint,
                packet.payload.len()
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerMessageLineKind {
    Information,
    Warning,
    Error,
}

async fn apply_server_message(
    session: &ServerSession,
    context: &ServerSessionContext,
    payload: &[u8],
) -> Result<()> {
    if let Some(message) =
        decode_ed2k_string(payload, server_string_encoding(session.server_flags))?
    {
        let decoded = decode_server_message(&message);
        for line in &decoded.lines {
            match line.kind {
                ServerMessageLineKind::Error => {
                    error!("ED2K server error from {}: {}", session.endpoint, line.text);
                }
                ServerMessageLineKind::Warning => {
                    warn!(
                        "ED2K server warning from {}: {}",
                        session.endpoint, line.text
                    );
                }
                ServerMessageLineKind::Information => {
                    info!(
                        "ED2K server message from {}: {}",
                        session.endpoint, line.text
                    );
                }
            }
        }
        if decoded.version.is_some() || decoded.dynamic_host.is_some() {
            {
                let mut guard = session.state.write().await;
                if let Some(version) = decoded.version.as_ref() {
                    guard.server_version = Some(version.clone());
                }
                if let Some(dynamic_host) = decoded.dynamic_host.as_ref() {
                    guard.server_dynamic_host = Some(dynamic_host.clone());
                }
            }
            if let Some(sender) = context.server_list_events.as_ref() {
                let _ = sender.send(Ed2kServerListEvent::MetadataUpdated {
                    endpoint: session.directory_key.clone(),
                    udp_evidence: None,
                    name: None,
                    description: None,
                    dynamic_host: decoded.dynamic_host,
                    version: decoded.version,
                    auxiliary_ports: Vec::new(),
                });
            }
        }
    }
    Ok(())
}

async fn apply_server_ident(
    session: &mut ServerSession,
    payload: &[u8],
    post_login: bool,
    context: &ServerSessionContext,
) {
    if post_login && session.has_server_ident_snapshot() {
        debug!(
            "ignoring repeated ED2K server ident from {} after the connection snapshot was fixed",
            session.endpoint
        );
        return;
    }
    let ident = decode_server_ident_snapshot(payload);
    {
        let mut guard = session.state.write().await;
        if let Some(name) = &ident.name {
            guard.server_name = Some(name.clone());
        }
        if let Some(description) = &ident.description {
            guard.server_description = Some(description.clone());
        }
    }
    dump_ed2k_server_ident_applied(session, ident.name.as_deref(), ident.description.as_deref());
    // Pre-login identity may describe the server. Negotiation still belongs
    // to the first eligible post-login advertisement.
    if post_login {
        session
            .observe_offer_files_ident(&ident, &context.shared_catalog)
            .await;
    }
    debug!(
        "ED2K server ident from {}: name={} description={} offer_files_capability={:?}",
        session.endpoint,
        ident.name.as_deref().unwrap_or("-"),
        ident.description.as_deref().unwrap_or("-"),
        ident.offer_files_capability,
    );
    if (ident.name.is_some() || ident.description.is_some())
        && let Some(sender) = context.server_list_events.as_ref()
    {
        let _ = sender.send(Ed2kServerListEvent::MetadataUpdated {
            endpoint: session.directory_key.clone(),
            udp_evidence: None,
            name: ident.name,
            description: ident.description,
            dynamic_host: None,
            version: None,
            auxiliary_ports: Vec::new(),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerMessageLine {
    kind: ServerMessageLineKind,
    text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DecodedServerMessage {
    lines: Vec<ServerMessageLine>,
    version: Option<String>,
    dynamic_host: Option<String>,
}

fn decode_server_message(message: &str) -> DecodedServerMessage {
    const VERSION_PREFIX: &str = "server version";
    const DYNAMIC_IP_PREFIX: &str = "[emDynIP: ";

    let mut decoded = DecodedServerMessage::default();
    for line in message
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let kind = if line.starts_with("ERROR") {
            ServerMessageLineKind::Error
        } else if line.starts_with("WARNING") {
            ServerMessageLineKind::Warning
        } else {
            ServerMessageLineKind::Information
        };
        let text = match kind {
            ServerMessageLineKind::Error => line["ERROR".len()..]
                .trim_start_matches([':', ' '])
                .to_string(),
            ServerMessageLineKind::Warning => line["WARNING".len()..]
                .trim_start_matches([':', ' '])
                .to_string(),
            ServerMessageLineKind::Information => line.to_string(),
        };
        decoded.lines.push(ServerMessageLine { kind, text });

        if line
            .get(..VERSION_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(VERSION_PREFIX))
        {
            let version = line[VERSION_PREFIX.len()..]
                .trim_start_matches([':', ' '])
                .trim();
            if !version.is_empty() {
                decoded.version = Some(version.to_string());
            }
        }

        if let Some(start) = line.find(DYNAMIC_IP_PREFIX) {
            let value_start = start + DYNAMIC_IP_PREFIX.len();
            if let Some(relative_end) = line[value_start..].find(']') {
                let value = &line[value_start..value_start + relative_end];
                if let Some(dynamic_host) = valid_dynamic_host(value) {
                    decoded.dynamic_host = Some(dynamic_host);
                }
            }
        }
    }
    decoded
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IdChangePayload {
    pub(super) client_id: u32,
    pub(super) server_flags: Option<u32>,
    pub(super) reported_client_ip: Option<Ipv4Addr>,
    pub(super) obfuscation_tcp_port: Option<u16>,
}

impl IdChangePayload {
    fn advertised_tcp_listener(self, connect_options: u8) -> Option<u16> {
        self.obfuscation_tcp_port.filter(|_| {
            connect_options & crate::ed2k_tcp::EMULE_CRYPT_SUPPORTS != 0
                && self.server_flags.unwrap_or_default() & super::SERVER_TCP_FLAG_TCPOBFUSCATION
                    != 0
        })
    }
}

pub(super) fn decode_id_change_payload(payload: &[u8]) -> Result<IdChangePayload> {
    if payload.len() < 4 {
        anyhow::bail!("short OP_IDCHANGE payload");
    }
    let client_id = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let server_flags =
        (payload.len() >= 8).then(|| u32::from_le_bytes(payload[4..8].try_into().unwrap()));
    let reported_client_ip = (payload.len() >= 16)
        .then(|| u32::from_le_bytes(payload[12..16].try_into().unwrap()))
        .filter(|client_id| !is_low_id(*client_id))
        .map(ipv4_from_client_id);

    // The fifth word is the server's TCP listener. The sixth, when
    // present, describes the client and must never become a dial target.
    let obfuscation_tcp_port = payload
        .get(16..20)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0);

    Ok(IdChangePayload {
        client_id,
        server_flags,
        reported_client_ip,
        obfuscation_tcp_port,
    })
}

async fn maybe_send_probe_search(
    session: &mut ServerSession,
    context: &ServerSessionContext,
) -> Result<()> {
    if !session.login_accepted
        || session.probe_search_state != ProbeSearchState::NotStarted
        || session.keyword_wait_until().is_some()
    {
        return Ok(());
    }
    let Some(term) = context.probe_search_term.as_deref() else {
        return Ok(());
    };
    let search_payload = encode_search_request(term)?;
    if search_payload.is_empty() {
        return Ok(());
    }
    wait_for_offer_files_settle(session).await;
    session.set_phase(
        ServerSessionPhase::SearchActive,
        format!("dispatching probe keyword search term={term:?}"),
    );
    session
        .send_packet(OP_SEARCHREQUEST, &search_payload)
        .await?;
    session.probe_search_state = ProbeSearchState::Active { received_pages: 0 };
    debug!(endpoint = %session.endpoint, "sent ED2K server search probe");
    Ok(())
}

pub(super) fn decode_callback_request(payload: &[u8]) -> Result<Option<CallbackRequest>> {
    if payload.len() < 6 {
        return Ok(None);
    }
    let ip = ipv4_from_client_id(u32::from_le_bytes(payload[..4].try_into().unwrap()));
    let port = u16::from_le_bytes(payload[4..6].try_into().unwrap());
    let has_crypt_profile = payload.len() >= 23;
    let connect_options = has_crypt_profile.then(|| payload[6]);
    let user_hash = has_crypt_profile.then(|| {
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&payload[7..23]);
        hash
    });
    Ok(Some(CallbackRequest {
        peer_addr: SocketAddr::new(IpAddr::V4(ip), port),
        connect_options,
        user_hash,
    }))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DecodedServerIdent {
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) soft_files: Option<u32>,
    pub(super) hard_files: Option<u32>,
    pub(super) offer_files_capability: OfferFilesCapabilityAdvertisement,
}

pub(super) fn decode_server_ident_snapshot(payload: &[u8]) -> DecodedServerIdent {
    decode_server_ident_details(payload).unwrap_or_else(|_| DecodedServerIdent {
        name: None,
        description: None,
        soft_files: None,
        hard_files: None,
        offer_files_capability: OfferFilesCapabilityAdvertisement::Invalid(
            "malformed OP_SERVERIDENT".to_string(),
        ),
    })
}

fn exact_u32_tag(tag: &DecodedTag) -> Option<u32> {
    if tag.base_type != TAGTYPE_UINT32 {
        return None;
    }
    match tag.value {
        Some(DecodedTagValue::Unsigned(value)) => u32::try_from(value).ok(),
        _ => None,
    }
}

fn set_capability_value(
    slot: &mut Option<u32>,
    tag: &DecodedTag,
    label: &str,
    error: &mut Option<String>,
) {
    // Keep one fixed-size diagnostic per group, even for a long run of duplicate tags.
    if error.is_some() {
        return;
    }
    if slot.is_some() {
        *error = Some(format!("duplicate {label}"));
    } else if let Some(value) = exact_u32_tag(tag) {
        *slot = Some(value);
    } else {
        *error = Some(format!("{label} is not TAGTYPE_UINT32"));
    }
}

pub(super) fn decode_server_ident_details(payload: &[u8]) -> Result<DecodedServerIdent> {
    if payload.len() < 26 {
        bail!("truncated OP_SERVERIDENT header");
    }
    let tag_count = u32::from_le_bytes(payload[22..26].try_into().unwrap());
    let mut cursor = &payload[26..];
    let mut name = None;
    let mut description = None;
    let mut capability_seen = false;
    let mut capability_error = None;
    let mut version = None;
    let mut batch_max = None;
    let mut min_interval_ms = None;
    let mut soft_files = None;
    let mut hard_files = None;
    let mut limit_error = None;
    for _ in 0..tag_count {
        // WHY: servers can send UTF-8 identity tags before advertising Unicode.
        // Match server.met and tagged UDP, with the same fallback for legacy bytes.
        let (tag, rest) = match decode_tag_details(cursor, Ed2kStringEncoding::Utf8) {
            Ok(value) => value,
            Err(error) if name.is_none() && description.is_none() => return Err(error),
            Err(_) => {
                // An ordinary identity tag remains useful. Never install partial limits.
                return Ok(DecodedServerIdent {
                    name,
                    description,
                    soft_files: None,
                    hard_files: None,
                    offer_files_capability: OfferFilesCapabilityAdvertisement::Invalid(
                        "malformed OP_SERVERIDENT tag".to_string(),
                    ),
                });
            }
        };
        cursor = rest;
        match &tag.name {
            DecodedTagName::Numeric(ST_SERVERNAME) => {
                if let Some(DecodedTagValue::String(value)) = tag.value {
                    name = Some(value);
                }
            }
            DecodedTagName::Numeric(ST_DESCRIPTION) => {
                if let Some(DecodedTagValue::String(value)) = tag.value {
                    description = Some(value);
                }
            }
            DecodedTagName::Numeric(ST_SOFTFILES) => {
                set_capability_value(&mut soft_files, &tag, "ST_SOFTFILES", &mut limit_error)
            }
            DecodedTagName::Numeric(ST_HARDFILES) => {
                set_capability_value(&mut hard_files, &tag, "ST_HARDFILES", &mut limit_error)
            }
            DecodedTagName::Text(tag_name) if tag_name == "offerfiles_v" => {
                capability_seen = true;
                set_capability_value(&mut version, &tag, "offerfiles_v", &mut capability_error);
            }
            DecodedTagName::Text(tag_name) if tag_name == "offerfiles_batch_max" => {
                capability_seen = true;
                set_capability_value(
                    &mut batch_max,
                    &tag,
                    "offerfiles_batch_max",
                    &mut capability_error,
                );
            }
            DecodedTagName::Text(tag_name) if tag_name == "offerfiles_min_interval_ms" => {
                capability_seen = true;
                set_capability_value(
                    &mut min_interval_ms,
                    &tag,
                    "offerfiles_min_interval_ms",
                    &mut capability_error,
                );
            }
            _ => {}
        }
    }
    let valid_limits = limit_error.is_none() && cursor.is_empty();
    let offer_files_capability = if !cursor.is_empty() {
        OfferFilesCapabilityAdvertisement::Invalid("trailing OP_SERVERIDENT data".to_string())
    } else if !capability_seen {
        OfferFilesCapabilityAdvertisement::Absent
    } else if let Some(error) = capability_error.or(limit_error) {
        OfferFilesCapabilityAdvertisement::Invalid(error)
    } else {
        match (version, batch_max, min_interval_ms, soft_files, hard_files) {
            (Some(version), Some(batch_max), Some(min_interval_ms), Some(soft), Some(hard)) => {
                match OfferFilesPolicy::validate(version, batch_max, min_interval_ms, soft, hard) {
                    Ok(policy) => OfferFilesCapabilityAdvertisement::Supported(policy),
                    Err(error) => OfferFilesCapabilityAdvertisement::Invalid(error.to_string()),
                }
            }
            _ => OfferFilesCapabilityAdvertisement::Invalid(
                "offerfiles_v capability is incomplete".to_string(),
            ),
        }
    };
    Ok(DecodedServerIdent {
        name,
        description,
        soft_files: soft_files.filter(|_| valid_limits),
        hard_files: hard_files.filter(|_| valid_limits),
        offer_files_capability,
    })
}

pub(super) fn decode_server_ident(payload: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let ident = decode_server_ident_details(payload)?;
    Ok((ident.name, ident.description))
}

fn server_string_encoding(server_flags: Option<u32>) -> Ed2kStringEncoding {
    Ed2kStringEncoding::from_unicode_support(
        server_flags.unwrap_or_default() & SERVER_TCP_FLAG_UNICODE != 0,
    )
}

#[cfg(test)]
mod server_message_tests {
    use super::*;

    #[test]
    fn pending_status_and_text_have_independent_capacity() {
        let mut pending = PendingServerMetadata::default();
        for _ in 0..8 {
            pending.retain(Ed2kPacket {
                opcode: OP_SERVERSTATUS,
                payload: vec![1; 8],
            });
            pending.retain(Ed2kPacket {
                opcode: OP_SERVERMESSAGE,
                payload: vec![0; 8 * 1024],
            });
        }
        // A full text buffer still admits a complete status, including zero
        // counts and the same trailing data accepted on an active session.
        pending.retain(Ed2kPacket {
            opcode: OP_SERVERSTATUS,
            payload: vec![0, 0, 0, 0, 0, 0, 0, 0, 1],
        });
        assert_eq!(pending.frames.len(), 8);
        let status = pending.status.unwrap();
        assert_eq!((status.users, status.files), (0, 0));
    }

    #[test]
    fn decodes_stock_server_message_semantics() {
        let decoded = decode_server_message(
            "Server Version: 17.6\r\nWARNING: maintenance soon\nhello [emDynIP: srv.example]\rERROR bad request",
        );
        assert_eq!(decoded.version.as_deref(), Some("17.6"));
        assert_eq!(decoded.dynamic_host.as_deref(), Some("srv.example"));
        assert_eq!(decoded.lines.len(), 4);
        assert_eq!(decoded.lines[1].kind, ServerMessageLineKind::Warning);
        assert_eq!(decoded.lines[1].text, "maintenance soon");
        assert_eq!(decoded.lines[3].kind, ServerMessageLineKind::Error);
        assert_eq!(decoded.lines[3].text, "bad request");
    }

    #[test]
    fn version_prefix_is_case_insensitive_and_ipv4_dynip_is_rejected() {
        let decoded = decode_server_message(
            "SERVER VERSION 18.01\n[emDynIP: 192.0.2.8]\nwarning stays informational",
        );
        assert_eq!(decoded.version.as_deref(), Some("18.01"));
        assert_eq!(decoded.dynamic_host, None);
        assert_eq!(decoded.lines[2].kind, ServerMessageLineKind::Information);
    }
}
