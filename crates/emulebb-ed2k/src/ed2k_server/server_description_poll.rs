//! One-shot, paced UDP metadata refresh for non-connected servers.

mod discovery;

use discovery::{PendingLists, PollCompletion};

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{net::UdpSocket, sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::reachability::{ExternalReachability, PublicIpCursor};

use super::{
    Ed2kServerConnectPlan, Ed2kServerListEvent, Ed2kServerListEventSender,
    Ed2kServerUdpDescriptionEvidence, Ed2kServerUdpEvidence, Ed2kServerUdpStatusEvidence,
    OP_GLOBSERVSTATRES, OP_SERVER_DESC_RES, OP_SERVER_LIST_RES, ResolvedServerEntry,
    configured_server_entries, decode_server_list, ed2k_server_list_event_channel,
    resolve_server_entry,
    server_description::decode_server_description_response,
    server_status::{
        ServerStatusResponse, ServerUdpPollSchedule, UDP_SERV_STAT_REASK_TIME,
        decode_server_status_response,
    },
    udp::matches_detached_server_udp_peer,
    udp_runtime::{
        StatusSocket, read_server_udp_packet_with_key, send_server_udp_crypt_status_request,
        send_server_udp_description_request, send_server_udp_list_request,
        send_server_udp_status_request,
    },
};

const SERVER_METADATA_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const SERVER_CRYPT_PING_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
const SERVER_METADATA_PACING: Duration = Duration::from_secs(1);

/// The selected login authorizes metadata probes even without a public IP.
/// Pending logins and unselected parallel attempts never publish a session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PollSession {
    generation: u64,
    endpoint: std::net::SocketAddr,
    configured: String,
}

pub(super) struct PollSessionLease<'a> {
    sender: &'a watch::Sender<Option<PollSession>>,
    generation: u64,
}

impl<'a> PollSessionLease<'a> {
    pub(super) fn admit(
        sender: &'a watch::Sender<Option<PollSession>>,
        generation: u64,
        endpoint: std::net::SocketAddr,
        configured: String,
    ) -> Self {
        let _ = sender.send_replace(Some(PollSession {
            generation,
            endpoint,
            configured,
        }));
        Self { sender, generation }
    }
}

impl Drop for PollSessionLease<'_> {
    fn drop(&mut self) {
        self.sender.send_if_modified(|active| {
            if active
                .as_ref()
                .is_some_and(|session| session.generation == self.generation)
            {
                *active = None;
                true
            } else {
                false
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerDescriptionPollKey {
    session_generation: u64,
    public_ip: PublicIpCursor,
    server_endpoints: Vec<String>,
    obfuscation_enabled: bool,
    add_servers_from_server: bool,
}

impl ServerDescriptionPollKey {
    fn new(
        plan: &Ed2kServerConnectPlan,
        session_generation: u64,
        public_ip: PublicIpCursor,
        configured_servers: &[super::server_entry::ConfiguredServerEntry],
    ) -> Self {
        Self {
            session_generation,
            public_ip,
            server_endpoints: configured_servers
                .iter()
                .map(super::server_entry::ConfiguredServerEntry::endpoint_key)
                .collect(),
            obfuscation_enabled: plan.config().obfuscation_enabled,
            add_servers_from_server: plan.config().add_servers_from_server,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "long-lived poll task receives its owned runtime dependencies explicitly"
)]
pub(super) async fn poll_server_descriptions(
    bind_ip: std::net::Ipv4Addr,
    mut server_connect_plan: watch::Receiver<Ed2kServerConnectPlan>,
    mut sessions: watch::Receiver<Option<PollSession>>,
    public_ip: ExternalReachability,
    poll_schedule: Arc<ServerUdpPollSchedule>,
    shutdown: Arc<AtomicBool>,
    server_enabled: Arc<AtomicBool>,
    events: Option<Ed2kServerListEventSender>,
    task_cancel: CancellationToken,
) {
    let Some(events) = events else {
        return;
    };
    let route = server_connect_plan.borrow().config().egress_route.clone();
    let binding = crate::networking::EgressBinding::new(bind_ip, route);
    let mut transport = StatusSocket::new(binding.clone());
    let mut lists = PendingLists::default();
    let mut last_polled = None;
    let mut resume_at = 0;
    let mut next_poll_at = Instant::now();
    let mut next_request_at = Instant::now();
    'runtime: loop {
        if task_cancel.is_cancelled()
            || shutdown.load(Ordering::Acquire)
            || server_connect_plan.has_changed().is_err()
            || sessions.has_changed().is_err()
        {
            return;
        }
        let selected = sessions.borrow_and_update().clone();
        let Some(session) = selected.filter(|_| server_enabled.load(Ordering::SeqCst)) else {
            transport.disconnect();
            lists.clear();
            tokio::select! {
                _ = sessions.changed() => continue,
                _ = server_connect_plan.changed() => continue,
                () = task_cancel.cancelled() => return,
            }
        };
        let plan = server_connect_plan.borrow_and_update().clone();
        let cursor = public_ip.public_ip_cursor();
        // Watch clones keep the observed versions. The originals fence a
        // result even when network I/O and a replacement are ready together.
        let mut next_plan = server_connect_plan.clone();
        let mut next_session = sessions.clone();
        let changed = async {
            tokio::select! {
                _ = next_plan.changed() => {}
                _ = next_session.changed() => {}
                _ = public_ip.wait_for_public_ip_update(cursor) => {}
                () = task_cancel.cancelled() => {}
            }
        };
        tokio::pin!(changed);
        let current = || {
            !task_cancel.is_cancelled()
                && !shutdown.load(Ordering::Acquire)
                && server_enabled.load(Ordering::SeqCst)
                && matches!(server_connect_plan.has_changed(), Ok(false))
                && matches!(sessions.has_changed(), Ok(false))
                && public_ip.public_ip_cursor() == cursor
        };
        let configured_servers = match configured_server_entries(plan.config()) {
            Ok(servers) => servers,
            Err(error) => {
                lists.clear();
                warn!("server description poll skipped invalid live plan: {error}");
                changed.await;
                continue;
            }
        };
        // The new server can become visible before the old login retires.
        // Never spend its first status interval under the previous selection.
        if binding.route != plan.config().egress_route
            || !super::loop_runtime::plan_allows_endpoint(
                &plan,
                &configured_servers,
                &session.configured,
            )
        {
            transport.disconnect();
            lists.clear();
            changed.await;
            continue;
        }
        let key =
            ServerDescriptionPollKey::new(&plan, session.generation, cursor, &configured_servers);
        if last_polled.as_ref() != Some(&key) || Instant::now() >= next_poll_at {
            // Retire the old source port with its session or public address.
            transport.disconnect();
            lists.clear();
            last_polled = Some(key);
            resume_at = 0;
            next_poll_at = Instant::now() + UDP_SERV_STAT_REASK_TIME;
        }
        // Core can publish a new plan for every reply. Keep the next
        // unvisited row and pacing across metadata-only changes.
        for (index, configured) in configured_servers.into_iter().enumerate().skip(resume_at) {
            if configured
                .base_endpoint_text()
                .eq_ignore_ascii_case(&session.configured)
            {
                resume_at = index + 1;
                continue;
            }
            if Instant::now() < next_request_at || !lists.is_empty() {
                tokio::select! {
                    biased;
                    () = &mut changed => continue 'runtime,
                    open = lists.wait_until(next_request_at, &current, &events) => {
                        if !open {
                            return;
                        }
                    }
                }
            }
            let resolution = tokio::select! {
                biased;
                () = &mut changed => continue 'runtime,
                result = resolve_server_entry(&configured, bind_ip, plan.config()) => result,
            };
            if !current() {
                continue 'runtime;
            }
            resume_at = index + 1;
            let mut server = match resolution {
                Ok(server) => server,
                Err(error) => {
                    debug!(
                        "skipping server description poll for {}: {error}",
                        configured.base_endpoint_text()
                    );
                    continue;
                }
            };
            if session.endpoint == server.base_endpoint() {
                continue;
            }
            let socket = match transport.get_or_bind().await {
                Ok(socket) => socket,
                Err(retry_at) => {
                    resume_at = index;
                    next_request_at = retry_at;
                    continue 'runtime;
                }
            };
            if !current() {
                continue 'runtime;
            }
            if let Err(next) = poll_schedule.claim(
                server.base_endpoint(),
                Instant::now(),
                cursor.address,
                server.udp_obfuscation_enabled,
            ) {
                next_poll_at = next_poll_at.min(next);
                continue;
            }
            let (transaction_events, mut transaction_inbox) = ed2k_server_list_event_channel();
            let started = Instant::now();
            let result = tokio::select! {
                biased;
                () = &mut changed => {
                    // List replies have no challenge. Retire this source port
                    // even if the next plan happens to select the same server.
                    transport.disconnect();
                    next_request_at = started + SERVER_METADATA_PACING;
                    continue 'runtime;
                },
                result = poll_one_server(
                    socket, &mut server, || public_ip.get(),
                    plan.config().add_servers_from_server && lists.has_capacity(), &transaction_events,
                ) => result,
            };
            next_request_at = Instant::now() + SERVER_METADATA_PACING;
            if !current() {
                transport.disconnect();
                continue 'runtime;
            }
            drop(transaction_events);
            while let Ok(event) = transaction_inbox.try_recv() {
                if events.send(event).is_err() {
                    return;
                }
            }
            match result {
                Ok(PollCompletion::Complete) => {}
                Ok(PollCompletion::AwaitingList(deadline)) => {
                    // Only the unanswered list owns this port now. A later server
                    // must not consume its reply or inherit its decryption key.
                    let previous =
                        std::mem::replace(&mut transport, StatusSocket::new(binding.clone()));
                    lists.defer(previous, server, deadline);
                }
                Err(error) => {
                    transport.disconnect();
                    debug!(
                        "server description poll failed for {}: {error}",
                        server.base_endpoint()
                    );
                }
            }
        }
        tokio::select! {
            biased;
            () = &mut changed => {}
            open = lists.wait_until(next_poll_at, &current, &events) => {
                if !open {
                    return;
                }
            }
        }
    }
}

async fn poll_one_server(
    socket: &UdpSocket,
    server: &mut ResolvedServerEntry,
    current_public_ip: impl Fn() -> Option<Ipv4Addr>,
    add_servers_from_server: bool,
    events: &Ed2kServerListEventSender,
) -> anyhow::Result<PollCompletion> {
    poll_one_server_with_timeouts(
        socket,
        server,
        current_public_ip,
        add_servers_from_server,
        events,
        SERVER_CRYPT_PING_RESPONSE_TIMEOUT,
        SERVER_METADATA_RESPONSE_TIMEOUT,
    )
    .await
}

async fn poll_one_server_with_timeouts(
    socket: &UdpSocket,
    server: &mut ResolvedServerEntry,
    current_public_ip: impl Fn() -> Option<Ipv4Addr>,
    add_servers_from_server: bool,
    events: &Ed2kServerListEventSender,
    crypt_timeout: Duration,
    response_timeout: Duration,
) -> anyhow::Result<PollCompletion> {
    let public_ip = current_public_ip();
    if !server.entry.udp_key_is_valid_for(public_ip) {
        server.entry.udp_key = 0;
    }
    let crypt_discovery = public_ip.is_some() && server.udp_obfuscation_enabled;
    let (status, status_evidence, status_started) = if crypt_discovery {
        let challenge = send_server_udp_crypt_status_request(socket, server).await?;
        let started = Instant::now();
        match receive_response(
            socket,
            server,
            OP_GLOBSERVSTATRES,
            Some(challenge),
            crypt_timeout,
            |payload| {
                Ok(decode_server_status_response(
                    payload,
                    challenge,
                    server.entry.port,
                ))
            },
        )
        .await
        {
            Ok((status, evidence)) => (status, evidence, started),
            Err(error) => {
                anyhow::ensure!(
                    current_public_ip() == public_ip,
                    "server status address changed"
                );
                debug!(
                    "server crypt-ping failed for {}; trying plaintext status: {error}",
                    server.base_endpoint()
                );
                let mut plaintext_server = server.clone();
                plaintext_server.entry.udp_key = 0;
                poll_ordinary_status(socket, &plaintext_server, server, response_timeout).await?
            }
        }
    } else {
        poll_ordinary_status(socket, server, server, response_timeout).await?
    };
    anyhow::ensure!(
        current_public_ip() == public_ip,
        "server status address changed"
    );
    let ping_ms = u32::try_from(status_started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let udp_key_ip = (status.udp_key != 0)
        .then(|| public_ip.map(|ip| u32::from_le_bytes(ip.octets())))
        .flatten()
        .unwrap_or_default();
    server.entry.soft_files = status.soft_files;
    server.entry.hard_files = status.hard_files;
    server.entry.udp_flags = status.udp_flags;
    server.entry.udp_key = status.udp_key;
    server.entry.udp_key_ip = udp_key_ip;
    if let Some(port) = status.obfuscation_port_tcp {
        server.entry.obfuscation_port_tcp = port;
    }
    server.entry.obfuscation_port_udp = status.obfuscation_port_udp;
    let _ = events.send(Ed2kServerListEvent::StatusUpdated {
        endpoint: server.entry.base_endpoint_text(),
        udp_evidence: Some(Ed2kServerUdpStatusEvidence::new(
            status_evidence,
            status.challenge,
        )),
        users: status.users,
        files: status.files,
        max_users: status.max_users,
        low_id_users: status.low_id_users,
        ping_ms,
        soft_files: status.soft_files,
        hard_files: status.hard_files,
        udp_flags: status.udp_flags,
        udp_key: status.udp_key,
        udp_key_ip,
        obfuscation_port_tcp: status.obfuscation_port_tcp,
        obfuscation_port_udp: status.obfuscation_port_udp,
    });

    let list_deadline = if add_servers_from_server {
        match send_server_udp_list_request(socket, server).await {
            Ok(()) => Some(Instant::now() + response_timeout),
            Err(error) => {
                debug!(
                    "UDP server-list request failed for {}: {error}",
                    server.base_endpoint()
                );
                None
            }
        }
    } else {
        None
    };

    anyhow::ensure!(
        current_public_ip() == public_ip,
        "server description address changed"
    );
    let description_challenge = send_server_udp_description_request(socket, server).await?;
    let (metadata, description_evidence, completion) = discovery::receive_description(
        socket,
        server,
        description_challenge,
        response_timeout,
        list_deadline,
        events,
    )
    .await?;
    let _ = events.send(Ed2kServerListEvent::MetadataUpdated {
        endpoint: server.entry.base_endpoint_text(),
        udp_evidence: Some(Ed2kServerUdpDescriptionEvidence::new(
            description_evidence,
            metadata.challenge,
            metadata.response_format,
        )),
        name: metadata.name,
        description: metadata.description,
        dynamic_host: metadata.dynamic_host,
        version: metadata.version,
        auxiliary_ports: metadata.auxiliary_ports,
    });
    Ok(completion)
}

async fn poll_ordinary_status(
    socket: &UdpSocket,
    send_server: &ResolvedServerEntry,
    receive_server: &ResolvedServerEntry,
    timeout: Duration,
) -> anyhow::Result<(ServerStatusResponse, Ed2kServerUdpEvidence, Instant)> {
    let challenge = send_server_udp_status_request(socket, send_server).await?;
    let started = Instant::now();
    let (status, evidence) = receive_response(
        socket,
        receive_server,
        OP_GLOBSERVSTATRES,
        None,
        timeout,
        |payload| {
            Ok(decode_server_status_response(
                payload,
                challenge,
                receive_server.entry.port,
            ))
        },
    )
    .await?;
    Ok((status, evidence, started))
}

async fn receive_response<T>(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    expected_opcode: u8,
    decryption_key: Option<u32>,
    timeout: Duration,
    decode: impl Fn(&[u8]) -> anyhow::Result<Option<T>>,
) -> anyhow::Result<(T, Ed2kServerUdpEvidence)> {
    receive_until(
        socket,
        server,
        decryption_key,
        Instant::now() + timeout,
        |opcode, payload| {
            if opcode == expected_opcode {
                decode(payload)
            } else {
                Ok(None)
            }
        },
    )
    .await
}

async fn receive_until<T>(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    decryption_key: Option<u32>,
    deadline: Instant,
    mut decode: impl FnMut(u8, &[u8]) -> anyhow::Result<Option<T>>,
) -> anyhow::Result<(T, Ed2kServerUdpEvidence)> {
    // A stale challenge or unrelated reply must not restart the window.
    // Check the deadline even when datagrams are continuously ready.
    tokio::time::timeout_at(deadline, async {
        loop {
            anyhow::ensure!(Instant::now() < deadline, "response timed out");
            if let Some(packet) =
                read_server_udp_packet_with_key(socket, server, decryption_key).await?
                && Instant::now() < deadline
                && matches_detached_server_udp_peer(server, packet.evidence.peer())
                && let Some(response) = decode(packet.opcode, &packet.payload)?
            {
                return Ok((response, packet.evidence));
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("response timed out"))?
}

#[cfg(test)]
mod tests {
    mod discovery;

    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use tokio::{net::UdpSocket, sync::watch};
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{
        config::{Ed2kRuntimeConfig, Ed2kServerEntry},
        ed2k_server::{
            Ed2kServerConnectMode, Ed2kServerConnectPlan, Ed2kServerDescriptionResponseFormat,
            Ed2kServerUdpTransport, OP_EDONKEYPROT, OP_GLOBSERVSTATREQ, OP_SERVER_DESC_REQ,
            ST_DESCRIPTION, ST_SERVERNAME, server_entry::ConfiguredServerEntry,
            server_events::ed2k_server_list_event_channel, tag_codec::push_string_tag,
        },
        ed2k_string::Ed2kStringEncoding,
    };

    async fn bind_plain_and_crypt_ports() -> (u16, UdpSocket, UdpSocket) {
        for _ in 0..100 {
            let plain = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let plain_port = plain.local_addr().unwrap().port();
            if !(5..=65_527).contains(&plain_port) {
                continue;
            }
            let base_port = plain_port - 4;
            if let Ok(crypt) = UdpSocket::bind((Ipv4Addr::LOCALHOST, base_port + 12)).await {
                return (base_port, plain, crypt);
            }
        }
        panic!("could not allocate paired server UDP ports");
    }

    fn framed(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(payload.len() + 2);
        packet.push(OP_EDONKEYPROT);
        packet.push(opcode);
        packet.extend_from_slice(payload);
        packet
    }

    const SELECTED_ENDPOINT: &str = "127.0.0.1:1";

    fn automatic_plan(endpoint: Option<String>) -> Ed2kServerConnectPlan {
        let config = Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            server_endpoints: std::iter::once(SELECTED_ENDPOINT.to_owned())
                .chain(endpoint)
                .collect(),
            ..Ed2kRuntimeConfig::default()
        };
        Ed2kServerConnectPlan::new(config, Ed2kServerConnectMode::Automatic)
    }

    fn plain_server(base_port: u16) -> ResolvedServerEntry {
        ResolvedServerEntry {
            udp_obfuscation_enabled: false,
            entry: ConfiguredServerEntry::from_endpoint_text(&format!("127.0.0.1:{base_port}"))
                .unwrap(),
            ip: Ipv4Addr::LOCALHOST,
        }
    }

    fn status_reply(challenge: u32, users: u32) -> Vec<u8> {
        let mut payload = challenge.to_le_bytes().to_vec();
        payload.extend_from_slice(&users.to_le_bytes());
        payload.extend_from_slice(&456u32.to_le_bytes());
        framed(OP_GLOBSERVSTATRES, &payload)
    }

    fn tagged_description_reply(challenge: u32, name: &str) -> Vec<u8> {
        let mut payload = challenge.to_le_bytes().to_vec();
        payload.extend_from_slice(&2u32.to_le_bytes());
        push_string_tag(&mut payload, ST_SERVERNAME, name, Ed2kStringEncoding::Utf8);
        push_string_tag(
            &mut payload,
            ST_DESCRIPTION,
            "Public été",
            Ed2kStringEncoding::Utf8,
        );
        framed(OP_SERVER_DESC_RES, &payload)
    }

    #[tokio::test]
    async fn detached_status_cannot_replace_a_confirmed_tcp_port_without_support() {
        let (base_port, plain, _crypt) = bind_plain_and_crypt_ports().await;
        let mut server = plain_server(base_port);
        server.entry.obfuscation_port_tcp = 4777;
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let responder = async {
            let mut buffer = [0u8; 256];
            let (len, addr) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
            let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            let mut reply = status_reply(challenge, 123);
            reply.resize(42, 0);
            reply[36..38].copy_from_slice(&5565u16.to_le_bytes());
            plain.send_to(&reply, addr).await.unwrap();
            let (_, addr) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);
            let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            plain
                .send_to(&tagged_description_reply(challenge, "Server"), addr)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(
                poll_one_server_with_timeouts(
                    &client,
                    &mut server,
                    || None,
                    false,
                    &events,
                    Duration::from_secs(1),
                    Duration::from_secs(1)
                ),
                responder
            )
        })
        .await
        .unwrap();
        result.unwrap();
        assert_eq!(server.entry.obfuscation_port_tcp, 4777);
        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::StatusUpdated {
                users: 123,
                obfuscation_port_tcp: None,
                ..
            }
        ));
        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::MetadataUpdated { .. }
        ));
    }

    #[tokio::test]
    async fn detached_poll_ignores_stale_and_unrelated_udp_replies() {
        let (base_port, plain, _crypt) = bind_plain_and_crypt_ports().await;
        let mut server = plain_server(base_port);
        let responder = tokio::spawn(async move {
            let unrelated = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut buffer = [0u8; 256];
            let (len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
            let status_challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            unrelated
                .send_to(&status_reply(status_challenge, 999), client)
                .await
                .unwrap();
            plain
                .send_to(&status_reply(status_challenge ^ 1, 999), client)
                .await
                .unwrap();
            plain
                .send_to(&status_reply(status_challenge, 123), client)
                .await
                .unwrap();

            let (len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);
            let description_challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            unrelated
                .send_to(
                    &tagged_description_reply(description_challenge, "Unrelated server"),
                    client,
                )
                .await
                .unwrap();
            plain
                .send_to(
                    &tagged_description_reply(description_challenge ^ (1 << 16), "Old Server"),
                    client,
                )
                .await
                .unwrap();
            plain
                .send_to(
                    &tagged_description_reply(description_challenge, "Server café"),
                    client,
                )
                .await
                .unwrap();
            (status_challenge, description_challenge)
        });
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (events, mut inbox) = ed2k_server_list_event_channel();

        poll_one_server_with_timeouts(
            &client,
            &mut server,
            || None,
            false,
            &events,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let (status_challenge, description_challenge) = responder.await.unwrap();

        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::StatusUpdated {
                users: 123,
                udp_evidence: Some(evidence),
                ..
            } if evidence.challenge() == status_challenge
        ));
        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::MetadataUpdated {
                name: Some(name),
                description: Some(description),
                udp_evidence: Some(evidence),
                ..
            } if name == "Server café"
                && description == "Public été"
                && evidence.challenge() == description_challenge
                && evidence.response_format() == Ed2kServerDescriptionResponseFormat::Tagged
        ));
        assert!(inbox.try_recv().is_err());
    }

    #[tokio::test]
    async fn stale_tagged_description_does_not_extend_the_reply_deadline() {
        let (base_port, plain, _crypt) = bind_plain_and_crypt_ports().await;
        let server = plain_server(base_port);
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let challenge = send_server_udp_description_request(&client, &server)
            .await
            .unwrap();
        let mut request = [0u8; 32];
        let (len, peer) = plain.recv_from(&mut request).await.unwrap();
        assert_eq!(len, 6);
        assert_eq!(request[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);

        tokio::time::pause();
        let reply = receive_response(
            &client,
            &server,
            OP_SERVER_DESC_RES,
            None,
            Duration::from_secs(10),
            |payload| decode_server_description_response(payload, challenge),
        );
        tokio::pin!(reply);
        tokio::select! {
            result = &mut reply => panic!("description wait ended without a reply: {result:?}"),
            () = tokio::time::sleep(Duration::from_secs(6)) => {}
        }
        // WHY: real socket readiness is independent of the paused Tokio clock.
        tokio::time::resume();
        plain
            .send_to(
                &tagged_description_reply(challenge ^ (1 << 16), "Old server"),
                peer,
            )
            .await
            .unwrap();
        client.readable().await.unwrap();
        tokio::time::pause();
        tokio::select! {
            biased;
            result = &mut reply => panic!("stale description ended the wait: {result:?}"),
            () = std::future::ready(()) => {}
        }
        let error = tokio::select! {
            result = &mut reply => result.unwrap_err(),
            () = tokio::time::sleep(Duration::from_secs(5)) => {
                panic!("stale description extended the original deadline")
            }
        };
        assert_eq!(error.to_string(), "response timed out");
    }

    #[tokio::test]
    async fn detached_poll_times_out_at_the_original_status_deadline() {
        let (base_port, plain, _crypt) = bind_plain_and_crypt_ports().await;
        let mut server = plain_server(base_port);
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let poll = poll_one_server_with_timeouts(
            &client,
            &mut server,
            || None,
            false,
            &events,
            Duration::from_secs(1),
            Duration::from_secs(10),
        );
        tokio::pin!(poll);
        let mut buffer = [0u8; 256];
        let peer = tokio::select! {
            result = &mut poll => panic!("status wait ended before a reply: {result:?}"),
            request = plain.recv_from(&mut buffer) => {
                let (len, peer) = request.unwrap();
                assert_eq!(len, 6);
                assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
                peer
            }
        };
        let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(6)).await;
        // WHY: the OS reports socket readiness on real time. Resume the clock
        // until the stale reply is ready to read.
        tokio::time::resume();
        plain
            .send_to(&status_reply(challenge ^ 1, 999), peer)
            .await
            .unwrap();
        client.readable().await.unwrap();
        tokio::time::pause();
        tokio::select! {
            biased;
            result = &mut poll => panic!("stale reply ended the status wait: {result:?}"),
            () = std::future::ready(()) => {}
        }

        let error = tokio::select! {
            result = &mut poll => result.unwrap_err(),
            () = tokio::time::sleep(Duration::from_secs(5)) => {
                panic!("stale reply extended the status deadline")
            }
        };
        assert_eq!(error.to_string(), "response timed out");
        assert!(inbox.try_recv().is_err());
    }

    #[tokio::test]
    async fn live_plan_replacement_discards_stale_events_and_polls_added_server() {
        let (removed_port, removed, _removed_crypt) = bind_plain_and_crypt_ports().await;
        let (added_port, added, _added_crypt) = bind_plain_and_crypt_ports().await;
        let added_udp_peer = added.local_addr().unwrap();
        let (plan_sender, plan_receiver) =
            watch::channel(automatic_plan(Some(format!("127.0.0.1:{removed_port}"))));
        let (_owner, selected) = selected_poll_session();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_enabled = Arc::new(AtomicBool::new(true));
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let task_cancel = CancellationToken::new();
        let poller = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            plan_receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::clone(&shutdown),
            Arc::clone(&server_enabled),
            Some(events),
            task_cancel.clone(),
        ));

        let started = Instant::now();
        let mut buffer = [0u8; 256];
        let (removed_len, _) =
            tokio::time::timeout(Duration::from_secs(1), removed.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(removed_len, 6);
        assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);

        plan_sender.send_replace(automatic_plan(None));
        assert!(
            tokio::time::timeout(Duration::from_millis(350), inbox.recv())
                .await
                .is_err()
        );

        let added_responder = tokio::spawn(async move {
            let mut buffer = [0u8; 256];
            let (status_len, client) = added.recv_from(&mut buffer).await.unwrap();
            assert!(
                started.elapsed() >= SERVER_METADATA_PACING,
                "replacing the plan must not bypass request pacing"
            );
            assert_eq!(status_len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
            let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            let mut status = challenge.to_le_bytes().to_vec();
            status.extend_from_slice(&123u32.to_le_bytes());
            status.extend_from_slice(&456u32.to_le_bytes());
            status.extend_from_slice(&[0u8; 12]);
            added
                .send_to(&framed(OP_GLOBSERVSTATRES, &status), client)
                .await
                .unwrap();

            let (description_len, client) = added.recv_from(&mut buffer).await.unwrap();
            assert_eq!(description_len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);
            let mut description = 6u16.to_le_bytes().to_vec();
            description.extend_from_slice(b"Server");
            description.extend_from_slice(&5u16.to_le_bytes());
            description.extend_from_slice(b"Added");
            added
                .send_to(&framed(OP_SERVER_DESC_RES, &description), client)
                .await
                .unwrap();
        });
        plan_sender.send_replace(automatic_plan(Some(format!("127.0.0.1:{added_port}"))));

        let added_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, added_port)).to_string();
        let status = tokio::time::timeout(Duration::from_secs(1), inbox.recv())
            .await
            .unwrap()
            .unwrap();
        match status {
            Ed2kServerListEvent::StatusUpdated {
                endpoint,
                udp_evidence: Some(evidence),
                ..
            } => {
                assert_eq!(endpoint, added_endpoint);
                assert_eq!(evidence.challenge() & 0xFFFF_0000, 0x55AA_0000);
                assert!(evidence.receive().trace_id() > 0);
                assert_eq!(
                    evidence.receive().transport(),
                    Ed2kServerUdpTransport::Plaintext
                );
                assert_eq!(evidence.receive().peer(), added_udp_peer);
            }
            other => panic!("unexpected status event: {other:?}"),
        }
        let metadata = tokio::time::timeout(Duration::from_secs(1), inbox.recv())
            .await
            .unwrap()
            .unwrap();
        match metadata {
            Ed2kServerListEvent::MetadataUpdated {
                endpoint,
                udp_evidence: Some(evidence),
                name,
                description,
                dynamic_host,
                version,
                auxiliary_ports,
            } => {
                assert_eq!(endpoint, added_endpoint);
                assert_eq!(evidence.challenge(), 0);
                assert_eq!(
                    evidence.response_format(),
                    Ed2kServerDescriptionResponseFormat::Legacy
                );
                assert!(evidence.receive().trace_id() > 0);
                assert_eq!(
                    evidence.receive().transport(),
                    Ed2kServerUdpTransport::Plaintext
                );
                assert_eq!(evidence.receive().peer(), added_udp_peer);
                assert_eq!(name.as_deref(), Some("Server"));
                assert_eq!(description.as_deref(), Some("Added"));
                assert_eq!(dynamic_host, None);
                assert_eq!(version, None);
                assert!(auxiliary_ports.is_empty());
            }
            other => panic!("unexpected metadata event: {other:?}"),
        }

        added_responder.await.unwrap();
        task_cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), poller)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn server_description_poll_does_not_repeat_after_metadata_update_or_reconnect() {
        let (base_port, server, _crypt) = bind_plain_and_crypt_ports().await;
        let endpoint = format!("127.0.0.1:{base_port}");
        let (plan_sender, plan_receiver) = watch::channel(automatic_plan(Some(endpoint.clone())));
        let (owner, selected) = selected_poll_session();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_enabled = Arc::new(AtomicBool::new(true));
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let task_cancel = CancellationToken::new();
        let poller = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            plan_receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::clone(&shutdown),
            Arc::clone(&server_enabled),
            Some(events),
            task_cancel.clone(),
        ));

        let mut buffer = [0u8; 256];
        let (status_len, client) =
            tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(status_len, 6);
        assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
        let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
        let mut status = challenge.to_le_bytes().to_vec();
        status.extend_from_slice(&123u32.to_le_bytes());
        status.extend_from_slice(&456u32.to_le_bytes());
        status.extend_from_slice(&[0u8; 12]);
        server
            .send_to(&framed(OP_GLOBSERVSTATRES, &status), client)
            .await
            .unwrap();

        let (description_len, client) =
            tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(description_len, 6);
        assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);
        let mut description = 6u16.to_le_bytes().to_vec();
        description.extend_from_slice(b"Server");
        description.extend_from_slice(&11u16.to_le_bytes());
        description.extend_from_slice(b"Description");
        server
            .send_to(&framed(OP_SERVER_DESC_RES, &description), client)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), inbox.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), inbox.recv())
            .await
            .unwrap()
            .unwrap();

        let updated_config = Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            server_endpoints: vec![SELECTED_ENDPOINT.to_owned(), endpoint],
            server_entries: vec![Ed2kServerEntry {
                host: Ipv4Addr::LOCALHOST.to_string(),
                port: base_port,
                name: Some("Server".to_string()),
                description: Some("Description".to_string()),
                soft_files: 5000,
                hard_files: 200_000,
                ..Ed2kServerEntry::default()
            }],
            ..Ed2kRuntimeConfig::default()
        };
        plan_sender.send_replace(Ed2kServerConnectPlan::new(
            updated_config,
            Ed2kServerConnectMode::Automatic,
        ));

        assert!(
            tokio::time::timeout(Duration::from_millis(250), server.recv_from(&mut buffer))
                .await
                .is_err(),
            "learned metadata must not schedule an immediate duplicate poll"
        );
        owner.send_modify(|active| active.as_mut().unwrap().generation += 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(250), server.recv_from(&mut buffer))
                .await
                .is_err(),
            "a reconnect must preserve the server's status cadence"
        );

        task_cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), poller)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn crypt_ping_timeout_falls_back_and_persists_status_before_description() {
        let (base_port, plain, crypt) = bind_plain_and_crypt_ports().await;
        let plain_udp_peer = plain.local_addr().unwrap();
        let configured =
            ConfiguredServerEntry::from_endpoint_text(&format!("127.0.0.1:{base_port}")).unwrap();
        let mut server = ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: configured,
            ip: Ipv4Addr::LOCALHOST,
        };
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 256];
            let (crypt_len, _) = crypt.recv_from(&mut buffer).await.unwrap();
            assert!((4..=19).contains(&crypt_len));

            let (status_len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[0], OP_EDONKEYPROT);
            assert_eq!(buffer[1], OP_GLOBSERVSTATREQ);
            assert_eq!(status_len, 6);
            let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            let mut status = challenge.to_le_bytes().to_vec();
            status.extend_from_slice(&1234u32.to_le_bytes());
            status.extend_from_slice(&5678u32.to_le_bytes());
            status.extend_from_slice(&6000u32.to_le_bytes());
            status.extend_from_slice(&200u32.to_le_bytes());
            status.extend_from_slice(&300u32.to_le_bytes());
            status.extend_from_slice(&0u32.to_le_bytes());
            status.extend_from_slice(&44u32.to_le_bytes());
            status.extend_from_slice(&0u16.to_le_bytes());
            status.extend_from_slice(&0u16.to_le_bytes());
            status.extend_from_slice(&0u32.to_le_bytes());
            plain
                .send_to(&framed(OP_GLOBSERVSTATRES, &status), client)
                .await
                .unwrap();

            let (description_len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[0], OP_EDONKEYPROT);
            assert_eq!(buffer[1], OP_SERVER_DESC_REQ);
            assert_eq!(description_len, 6);
            let mut description = 6u16.to_le_bytes().to_vec();
            description.extend_from_slice(b"Server");
            description.extend_from_slice(&11u16.to_le_bytes());
            description.extend_from_slice(b"Description");
            plain
                .send_to(&framed(OP_SERVER_DESC_RES, &description), client)
                .await
                .unwrap();
        });
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (events, mut inbox) = ed2k_server_list_event_channel();

        poll_one_server_with_timeouts(
            &client,
            &mut server,
            || Some(Ipv4Addr::new(198, 51, 100, 9)),
            false,
            &events,
            Duration::from_millis(25),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        responder.await.unwrap();

        let status = inbox.try_recv().unwrap();
        match status {
            Ed2kServerListEvent::StatusUpdated {
                endpoint,
                udp_evidence: Some(evidence),
                users,
                files,
                max_users,
                low_id_users,
                soft_files,
                hard_files,
                udp_key,
                udp_key_ip,
                ..
            } => {
                assert_eq!(
                    endpoint,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, base_port)).to_string()
                );
                assert_eq!(evidence.challenge() & 0xFFFF_0000, 0x55AA_0000);
                assert!(evidence.receive().trace_id() > 0);
                assert_eq!(
                    evidence.receive().transport(),
                    Ed2kServerUdpTransport::Plaintext
                );
                assert_eq!(evidence.receive().peer(), plain_udp_peer);
                assert_eq!(users, 1234);
                assert_eq!(files, 5678);
                assert_eq!(max_users, 6000);
                assert_eq!(low_id_users, 44);
                assert_eq!(soft_files, 200);
                assert_eq!(hard_files, 300);
                assert_eq!(udp_key, 0);
                assert_eq!(udp_key_ip, 0);
            }
            other => panic!("unexpected first metadata event: {other:?}"),
        }
        match inbox.try_recv().unwrap() {
            Ed2kServerListEvent::MetadataUpdated {
                endpoint,
                udp_evidence: Some(evidence),
                name,
                description,
                dynamic_host,
                version,
                auxiliary_ports,
            } => {
                assert_eq!(
                    endpoint,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, base_port)).to_string()
                );
                assert_eq!(evidence.challenge(), 0);
                assert_eq!(
                    evidence.response_format(),
                    Ed2kServerDescriptionResponseFormat::Legacy
                );
                assert!(evidence.receive().trace_id() > 0);
                assert_eq!(
                    evidence.receive().transport(),
                    Ed2kServerUdpTransport::Plaintext
                );
                assert_eq!(evidence.receive().peer(), plain_udp_peer);
                assert_eq!(name.as_deref(), Some("Server"));
                assert_eq!(description.as_deref(), Some("Description"));
                assert_eq!(dynamic_host, None);
                assert_eq!(version, None);
                assert!(auxiliary_ports.is_empty());
            }
            other => panic!("unexpected metadata event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn udp_server_list_request_is_opt_in_and_emits_discovery() {
        let (base_port, plain, _crypt) = bind_plain_and_crypt_ports().await;
        let configured =
            ConfiguredServerEntry::from_endpoint_text(&format!("127.0.0.1:{base_port}")).unwrap();
        let mut server = ResolvedServerEntry {
            udp_obfuscation_enabled: false,
            entry: configured,
            ip: Ipv4Addr::LOCALHOST,
        };
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 256];
            let (status_len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(status_len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
            let challenge = u32::from_le_bytes(buffer[2..6].try_into().unwrap());
            let mut status = challenge.to_le_bytes().to_vec();
            status.extend_from_slice(&123u32.to_le_bytes());
            status.extend_from_slice(&456u32.to_le_bytes());
            status.extend_from_slice(&[0u8; 12]);
            plain
                .send_to(&framed(OP_GLOBSERVSTATRES, &status), client)
                .await
                .unwrap();

            let (list_len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(list_len, 2);
            assert_eq!(
                buffer[..2],
                [OP_EDONKEYPROT, crate::ed2k_server::OP_SERVER_LIST_REQ2]
            );
            let list = [1, 198, 51, 100, 8, 0x35, 0x12];
            plain
                .send_to(&framed(OP_SERVER_LIST_RES, &list), client)
                .await
                .unwrap();

            let (description_len, client) = plain.recv_from(&mut buffer).await.unwrap();
            assert_eq!(description_len, 6);
            assert_eq!(buffer[..2], [OP_EDONKEYPROT, OP_SERVER_DESC_REQ]);
            let mut description = 6u16.to_le_bytes().to_vec();
            description.extend_from_slice(b"Server");
            description.extend_from_slice(&4u16.to_le_bytes());
            description.extend_from_slice(b"Desc");
            plain
                .send_to(&framed(OP_SERVER_DESC_RES, &description), client)
                .await
                .unwrap();
        });
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (events, mut inbox) = ed2k_server_list_event_channel();

        poll_one_server_with_timeouts(
            &client,
            &mut server,
            || None,
            true,
            &events,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        responder.await.unwrap();

        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::StatusUpdated { .. }
        ));
        assert_eq!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::DiscoveredServers(vec![(Ipv4Addr::new(198, 51, 100, 8), 4661)])
        );
        assert!(matches!(
            inbox.try_recv().unwrap(),
            Ed2kServerListEvent::MetadataUpdated { .. }
        ));
    }

    fn selected_poll_session() -> (
        watch::Sender<Option<PollSession>>,
        watch::Receiver<Option<PollSession>>,
    ) {
        watch::channel(Some(PollSession {
            generation: 7,
            endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            configured: SELECTED_ENDPOINT.to_owned(),
        }))
    }

    #[tokio::test]
    async fn metadata_poll_session_retires_only_its_own_generation() {
        let (sessions, mut selected) = watch::channel(None);
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let old = PollSessionLease::admit(&sessions, 7, endpoint, SELECTED_ENDPOINT.to_owned());
        let current = PollSessionLease::admit(&sessions, 8, endpoint, SELECTED_ENDPOINT.to_owned());
        assert_eq!(selected.borrow_and_update().as_ref().unwrap().generation, 8);
        drop(old);
        assert!(!selected.has_changed().unwrap());
        drop(current);
        selected.changed().await.unwrap();
        assert!(selected.borrow().is_none());
    }

    async fn receive_probe(server: &UdpSocket, opcode: u8) -> (u32, SocketAddr) {
        let mut packet = [0; 64];
        let (len, client) =
            tokio::time::timeout(Duration::from_secs(3), server.recv_from(&mut packet))
                .await
                .expect("expected a server metadata probe")
                .unwrap();
        assert_eq!(len, 6);
        assert_eq!(packet[..2], [OP_EDONKEYPROT, opcode]);
        (u32::from_le_bytes(packet[2..6].try_into().unwrap()), client)
    }

    async fn answer_metadata_poll(server: &UdpSocket, name: &str) {
        let (status, client) = receive_probe(server, OP_GLOBSERVSTATREQ).await;
        server
            .send_to(&status_reply(status, 123), client)
            .await
            .unwrap();
        let (description, target) = receive_probe(server, OP_SERVER_DESC_REQ).await;
        assert_eq!(target, client);
        server
            .send_to(&tagged_description_reply(description, name), target)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn metadata_poll_idle_waits_for_real_deadlines() {
        use std::sync::atomic::AtomicUsize;

        let (_plan, receiver) = watch::channel(automatic_plan(None));
        let (_owner, selected) = selected_poll_session();
        let (events, _inbox) = ed2k_server_list_event_channel();
        let cancel = CancellationToken::new();
        let poll = poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        );
        let polls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&polls);
        let task = tokio::spawn(async move {
            tokio::pin!(poll);
            std::future::poll_fn(move |cx| {
                counter.fetch_add(1, Ordering::Relaxed);
                poll.as_mut().poll(cx)
            })
            .await;
        });
        tokio::task::yield_now().await;
        tokio::time::pause();
        let start = polls.load(Ordering::Relaxed);
        assert!(start > 0 && !task.is_finished());
        for _ in 0..600 {
            tokio::time::advance(Duration::from_millis(101)).await;
            tokio::task::yield_now().await;
        }
        let idle = polls.load(Ordering::Relaxed) - start;
        assert_eq!(idle, 0, "additional task polls during 60.6 s of idle time");
        tokio::time::advance(UDP_SERV_STAT_REASK_TIME).await;
        tokio::task::yield_now().await;
        assert!(
            polls.load(Ordering::Relaxed) > start,
            "the regular recheck is still due"
        );
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn metadata_poll_relearns_first_server_without_skipping_second() {
        let (first, one, _one_crypt) = bind_plain_and_crypt_ports().await;
        let (second, two, _two_crypt) = bind_plain_and_crypt_ports().await;
        let mut config = Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            server_endpoints: vec![
                SELECTED_ENDPOINT.to_owned(),
                format!("127.0.0.1:{first}"),
                format!("127.0.0.1:{second}"),
            ],
            ..Ed2kRuntimeConfig::default()
        };
        let (plan, receiver) = watch::channel(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Automatic,
        ));
        let (_owner, selected) = selected_poll_session();
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        ));
        answer_metadata_poll(&one, "First").await;
        for expected in ["First", "Second"] {
            let status = tokio::time::timeout(Duration::from_secs(1), inbox.recv())
                .await
                .unwrap();
            assert!(matches!(
                status,
                Some(Ed2kServerListEvent::StatusUpdated { users: 123, .. })
            ));
            let metadata = tokio::time::timeout(Duration::from_secs(1), inbox.recv())
                .await
                .unwrap();
            assert!(
                matches!(metadata, Some(Ed2kServerListEvent::MetadataUpdated {
                name: Some(name), description: Some(description), ..
            }) if name == expected && description == "Public été")
            );
            if expected == "First" {
                // Core republishes the plan after learning metadata from this same pass.
                config.server_entries.push(Ed2kServerEntry {
                    host: "127.0.0.1".into(),
                    port: first,
                    name: Some(expected.into()),
                    ..Ed2kServerEntry::default()
                });
                plan.send_replace(Ed2kServerConnectPlan::new(
                    config.clone(),
                    Ed2kServerConnectMode::Automatic,
                ));
                answer_metadata_poll(&two, "Second").await;
            }
        }
        let mut packet = [0; 64];
        assert!(
            matches!(one.try_recv_from(&mut packet), Err(err) if err.kind() == std::io::ErrorKind::WouldBlock)
        );
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn metadata_poll_rejects_reply_after_public_address_round_trip() {
        let (port, server, _crypt) = bind_plain_and_crypt_ports().await;
        let (_plan, receiver) = watch::channel(automatic_plan(Some(format!("127.0.0.1:{port}"))));
        let (_owner, selected) = selected_poll_session();
        let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
        let runtime = authority.begin_runtime();
        let writer = runtime.writer();
        let first = Ipv4Addr::new(198, 51, 100, 10);
        writer.set_fallback_public_ip(first);
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            authority.reader(),
            Arc::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        ));
        let (challenge, client) = receive_probe(&server, OP_GLOBSERVSTATREQ).await;
        server
            .send_to(&status_reply(challenge, 123), client)
            .await
            .unwrap();
        let (description, target) = receive_probe(&server, OP_SERVER_DESC_REQ).await;
        // No yield between the two changes. Comparing just the final address loses the replacement.
        writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 11));
        writer.set_fallback_public_ip(first);
        server
            .send_to(&tagged_description_reply(description, "Retired"), target)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), inbox.recv())
                .await
                .is_err(),
            "neither the buffered status nor the description belongs to the new route"
        );
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn metadata_poll_waits_out_an_unavailable_route_without_claiming_a_probe() {
        let (port, server, _crypt) = bind_plain_and_crypt_ports().await;
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let config = Ed2kRuntimeConfig {
            server_endpoints: vec![SELECTED_ENDPOINT.to_owned(), endpoint.to_string()],
            egress_route: crate::networking::EgressRoute::UnavailableInterface,
            obfuscation_enabled: false,
            ..Ed2kRuntimeConfig::default()
        };
        let (_plan, receiver) = watch::channel(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        let (_owner, selected) = selected_poll_session();
        let (events, _inbox) = ed2k_server_list_event_channel();
        let schedule = Arc::new(ServerUdpPollSchedule::default());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::clone(&schedule),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        ));
        let mut packet = [0; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), server.recv_from(&mut packet))
                .await
                .is_err()
        );
        assert!(
            !task.is_finished(),
            "a local bind failure cannot disable the poller"
        );
        cancel.cancel();
        task.await.unwrap();
        assert!(
            schedule
                .claim(endpoint, Instant::now(), None, false)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn metadata_poll_waits_for_a_login_eligible_under_the_replacement_plan() {
        let (port, server, _crypt) = bind_plain_and_crypt_ports().await;
        let other = format!("127.0.0.1:{port}");
        let active = "127.0.0.1:1".to_owned();
        let config = |server_endpoints| Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            server_endpoints,
            ..Ed2kRuntimeConfig::default()
        };
        // The poller may observe the new directory before the TCP supervisor
        // retires the previous login. It cannot use that login for this plan.
        let (plan, receiver) = watch::channel(Ed2kServerConnectPlan::new(
            config(vec![other.clone()]),
            Ed2kServerConnectMode::Manual,
        ));
        let (_owner, selected) = selected_poll_session();
        let (events, _inbox) = ed2k_server_list_event_channel();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        ));
        let mut buffer = [0; 64];
        tokio::time::timeout(Duration::from_millis(150), server.recv_from(&mut buffer))
            .await
            .expect_err("a removed login cannot issue a detached probe");
        let both = config(vec![active.clone(), other.clone()]);
        plan.send_replace(Ed2kServerConnectPlan::new(
            both.clone(),
            Ed2kServerConnectMode::Directed(other),
        ));
        tokio::time::timeout(Duration::from_millis(150), server.recv_from(&mut buffer))
            .await
            .expect_err("the login is still listed but no longer selected");
        plan.send_replace(Ed2kServerConnectPlan::new(
            both,
            Ed2kServerConnectMode::Directed(active),
        ));
        answer_metadata_poll(&server, "Available").await;
        cancel.cancel();
        task.await.unwrap();
    }
}
