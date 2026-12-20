//! One-shot, paced UDP metadata refresh for non-connected servers.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{RwLock, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::reachability::ExternalReachability;

use super::{
    Ed2kServerConnectPlan, Ed2kServerListEvent, Ed2kServerListEventSender, Ed2kServerState,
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
        bind_server_udp_socket, read_server_udp_packet_with_key,
        send_server_udp_crypt_status_request, send_server_udp_description_request,
        send_server_udp_list_request, send_server_udp_status_request,
    },
};

const SERVER_METADATA_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const SERVER_CRYPT_PING_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
const SERVER_METADATA_PACING: Duration = Duration::from_secs(1);
const SERVER_CONNECTION_WAIT_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerDescriptionPollKey {
    session_generation: u64,
    public_ip: Option<Ipv4Addr>,
    server_endpoints: Vec<String>,
    obfuscation_enabled: bool,
    add_servers_from_server: bool,
}

impl ServerDescriptionPollKey {
    fn new(
        plan: &Ed2kServerConnectPlan,
        session_generation: u64,
        public_ip: Option<Ipv4Addr>,
        configured_servers: &[super::server_entry::ConfiguredServerEntry],
    ) -> Self {
        Self {
            session_generation,
            public_ip,
            server_endpoints: configured_servers
                .iter()
                .map(|server| server.base_endpoint_text().to_ascii_lowercase())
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
    state: Arc<RwLock<Ed2kServerState>>,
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
    let socket =
        match bind_server_udp_socket(crate::networking::EgressBinding::new(bind_ip, route)).await {
            Ok(socket) => socket,
            Err(error) => {
                warn!("server description poll disabled: {error}");
                return;
            }
        };
    let mut last_polled = None;
    let mut next_poll_at = Instant::now();
    'runtime: loop {
        if task_cancel.is_cancelled() || shutdown.load(Ordering::Relaxed) {
            return;
        }
        let plan = server_connect_plan.borrow_and_update().clone();
        let state_snapshot = state.read().await.clone();
        if !server_enabled.load(Ordering::SeqCst) || !state_snapshot.connected {
            if !wait_for_poll_trigger(&mut server_connect_plan, &task_cancel).await {
                return;
            }
            continue;
        }
        let configured_servers = match configured_server_entries(plan.config()) {
            Ok(servers) => servers,
            Err(error) => {
                warn!("server description poll skipped invalid live plan: {error}");
                if !wait_for_poll_trigger(&mut server_connect_plan, &task_cancel).await {
                    return;
                }
                continue;
            }
        };
        let poll_key = ServerDescriptionPollKey::new(
            &plan,
            state_snapshot.session_generation,
            public_ip.get(),
            &configured_servers,
        );
        if last_polled.as_ref() == Some(&poll_key) && Instant::now() < next_poll_at {
            if !wait_for_poll_trigger(&mut server_connect_plan, &task_cancel).await {
                return;
            }
            continue;
        }
        let probe_ip = poll_key.public_ip;
        last_polled = Some(poll_key);
        next_poll_at = Instant::now() + UDP_SERV_STAT_REASK_TIME;

        for configured in configured_servers {
            match observe_plan(&server_connect_plan) {
                PlanObservation::Current => {}
                PlanObservation::Changed => continue 'runtime,
                PlanObservation::Closed => return,
            }
            let mut server = tokio::select! {
                result = resolve_server_entry(&configured, bind_ip, plan.config()) => match result {
                    Ok(server) => server,
                    Err(error) => {
                        debug!(
                            "skipping server description poll for {}: {error}",
                            configured.base_endpoint_text()
                        );
                        continue;
                    }
                },
                changed = server_connect_plan.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    continue 'runtime;
                }
                () = wait_for_session_invalidation(
                    &state,
                    &server_enabled,
                    &shutdown,
                    state_snapshot.session_generation,
                ) => continue 'runtime,
                () = task_cancel.cancelled() => return,
            };
            if state_snapshot.endpoint == Some(server.base_endpoint()) {
                continue;
            }
            if public_ip.get() != probe_ip {
                continue 'runtime;
            }
            if let Err(next) = poll_schedule.claim(
                server.base_endpoint(),
                Instant::now(),
                probe_ip,
                server.udp_obfuscation_enabled,
            ) {
                next_poll_at = next_poll_at.min(next);
                continue;
            }

            let (transaction_events, mut transaction_inbox) = ed2k_server_list_event_channel();
            let result = tokio::select! {
                result = poll_one_server(
                    &socket,
                    &mut server,
                    || public_ip.get(),
                    plan.config().add_servers_from_server,
                    &transaction_events,
                ) => result,
                changed = server_connect_plan.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    continue 'runtime;
                }
                () = wait_for_session_invalidation(
                    &state,
                    &server_enabled,
                    &shutdown,
                    state_snapshot.session_generation,
                ) => continue 'runtime,
                () = task_cancel.cancelled() => return,
            };
            let current_state = state.read().await.clone();
            match observe_plan(&server_connect_plan) {
                PlanObservation::Current => {}
                PlanObservation::Changed => continue 'runtime,
                PlanObservation::Closed => return,
            }
            if !server_enabled.load(Ordering::SeqCst)
                || !current_state.connected
                || current_state.session_generation != state_snapshot.session_generation
                || public_ip.get() != probe_ip
            {
                continue 'runtime;
            }
            drop(transaction_events);
            while let Ok(event) = transaction_inbox.try_recv() {
                if events.send(event).is_err() {
                    return;
                }
            }
            if let Err(error) = result {
                debug!(
                    "server description poll failed for {}: {error}",
                    server.base_endpoint()
                );
            }
            tokio::select! {
                () = tokio::time::sleep(SERVER_METADATA_PACING) => {}
                changed = server_connect_plan.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    continue 'runtime;
                }
                () = wait_for_session_invalidation(
                    &state,
                    &server_enabled,
                    &shutdown,
                    state_snapshot.session_generation,
                ) => continue 'runtime,
                () = task_cancel.cancelled() => return,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanObservation {
    Current,
    Changed,
    Closed,
}

fn observe_plan(server_connect_plan: &watch::Receiver<Ed2kServerConnectPlan>) -> PlanObservation {
    match server_connect_plan.has_changed() {
        Ok(false) => PlanObservation::Current,
        Ok(true) => PlanObservation::Changed,
        Err(_) => PlanObservation::Closed,
    }
}

async fn wait_for_session_invalidation(
    state: &Arc<RwLock<Ed2kServerState>>,
    server_enabled: &AtomicBool,
    shutdown: &AtomicBool,
    expected_generation: u64,
) {
    loop {
        let current_state = state.read().await;
        if shutdown.load(Ordering::Relaxed)
            || !server_enabled.load(Ordering::SeqCst)
            || !current_state.connected
            || current_state.session_generation != expected_generation
        {
            return;
        }
        drop(current_state);
        tokio::time::sleep(SERVER_CONNECTION_WAIT_POLL).await;
    }
}

async fn wait_for_poll_trigger(
    server_connect_plan: &mut watch::Receiver<Ed2kServerConnectPlan>,
    task_cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        changed = server_connect_plan.changed() => changed.is_ok(),
        () = task_cancel.cancelled() => false,
        () = tokio::time::sleep(SERVER_CONNECTION_WAIT_POLL) => true,
    }
}

async fn poll_one_server(
    socket: &UdpSocket,
    server: &mut ResolvedServerEntry,
    current_public_ip: impl Fn() -> Option<Ipv4Addr>,
    add_servers_from_server: bool,
    events: &Ed2kServerListEventSender,
) -> anyhow::Result<()> {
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
) -> anyhow::Result<()> {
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

    if add_servers_from_server {
        let list_result = async {
            send_server_udp_list_request(socket, server).await?;
            receive_response(
                socket,
                server,
                OP_SERVER_LIST_RES,
                None,
                response_timeout,
                |payload| Ok(Some(decode_server_list(payload))),
            )
            .await
        }
        .await;
        match list_result {
            Ok((discovered, _)) => {
                if !discovered.is_empty() {
                    let _ = events.send(Ed2kServerListEvent::DiscoveredServers(discovered));
                }
            }
            Err(error) => debug!(
                "UDP server-list request failed for {}: {error}",
                server.base_endpoint()
            ),
        }
    }

    anyhow::ensure!(
        current_public_ip() == public_ip,
        "server description address changed"
    );
    let description_challenge = send_server_udp_description_request(socket, server).await?;
    let (metadata, description_evidence) = receive_response(
        socket,
        server,
        OP_SERVER_DESC_RES,
        None,
        response_timeout,
        |payload| decode_server_description_response(payload, description_challenge),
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
    Ok(())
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
    // WHY: a late reply can have the right opcode and server address. Keep
    // waiting for the current challenge within the original response window.
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(packet) =
                read_server_udp_packet_with_key(socket, server, decryption_key).await?
                && packet.opcode == expected_opcode
                && matches_detached_server_udp_peer(server, packet.evidence.peer())
                && let Some(response) = decode(&packet.payload)?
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

    fn automatic_plan(endpoint: Option<String>) -> Ed2kServerConnectPlan {
        let config = Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            server_endpoints: endpoint.into_iter().collect(),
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
        let state = Arc::new(RwLock::new(Ed2kServerState {
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))),
            connected: true,
            session_generation: 7,
            ..Ed2kServerState::default()
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_enabled = Arc::new(AtomicBool::new(true));
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let task_cancel = CancellationToken::new();
        let poller = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            plan_receiver,
            Arc::clone(&state),
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::clone(&shutdown),
            Arc::clone(&server_enabled),
            Some(events),
            task_cancel.clone(),
        ));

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
            tokio::time::timeout(Duration::from_millis(100), inbox.recv())
                .await
                .is_err()
        );

        let added_responder = tokio::spawn(async move {
            let mut buffer = [0u8; 256];
            let (status_len, client) = added.recv_from(&mut buffer).await.unwrap();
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
        let state = Arc::new(RwLock::new(Ed2kServerState {
            endpoint: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))),
            connected: true,
            session_generation: 7,
            ..Ed2kServerState::default()
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_enabled = Arc::new(AtomicBool::new(true));
        let (events, mut inbox) = ed2k_server_list_event_channel();
        let task_cancel = CancellationToken::new();
        let poller = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            plan_receiver,
            Arc::clone(&state),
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
            server_endpoints: vec![endpoint],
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
        state.write().await.session_generation += 1;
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
}
