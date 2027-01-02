use std::sync::Arc;

use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant as TokioInstant,
};
use tracing::{debug, info, warn};

use super::background::SourceBatchProgress;
use super::firewall_recheck::{FirewallRecheck, RELOGIN_INTERVAL, RecheckAction, wait_for_recheck};
use super::server_description_poll::PollSessionLease;
use super::server_entry::TcpServerCandidates;
use super::session::{OfferFilesWaitReason, ProbeSearchState, ServerSessionTarget};
use super::types::{ServerSessionContext, ServerUdpPacket};
use super::udp_runtime::{
    StatusSocket, read_server_udp_packet_with_key, send_server_udp_crypt_status_request,
    send_server_udp_status_request,
};
use super::{
    BackgroundSearchFailure, BackgroundServerSearchContext, BackgroundServerSearchRequest,
    Ed2kBackgroundKeywordSearchOutcome, Ed2kServerFailure, Ed2kServerFailurePhase,
    Ed2kServerFailureReason, Ed2kServerSearchInbox, Ed2kServerSourceSearchResult, Ed2kServerState,
    OP_FOUNDSOURCES, OP_FOUNDSOURCES_OBFU, OP_LOGINREQUEST, OP_OFFERFILES, OP_QUERY_MORE_RESULT,
    OP_SEARCHRESULT, PendingBackgroundServerSearch, ResolvedServerEntry, ServerSession,
    ServerSessionPhase, ServerSessionRole, ServerTransportMode, annotate_found_sources_server,
    decode_found_sources, decode_search_result_page, dump_ed2k_server_transport_fallback,
    encode_login_request, fail_background_search_request, fail_pending_background_search,
    format_connect_options, handle_background_udp_packet, handle_server_packet,
    log_search_result_page, run_server_transport_attempts, send_due_offer_files_advertisement,
    server_transport_attempts, server_udp_endpoint, start_background_server_search,
    validate_found_sources,
};
use crate::reachability::CallbackEndpoint;

/// Check UDP status eligibility independently of the operator's idle TCP timeout.
pub(super) const SERVER_UDP_STATUS_TICK: std::time::Duration = std::time::Duration::from_secs(60);
const SERVER_CRYPT_PING_FALLBACK_DELAY: std::time::Duration = std::time::Duration::from_secs(20);
// Only a competing keyword request starts this grace period. Expiry retires
// the stream, never assumes that a delayed page is safe to attribute.
const KEYWORD_REPLY_DRAIN: std::time::Duration = std::time::Duration::from_secs(1);
const PENDING_LOGIN_SHUTDOWN_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(50);

#[derive(Clone, Copy)]
struct ServerStatusProbe {
    endpoint: std::net::SocketAddr,
    challenge: u32,
    sent_at: TokioInstant,
    cursor: crate::reachability::PublicIpCursor,
    fallback_at: Option<TokioInstant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerSessionExit {
    ContinueOrder,
    CallbackPortChanged,
    IntentionalShutdown,
}

#[derive(Debug)]
struct ServerTransportAttemptError {
    trace_id: u64,
    error: anyhow::Error,
}

#[derive(Clone, Debug)]
enum OfferFilesHandshakeMode {
    AdvertiseV1,
    Legacy { reason: String },
}

impl OfferFilesHandshakeMode {
    fn advertises_v1(&self) -> bool {
        matches!(self, Self::AdvertiseV1)
    }
}

async fn connect_server_transport(
    candidates: &TcpServerCandidates,
    context: &ServerSessionContext,
    observed_external_ip: Option<&str>,
    offer_files_mode: &OfferFilesHandshakeMode,
    fixed_mode: Option<ServerTransportMode>,
) -> Result<(ServerSession, ResolvedServerEntry, CallbackEndpoint)> {
    let server = &candidates.primary;
    if let Some(mode) = fixed_mode {
        return connect_server_transport_attempt(
            candidates,
            context,
            observed_external_ip,
            mode,
            offer_files_mode,
        )
        .await
        .map_err(|failure| failure.error);
    }
    let attempts = server_transport_attempts(context.hello_identity.connect_options, server);
    let base_endpoint = server.base_endpoint().to_string();
    let (connected, _) = run_server_transport_attempts(
        &attempts,
        |mode| {
            connect_server_transport_attempt(
                candidates,
                context,
                observed_external_ip,
                mode,
                offer_files_mode,
            )
        },
        |mode, error, will_retry| {
            if will_retry {
                // WHY: metadata-poor servers are probed with obfuscation first,
                // but the transport decision must not become an infinite
                // same-mode loop when their ordinary endpoint is plaintext.
                dump_ed2k_server_transport_fallback(
                    &base_endpoint,
                    error.trace_id,
                    mode.label(),
                    ServerTransportMode::Plaintext.label(),
                    &error.error.to_string(),
                );
                warn!(
                    "ED2K server {} transport={} failed: {}; retrying plaintext endpoint={}",
                    server.base_endpoint(),
                    mode.label(),
                    error.error,
                    server.base_endpoint()
                );
            }
        },
    )
    .await
    .map_err(|failure| failure.error)?;
    Ok(connected)
}

async fn connect_server_transport_attempt(
    candidates: &TcpServerCandidates,
    context: &ServerSessionContext,
    observed_external_ip: Option<&str>,
    mode: ServerTransportMode,
    offer_files_mode: &OfferFilesHandshakeMode,
) -> std::result::Result<
    (ServerSession, ResolvedServerEntry, CallbackEndpoint),
    ServerTransportAttemptError,
> {
    // Stock eMule's CONSERVTIMEOUT covers the whole pending connection attempt,
    // including connect, crypt negotiation, and CS_WAITFORLOGIN. A transport
    // fallback is a fresh attempt and therefore receives a fresh budget.
    let pending_login_deadline = std::time::Instant::now() + context.connect_timeout;
    let use_server_obfuscation = mode.is_obfuscated();
    let mut login_identity = context.hello_identity.clone();
    login_identity.client_id = context
        .last_client_id
        .load(std::sync::atomic::Ordering::Relaxed);
    let (login_endpoint, snapshot) = context
        .public_ip
        .callback_endpoint_and_snapshot(login_identity.tcp_port);
    login_identity.tcp_port = login_endpoint.tcp_port();
    login_identity.udp_port = snapshot.advertised_udp_port(login_identity.udp_port);
    let (mut session, server) =
        dial_server_candidates(candidates, context, mode, pending_login_deadline).await?;
    let trace_id = session.trace_id;
    let transport_endpoint = session.endpoint;
    session.server_soft_files = server.entry.soft_files;
    session.server_hard_files = server.entry.hard_files;
    let offer_files_v1_enabled = offer_files_mode.advertises_v1();
    let session_role = ServerSessionRole::Publishing {
        offer_files_v1_enabled,
    };
    match offer_files_mode {
        OfferFilesHandshakeMode::AdvertiseV1 => {
            session.configure_offer_files_capability(true);
        }
        OfferFilesHandshakeMode::Legacy { reason } => {
            session.configure_offer_files_legacy(reason.clone());
        }
    }
    let login_payload = encode_login_request(&login_identity, &context.nickname, session_role);
    info!(
        "connected to ED2K server {} name={} trace_id={} role=background offer_files_v1={} bind_ip={} observed_external_ip={} transport={} connect_options={} supports_obf_tcp={} obf_port={} udp_flags=0x{:08X} udp_key_present={} chosen_port={}",
        server.base_endpoint(),
        server.entry.display_name(),
        session.trace_id,
        offer_files_v1_enabled,
        context.bind_ip,
        observed_external_ip.unwrap_or("unknown"),
        mode.label(),
        format_connect_options(login_identity.connect_options),
        server.entry.supports_obfuscation_tcp(),
        server.entry.obfuscation_port_tcp,
        server.entry.udp_flags,
        server.entry.udp_key != 0,
        transport_endpoint.port(),
    );
    let expect_probe = || {
        context.probes.expect(
            &candidates.binding,
            &login_endpoint,
            &context.session_cancel,
            TokioInstant::from_std(pending_login_deadline),
        )
    };
    let login_result = if use_server_obfuscation {
        match tokio::time::timeout_at(
            TokioInstant::from_std(pending_login_deadline),
            session.negotiate_obfuscation_and_send(OP_LOGINREQUEST, &login_payload, expect_probe),
        )
        .await
        {
            Ok(result) => result,
            Err(error) => Err(anyhow::Error::new(Ed2kServerFailure::connect_timeout(
                format!(
                    "timed out negotiating ED2K server obfuscation with {transport_endpoint}: {error}"
                ),
            ))),
        }
    } else {
        session.inbound_probe = expect_probe();
        match tokio::time::timeout_at(
            TokioInstant::from_std(pending_login_deadline),
            session.send_packet(OP_LOGINREQUEST, &login_payload),
        )
        .await
        {
            Ok(result) => result,
            Err(error) => Err(anyhow::Error::new(Ed2kServerFailure::connect_timeout(
                format!(
                    "timed out sending ED2K server login request to {transport_endpoint}: {error}"
                ),
            ))),
        }
    };
    if let Err(error) = login_result {
        session.fail_connection(&error.to_string());
        return Err(ServerTransportAttemptError { trace_id, error });
    }
    session.set_phase(
        ServerSessionPhase::AwaitingIdChange,
        "login request sent; awaiting OP_IDCHANGE",
    );
    Ok((session, server, login_endpoint))
}

async fn dial_server_candidates(
    candidates: &TcpServerCandidates,
    context: &ServerSessionContext,
    mode: ServerTransportMode,
    deadline: std::time::Instant,
) -> std::result::Result<(ServerSession, ResolvedServerEntry), ServerTransportAttemptError> {
    let binding =
        crate::networking::EgressBinding::new(context.bind_ip, context.egress_route.clone());
    if binding != candidates.binding {
        let error = Ed2kServerFailure::local_socket("ED2K server DNS and TCP bindings differ");
        return Err(ServerTransportAttemptError {
            trace_id: ServerSession::next_trace_id(),
            error: error.into(),
        });
    }
    let mut server = candidates.primary.clone();
    let mut ambiguous_failure = None;
    let mut remaining =
        u32::try_from(candidates.alternate_ips.len()).expect("bounded addresses") + 1;
    let mut alternates = candidates.alternate_ips.iter().copied();
    loop {
        let now = std::time::Instant::now();
        let trace_id = ServerSession::next_trace_id();
        if now >= deadline {
            let error = Ed2kServerFailure::connect_timeout("ED2K server connection budget expired");
            return Err(ServerTransportAttemptError {
                trace_id,
                error: error.into(),
            });
        }
        // WHY: an unreachable first address must leave some of the same
        // pending-login budget for the remaining addresses in this row.
        let connect_deadline = now + (deadline - now) / remaining;
        let result = ServerSession::connect_until_with_trace_id(
            binding.clone(),
            ServerSessionTarget {
                transport: server.transport_endpoint(mode.is_obfuscated()),
                base: server.base_endpoint(),
                directory_key: server.entry.base_endpoint_text(),
                tcp_probe: (mode.is_obfuscated() && !server.entry.supports_obfuscation_tcp())
                    .then(|| Arc::clone(&context.tcp_history)),
                connect_deadline,
            },
            Arc::clone(&context.state),
            "background",
            mode.label(),
            deadline,
            trace_id,
        )
        .await;
        let error = match result {
            Ok(session) => return Ok((session, server)),
            Err(error) => error,
        };
        let failure = ServerTransportAttemptError { trace_id, error };
        let Some(classified) = failure.error.downcast_ref::<Ed2kServerFailure>() else {
            return Err(failure);
        };
        if classified.phase != Ed2kServerFailurePhase::Connect {
            return Err(failure);
        }
        let next_ip = alternates.next();
        match classified.reason {
            Ed2kServerFailureReason::TimeoutUnreachable if next_ip.is_some() => {
                // A later refusal cannot prove that an unreachable address
                // in this same hostname row also refused the connection.
                ambiguous_failure = Some(failure);
            }
            Ed2kServerFailureReason::ConnectionRefused if next_ip.is_none() => {
                return Err(ambiguous_failure.unwrap_or(failure));
            }
            Ed2kServerFailureReason::ConnectionRefused => {}
            _ => return Err(failure),
        }
        server.ip = next_ip.expect("another admitted IPv4 candidate");
        remaining -= 1;
        // A local refusal can complete immediately. Let the enclosing biased
        // cancellation select observe a retired plan before opening another socket.
        tokio::task::yield_now().await;
    }
}

async fn wait_for_resolver_retirement(candidates: &TcpServerCandidates) {
    if let Some(cancel) = &candidates.dns_cancel {
        cancel.cancelled().await;
    } else {
        std::future::pending().await
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
pub(super) async fn run_one_server_session(
    candidates: &TcpServerCandidates,
    context: &ServerSessionContext,
    search_inbox: &Arc<Mutex<Ed2kServerSearchInbox>>,
    reachability_writer: &crate::reachability::ServerReachabilityWriter,
    fixed_mode: Option<ServerTransportMode>,
) -> Result<ServerSessionExit> {
    let nat_status = context.nat.status().await;
    let observed_external_ip = nat_status.observed_external_addresses.first().cloned();
    let offer_files_mode = if context.offer_files_capability_enabled {
        OfferFilesHandshakeMode::AdvertiseV1
    } else {
        OfferFilesHandshakeMode::Legacy {
            reason: "disabled by client setting".to_string(),
        }
    };
    let (mut session, selected_server, login_endpoint) = tokio::select! {
        biased;
        () = context.session_cancel.cancelled() => {
            clear_server_connection_state(&context.state).await;
            return Ok(ServerSessionExit::ContinueOrder);
        }
        () = wait_for_resolver_retirement(candidates) => {
            clear_server_connection_state(&context.state).await;
            return Ok(ServerSessionExit::ContinueOrder);
        }
        result = connect_server_transport(
            candidates,
            context,
            observed_external_ip.as_deref(),
            &offer_files_mode,
            fixed_mode,
        ) => result?,
    };
    session.write_budget = Some((context.session_cancel.clone(), context.connect_timeout));
    let server = &selected_server;
    let mut live_server = server.clone();
    let mut server_udp_socket = StatusSocket::new(crate::networking::EgressBinding::new(
        context.bind_ip,
        context.egress_route.clone(),
    ));
    {
        let mut guard = context.state.write().await;
        guard.endpoint = Some(server.base_endpoint());
        guard.login_callback = Some(login_endpoint.clone());
        // A plaintext fallback must not replace an existing listener with
        // weaker IDCHANGE evidence. The live socket keeps its own endpoint.
        guard.server_obfuscation_port_tcp =
            (server.entry.obfuscation_port_tcp != 0).then_some(server.entry.obfuscation_port_tcp);
        guard.connected = false;
        guard.client_id = None;
        guard.server_flags = None;
    }

    let rotation_deadline = context
        .rotation_interval
        .map(|interval| TokioInstant::now() + interval);
    let mut queued_background_search: Option<BackgroundServerSearchRequest> = None;
    let mut pending_background_search = None;
    // While this drain is pending the current reply has been consumed and
    // no More request is on the wire. A cancellation owes no stale page.
    let mut pending_more: Option<tokio::task::JoinHandle<()>> = None;
    // WHY: OP_SEARCHRESULT carries no search ID, including after a More request.
    // Relinquishing the local caller does not relinquish the outstanding page.
    let mut abandoned_page = false;
    let mut drain_deadline = None;
    let mut status_probe: Option<ServerStatusProbe> = None;
    let mut poll_lease = None;
    // The selected listener can subsequently change through the recheck
    // owner. The publisher reads that assignment at packet admission.
    let publication_port = login_endpoint.tcp_port();
    // Anchor the timer once so a stream of TCP packets and background
    // commands cannot postpone status indefinitely.
    let mut status_tick = tokio::time::interval_at(
        TokioInstant::now() + context.udp_status_interval,
        context.udp_status_interval,
    );
    status_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let superseded = |pending_login: bool| {
        context.session_cancel.is_cancelled()
            || (pending_login
                && candidates
                    .dns_cancel
                    .as_ref()
                    .is_some_and(|cancel| cancel.is_cancelled()))
    };

    loop {
        let udp_address = context.public_ip.public_ip_cursor();
        let udp_public_ip = udp_address.address;
        if !live_server.entry.udp_key_is_valid_for(udp_public_ip) {
            live_server.entry.udp_key = 0;
        }
        if status_probe.is_some_and(|probe| probe.cursor != udp_address) {
            status_probe = None;
        }
        if context.shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            fail_background_search_request(
                &mut queued_background_search,
                &BackgroundSearchFailure::interrupted(
                    "ED2K background session is shutting down before search dispatch",
                ),
            );
            fail_pending_background_search(
                &mut pending_background_search,
                &BackgroundSearchFailure::interrupted(
                    "ED2K background session is shutting down before search completion",
                ),
            );
            clear_server_connection_state(&context.state).await;
            return Ok(ServerSessionExit::IntentionalShutdown);
        }
        if superseded(session.pending_login_deadline.is_some()) {
            let failure = BackgroundSearchFailure::interrupted(
                "ED2K server session was superseded before background work completed",
            );
            fail_background_search_request(&mut queued_background_search, &failure);
            fail_pending_background_search(&mut pending_background_search, &failure);
            clear_server_connection_state(&context.state).await;
            return Ok(ServerSessionExit::ContinueOrder);
        }

        let queued_keyword_at = queued_background_search
            .as_ref()
            .and_then(BackgroundServerSearchRequest::keyword_cancel)
            .and_then(|_| session.keyword_wait_until());
        let offer_files_wakeup = session.offer_files_wakeup_at();
        let recheck_wakeup = session
            .firewall_recheck
            .as_ref()
            .map(FirewallRecheck::wakeup);
        let pending_login_deadline = session.pending_login_deadline;
        let keepalive_deadline = context
            .keepalive_interval
            .map(|idle| session.last_tcp_activity + idle);
        tokio::select! {
            () = async {
                tokio::select! {
                    () = context.session_cancel.cancelled() => {}
                    () = wait_for_resolver_retirement(candidates), if pending_login_deadline.is_some() => {}
                }
            } => continue,
            () = wait_for_recheck(recheck_wakeup, reachability_writer), if poll_lease.is_some() => {
                if superseded(false) || !context.activation.is_active() || context.shutdown.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                let Some(observed) = reachability_writer.tcp_recheck_observation(login_endpoint.bound_port()) else {
                    let failure = BackgroundSearchFailure::interrupted("ED2K selected listener owner retired");
                    fail_background_search_request(&mut queued_background_search, &failure);
                    fail_pending_background_search(&mut pending_background_search, &failure);
                    clear_server_connection_state(&context.state).await;
                    return Ok(ServerSessionExit::IntentionalShutdown);
                };
                let Some(check) = &mut session.firewall_recheck else { continue };
                let now = TokioInstant::now();
                let legacy_allowed = context.reconnect_plan.as_ref().is_none_or(|plans| {
                    let plan = plans.borrow();
                    plan.config().reconnect_enabled && plan.mode().directed_endpoint().is_none_or(|key| key.eq_ignore_ascii_case(&session.directory_key))
                });
                let idle = queued_background_search.is_none() && pending_background_search.is_none()
                    && pending_more.is_none() && drain_deadline.is_none()
                    && !matches!(session.probe_search_state, ProbeSearchState::Active { .. })
                    && session.callback_requests.idle_for_relogin(now)
                    && search_inbox.try_lock().is_ok_and(|inbox| inbox.idle_for_relogin());
                let low = session.assigned_client_id.is_some_and(super::is_low_id);
                match check.advance(observed, low, legacy_allowed, idle, now) {
                    RecheckAction::Wait => {}
                    RecheckAction::Request(port) => {
                        info!(
                            generation = session.trace_id,
                            listener_generation = check.observed().endpoint.tcp_revision(),
                            independently_verified = check.observed().confirmed,
                            recheck_count = check.requests(),
                            low_id = low,
                            "ED2K requesting selected server TCP recheck"
                        );
                        session.inbound_probe = context.probes.expect(
                            &candidates.binding,
                            &check.observed().endpoint,
                            &context.session_cancel,
                            now + context.connect_timeout,
                        );
                        session.send_packet(super::OP_RECHECKFIREWALL, &port.to_le_bytes()).await?;
                    }
                    RecheckAction::Confirmed => {
                        let endpoint = check.observed().endpoint.clone();
                        let mut state = session.state.write().await;
                        if state.session_generation == session.trace_id && endpoint.is_current()
                            && reachability_writer.tcp_recheck_observation(endpoint.bound_port())
                                .is_some_and(|proof| proof.confirmed && proof.endpoint == endpoint) {
                            check.confirm_observed();
                            state.login_callback = Some(endpoint);
                            drop(state);
                            session.refresh_listener_offers();
                        }
                    }
                    RecheckAction::Relogin => {
                        info!(generation = session.trace_id, "ED2K refreshing the selected legacy server login");
                        clear_server_connection_state(&context.state).await;
                        return Ok(ServerSessionExit::CallbackPortChanged);
                    }
                    RecheckAction::AddressChanged => {
                        // The server can only dial its existing login address.
                        let failure = BackgroundSearchFailure::interrupted("ED2K public IPv4 route changed");
                        fail_background_search_request(&mut queued_background_search, &failure);
                        fail_pending_background_search(&mut pending_background_search, &failure);
                        clear_server_connection_state(&context.state).await;
                        return Ok(ServerSessionExit::ContinueOrder);
                    }
                }
            }
            _ = tokio::time::sleep(PENDING_LOGIN_SHUTDOWN_POLL_INTERVAL), if !session.login_accepted => {
                // The shutdown flag is atomic rather than a Notify. Poll only
                // while login is pending so shutdown cannot be held hostage by
                // a silent server until the full connect deadline expires.
                continue;
            }
            _ = async {
                if let Some(deadline) = pending_login_deadline {
                    tokio::time::sleep_until(TokioInstant::from_std(deadline)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if pending_login_deadline.is_some() && !session.login_accepted => {
                let timeout_error = format!(
                    "timed out waiting for OP_IDCHANGE from ED2K server {}",
                    server.base_endpoint()
                );
                fail_background_search_request(
                    &mut queued_background_search,
                    &BackgroundSearchFailure::interrupted(format!(
                        "{timeout_error} before search dispatch"
                    )),
                );
                fail_pending_background_search(
                    &mut pending_background_search,
                    &BackgroundSearchFailure::interrupted(format!(
                        "{timeout_error} before search completion"
                    )),
                );
                session.fail_connection(&timeout_error);
                clear_server_connection_state(&context.state).await;
                return Err(anyhow::Error::new(Ed2kServerFailure::connect_timeout(
                    timeout_error,
                )));
            }
            _ = async {
                if let Some(deadline) = rotation_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if queued_background_search.is_none() && pending_background_search.is_none() => {
                fail_background_search_request(
                    &mut queued_background_search,
                    &BackgroundSearchFailure::interrupted(
                        "ED2K background session rotated before search dispatch",
                    ),
                );
                fail_pending_background_search(
                    &mut pending_background_search,
                    &BackgroundSearchFailure::interrupted(
                        "ED2K background session rotated before search completion",
                    ),
                );
                info!(
                    "rotating ED2K server session from {} after {:?}",
                    server.base_endpoint(),
                    context.rotation_interval.expect("rotation interval is set"),
                );
                clear_server_connection_state(&context.state).await;
                return Ok(ServerSessionExit::ContinueOrder);
            }
            _ = async {
                if let Some(cancel) = queued_background_search
                    .as_ref()
                    .and_then(BackgroundServerSearchRequest::keyword_cancel)
                {
                    cancel.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if queued_background_search
                .as_ref()
                .and_then(BackgroundServerSearchRequest::keyword_cancel)
                .is_some() => {
                debug!(
                    endpoint = %session.endpoint,
                    trace_id = %session.trace_id,
                    "cancelled queued ED2K background keyword search"
                );
                queued_background_search.take();
                drain_deadline = None;
            }
            _ = async {
                if let Some(deadline) = drain_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if drain_deadline.is_some() => {
                if queued_background_search.as_ref()
                    .and_then(BackgroundServerSearchRequest::keyword_cancel)
                    .is_some_and(|cancel| cancel.is_cancelled())
                {
                    queued_background_search.take();
                    drain_deadline = None;
                    continue;
                }
                // The core requeues interrupted requests on a fresh session.
                // No wait or reconnect is needed if there is no competing query.
                clear_server_connection_state(&context.state).await;
                fail_background_search_request(
                    &mut queued_background_search,
                    &BackgroundSearchFailure::interrupted(
                        "ED2K server still owes a page from an earlier search",
                    ),
                );
                return Ok(ServerSessionExit::ContinueOrder);
            }
            _ = async {
                if let Some(deadline) = offer_files_wakeup {
                    tokio::time::sleep_until(TokioInstant::from_std(deadline)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if offer_files_wakeup.is_some() => {
                // WHY: A pending publication owns its own timer. Gating this arm
                // on unrelated background-search state let a slow search hold
                // the offer pump idle for the whole search timeout even though
                // the connection remained publishable.
                if session.offer_files_negotiation_timeout_due() {
                    session.request_offer_files_negotiation_fallback().await;
                }
                let wake_reason = session.offer_files_wait_reason(std::time::Instant::now());
                if let Some(stats) = send_due_offer_files_advertisement(
                    &mut session,
                    &context.shared_catalog,
                    context.bind_ip,
                    publication_port,
                ).await? {
                    debug!(
                        "ED2K session offer-files pump endpoint={} wake_reason={} entries={} published={} pending={} mode={:?}",
                        session.endpoint,
                        wake_reason.label(),
                        stats.entries_sent,
                        stats.published_entries,
                        stats.pending_entries,
                        session.offer_files_pacing,
                    );
                } else if wake_reason == OfferFilesWaitReason::IdleUnbounded {
                    debug!(
                        "ED2K session offer-files pump endpoint={} wake_reason={} idle=true",
                        session.endpoint,
                        wake_reason.label(),
                    );
                }
            }
            // Wait only for a fresh keyword request. Keep packet reads, control
            // commands, publication and cancellation live while it is queued.
            () = async {
                if let Some(deadline) = queued_keyword_at {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if session.login_accepted
                && drain_deadline.is_none()
                && pending_background_search.is_none()
                && queued_background_search.is_some() => {
                let Some(request) = queued_background_search.take() else {
                    continue;
                };
                pending_background_search = start_background_server_search(
                    &mut session,
                    BackgroundServerSearchContext {
                        server: &live_server,
                        pending_deadline: None,
                        connect_options: context.hello_identity.connect_options,
                        shared_catalog: &context.shared_catalog,
                        bind_ip: context.bind_ip,
                        tcp_port: publication_port,
                    },
                    request,
                ).await?;
            }
            request = async {
                search_inbox.lock().await.recv(
                    queued_background_search.is_none() && pending_background_search.is_none()
                ).await
            }, if context.activation.is_active()
                && (session.login_accepted || queued_background_search.is_none()) => {
                if let Some(request) = request {
                    if let Some(cancel) = request.keyword_cancel() {
                        if cancel.is_cancelled() {
                            continue;
                        }
                        if matches!(session.probe_search_state, ProbeSearchState::Active { .. }) {
                            session.probe_search_state = ProbeSearchState::Completed;
                            abandoned_page = true;
                        }
                        if abandoned_page {
                            queued_background_search = Some(request);
                            drain_deadline = Some(TokioInstant::now() + KEYWORD_REPLY_DRAIN);
                            continue;
                        }
                        if let Some(deadline) = session.keyword_wait_until() {
                            debug!(
                                endpoint = %session.endpoint,
                                trace_id = %session.trace_id,
                                wait_ms = deadline.saturating_duration_since(TokioInstant::now()).as_millis(),
                                "spacing ED2K keyword requests on the same stream"
                            );
                            queued_background_search = Some(request);
                            continue;
                        }
                    }
                    if session.login_accepted {
                        let pending_deadline = drain_deadline.or_else(|| {
                            pending_background_search
                                .as_ref()
                                .map(PendingBackgroundServerSearch::deadline)
                        });
                        // WHY: a failed or cancelled write can leave a partial
                        // frame. Retire this stream before any subsequent send.
                        // A successful callback leaves the search owner intact.
                        if let Some(pending) = start_background_server_search(
                            &mut session,
                            BackgroundServerSearchContext {
                                server: &live_server,
                                pending_deadline,
                                connect_options: context.hello_identity.connect_options,
                                shared_catalog: &context.shared_catalog,
                                bind_ip: context.bind_ip,
                                tcp_port: publication_port,
                            },
                            request,
                        ).await? {
                            pending_background_search = Some(pending);
                        }
                    } else {
                        match &request {
                            BackgroundServerSearchRequest::Keyword { .. } => debug!(
                                "queued ED2K background keyword search endpoint={} trace_id={} awaiting login",
                                session.endpoint,
                                session.trace_id
                            ),
                            BackgroundServerSearchRequest::Source { file_hash, .. } => debug!(
                                "queued ED2K background source search file_hash={} endpoint={} trace_id={} awaiting login",
                                file_hash,
                                session.endpoint,
                                session.trace_id
                            ),
                            BackgroundServerSearchRequest::SourceBatch { targets, .. } => debug!(
                                "queued ED2K background source batch target_count={} endpoint={} trace_id={} awaiting login",
                                targets.len(),
                                session.endpoint,
                                session.trace_id
                            ),
                            BackgroundServerSearchRequest::Callback { target, .. } => debug!(
                                "queued ED2K background callback request client_id={} endpoint={} trace_id={} awaiting login",
                                target.client_id,
                                session.endpoint,
                                session.trace_id
                            ),
                            BackgroundServerSearchRequest::Publish { .. } => debug!(
                                "queued ED2K background publish refresh endpoint={} trace_id={} awaiting login",
                                session.endpoint,
                                session.trace_id
                            ),
                        }
                        queued_background_search = Some(request);
                    }
                }
            }
            _ = async {
                if let Some(PendingBackgroundServerSearch::Keyword { cancel, .. }) =
                    pending_background_search.as_ref()
                {
                    cancel.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if matches!(
                pending_background_search.as_ref(),
                Some(PendingBackgroundServerSearch::Keyword { .. })
            ) => {
                debug!(
                    endpoint = %session.endpoint,
                    trace_id = %session.trace_id,
                    "cancelled pending ED2K background keyword search"
                );
                pending_background_search.take();
                abandoned_page = pending_more.take().is_none();
                session.set_phase(
                    ServerSessionPhase::Completed,
                    "cancelled background keyword search",
                );
            }
            _ = async {
                if let Some(pending) = pending_background_search.as_ref() {
                    tokio::time::sleep_until(pending.deadline()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if pending_background_search.is_some() => {
                let timeout_error = match pending_background_search.as_ref() {
                    Some(PendingBackgroundServerSearch::Keyword { .. }) => {
                        abandoned_page = pending_more.take().is_none();
                        if abandoned_page {
                            "ED2K background session search timed out waiting for OP_SEARCHRESULT"
                        } else {
                            "ED2K background session search timed out before requesting more results"
                        }
                    }
                    Some(
                        PendingBackgroundServerSearch::Source { .. }
                        | PendingBackgroundServerSearch::SourceBatch { .. },
                    ) => {
                        "ED2K background session search timed out waiting for OP_FOUNDSOURCES"
                    }
                    None => unreachable!("pending background search timeout without search"),
                };
                // WHY: timed_out (NOT interrupted): the request DID run on a live
                // session and the server never answered. Preserve that terminal
                // outcome instead of conflating it with a valid empty reply.
                session.set_phase(ServerSessionPhase::TimedOut, timeout_error);
                fail_pending_background_search(
                    &mut pending_background_search,
                    &BackgroundSearchFailure::timed_out(timeout_error),
                );
            }
            result = async {
                pending_more.as_mut().expect("guarded by pending_more").await
            }, if pending_more.is_some() => {
                pending_more = None;
                if let Err(error) = result {
                    fail_pending_background_search(
                        &mut pending_background_search,
                        &BackgroundSearchFailure::interrupted(format!("ED2K observation delivery failed: {error}")),
                    );
                    continue;
                }
                request_next_keyword_page(&mut session, &mut pending_background_search).await?;
            }
            packet = session.read_packet() => {
                // WHY: a ready IDCHANGE can win the fair select alongside resolver
                // retirement. Recheck before accepting the ID clears the login
                // deadline, then let the loop interrupt any queued work.
                if superseded(pending_login_deadline.is_some()) {
                    continue;
                }
                let Some(packet) = packet? else {
                    let closed_error = format!(
                        "ED2K server {} closed the connection",
                        server.base_endpoint()
                    );
                    fail_background_search_request(
                        &mut queued_background_search,
                        &BackgroundSearchFailure::interrupted(format!(
                            "{closed_error} before search dispatch"
                        )),
                    );
                    fail_pending_background_search(
                        &mut pending_background_search,
                        &BackgroundSearchFailure::interrupted(format!(
                            "{closed_error} before search completion"
                        )),
                    );
                    anyhow::bail!(
                        "{closed_error}"
                    );
                };
                if pending_more.is_some() && packet.opcode == OP_SEARCHRESULT {
                    debug!(endpoint = %session.endpoint, "ignoring unsolicited search page before More");
                    continue;
                }
                if abandoned_page && packet.opcode == OP_SEARCHRESULT {
                    if decode_search_result_page(&packet.payload).is_err() {
                        continue;
                    }
                    session.note_keyword_page();
                    abandoned_page = false;
                    drain_deadline = None;
                }
                if let Some(pending) = pending_background_search.take() {
                    match (packet.opcode, pending) {
                        (OP_SEARCHRESULT, PendingBackgroundServerSearch::Keyword {
                            query,
                            deadline,
                            mut results,
                            mut page_count,
                            cancel,
                            result_sink,
                            response,
                        }) => {
                            let page = match decode_search_result_page(&packet.payload) {
                                Ok(page) => page,
                                Err(error) => {
                                    warn!(
                                        "ignoring malformed ED2K OP_SEARCHRESULT from {} for query={query:?}; preserving request until its original deadline: {error}",
                                        session.endpoint
                                    );
                                    pending_background_search =
                                        Some(PendingBackgroundServerSearch::Keyword {
                                            query,
                                            deadline,
                                            results,
                                            page_count,
                                            cancel,
                                            result_sink,
                                            response,
                                        });
                                    continue;
                                }
                            };
                            session.note_keyword_page();
                            // A ready packet and cancellation can win the same
                            // select. Consume this page without asking for another.
                            if cancel.is_cancelled() || response.is_closed() {
                                continue;
                            }
                            log_search_result_page(session.endpoint, &page.files);
                            let delivery = super::background::emit_keyword_observations(
                                result_sink.as_ref(), server.base_endpoint(), &page.files,
                            );
                            page_count += 1;
                            if cancel.is_cancelled() || response.is_closed() {
                                continue;
                            }
                            let request_more = page.should_request_more(page_count);
                            results.extend(page.files);
                            if request_more {
                                pending_background_search = Some(PendingBackgroundServerSearch::Keyword {
                                    query,
                                    deadline,
                                    results,
                                    page_count,
                                    cancel,
                                    result_sink,
                                    response,
                                });
                                pending_more = delivery;
                                if pending_more.is_none() {
                                    request_next_keyword_page(&mut session, &mut pending_background_search).await?;
                                }
                                continue;
                            }
                            // Core drains the sink after the terminal response.
                            // The worker keeps the lane until every row is sent.
                            drop(delivery);
                            session.set_phase(
                                ServerSessionPhase::Completed,
                                format!(
                                    "completed background keyword search query={query:?} pages={page_count} results={}",
                                    results.len()
                                ),
                            );
                            debug!(
                                "completed ED2K background keyword search endpoint={} trace_id={} result_count={} pages={}",
                                session.endpoint,
                                session.trace_id,
                                results.len(),
                                page_count
                            );
                            // The limit is only partial when the last permitted
                            // page actually advertises more results.
                            let outcome = if page.more_results_available {
                                Ed2kBackgroundKeywordSearchOutcome::PageLimitReached(results)
                            } else {
                                Ed2kBackgroundKeywordSearchOutcome::Replied(results)
                            };
                            let _ = response.send(Ok(outcome));
                            continue;
                        }
                        (OP_FOUNDSOURCES | OP_FOUNDSOURCES_OBFU, PendingBackgroundServerSearch::Source {
                            file_hash,
                            deadline,
                            response,
                        }) => {
                            let response_hash = packet
                                .payload
                                .get(..16)
                                .map(|bytes| Ed2kHash(bytes.try_into().unwrap()));
                            if let Some(response_hash) = response_hash
                                && response_hash != file_hash
                            {
                                warn!(
                                    "ignoring unmatched ED2K source response from {} expected_hash={} response_hash={} payload_len={}",
                                    session.endpoint,
                                    file_hash,
                                    response_hash,
                                    packet.payload.len()
                                );
                                pending_background_search =
                                    Some(PendingBackgroundServerSearch::Source {
                                        file_hash,
                                        deadline,
                                        response,
                                    });
                                continue;
                            }
                            let decoded = match decode_found_sources(
                                &packet.payload,
                                packet.opcode == OP_FOUNDSOURCES_OBFU,
                            ) {
                                Ok(decoded) => decoded,
                                Err(error) => {
                                    warn!(
                                        "ignoring malformed ED2K OP_FOUNDSOURCES from {} for file_hash={file_hash}; preserving request until its original deadline: {error}",
                                        session.endpoint
                                    );
                                    pending_background_search =
                                        Some(PendingBackgroundServerSearch::Source {
                                            file_hash,
                                            deadline,
                                            response,
                                        });
                                    continue;
                                }
                            };
                            if decoded.trailing_len > 0 {
                                debug!(
                                    "accepted ED2K source response from {} with stock-compatible trailing bytes file_hash={} trailing_len={}",
                                    session.endpoint,
                                    file_hash,
                                    decoded.trailing_len
                                );
                            }
                            let results = annotate_found_sources_server(
                                decoded.sources,
                                server.base_endpoint(),
                            );
                            if let Err(error) = validate_found_sources(&results, file_hash) {
                                warn!(
                                    "ignoring invalid ED2K OP_FOUNDSOURCES from {} for file_hash={file_hash}; preserving request until its original deadline: {error}",
                                    session.endpoint
                                );
                                pending_background_search =
                                    Some(PendingBackgroundServerSearch::Source {
                                        file_hash,
                                        deadline,
                                        response,
                                    });
                                continue;
                            }
                            session.set_phase(
                                ServerSessionPhase::Completed,
                                format!(
                                    "completed background source search file_hash={} sources={}",
                                    file_hash,
                                    results.len()
                                ),
                            );
                            debug!(
                                "completed ED2K background source search file_hash={} endpoint={} trace_id={} source_count={} obfuscated={}",
                                file_hash,
                                session.endpoint,
                                session.trace_id,
                                results.len(),
                                packet.opcode == OP_FOUNDSOURCES_OBFU
                            );
                            let _ = response.send(Ok(results));
                            continue;
                        }
                        (OP_FOUNDSOURCES | OP_FOUNDSOURCES_OBFU, PendingBackgroundServerSearch::SourceBatch {
                            mut pending_hashes,
                            deadline,
                            progress,
                            response,
                        }) => {
                            let Some(response_hash) = packet
                                .payload
                                .get(..16)
                                .map(|bytes| Ed2kHash(bytes.try_into().unwrap()))
                            else {
                                warn!(
                                    "ignoring malformed batched ED2K OP_FOUNDSOURCES from {} without a file hash; preserving batch until its original deadline",
                                    session.endpoint
                                );
                                pending_background_search =
                                    Some(PendingBackgroundServerSearch::SourceBatch {
                                        pending_hashes,
                                        deadline,
                                        progress,
                                        response,
                                    });
                                continue;
                            };
                            if !pending_hashes.contains(&response_hash) {
                                warn!(
                                    "ignoring unmatched ED2K batched source response from {} response_hash={} payload_len={}",
                                    session.endpoint,
                                    response_hash,
                                    packet.payload.len()
                                );
                                pending_background_search =
                                    Some(PendingBackgroundServerSearch::SourceBatch {
                                        pending_hashes,
                                        deadline,
                                        progress,
                                        response,
                                    });
                                continue;
                            }
                            let decoded = match decode_found_sources(
                                &packet.payload,
                                packet.opcode == OP_FOUNDSOURCES_OBFU,
                            ) {
                                Ok(decoded) => decoded,
                                Err(error) => {
                                    warn!(
                                        "ignoring malformed batched ED2K OP_FOUNDSOURCES from {} for file_hash={response_hash}; preserving accumulated results and deadline: {error}",
                                        session.endpoint
                                    );
                                    pending_background_search =
                                        Some(PendingBackgroundServerSearch::SourceBatch {
                                            pending_hashes,
                                            deadline,
                                            progress,
                                            response,
                                        });
                                    continue;
                                }
                            };
                            if decoded.trailing_len > 0 {
                                debug!(
                                    "accepted ED2K batched source response from {} with stock-compatible trailing bytes file_hash={} trailing_len={}",
                                    session.endpoint,
                                    response_hash,
                                    decoded.trailing_len
                                );
                            }
                            let results = annotate_found_sources_server(
                                decoded.sources,
                                server.base_endpoint(),
                            );
                            if let Err(error) = validate_found_sources(&results, response_hash) {
                                warn!(
                                    "ignoring invalid batched ED2K OP_FOUNDSOURCES from {} for file_hash={response_hash}; preserving accumulated results and deadline: {error}",
                                    session.endpoint
                                );
                                pending_background_search =
                                    Some(PendingBackgroundServerSearch::SourceBatch {
                                        pending_hashes,
                                        deadline,
                                        progress,
                                        response,
                                    });
                                continue;
                            }
                            pending_hashes.remove(&response_hash);
                            let _ = progress.try_send(SourceBatchProgress::Replied(
                                response_hash,
                                Ed2kServerSourceSearchResult {
                                    server_endpoint: server.base_endpoint(),
                                    trace_id: session.trace_id,
                                    transport_mode: session.transport_mode,
                                    response_opcode: packet.opcode,
                                    sources: results,
                                },
                            ));
                            if pending_hashes.is_empty() {
                                session.set_phase(
                                    ServerSessionPhase::Completed,
                                    "completed background source batch",
                                );
                                let _ = response.send(Ok(()));
                            } else {
                                pending_background_search = Some(PendingBackgroundServerSearch::SourceBatch {
                                    pending_hashes,
                                    deadline,
                                    progress,
                                    response,
                                });
                            }
                            continue;
                        }
                        (_, pending) => {
                            pending_background_search = Some(pending);
                        }
                    }
                }
                let handled = handle_server_packet(
                    &mut session,
                    packet,
                    context,
                    reachability_writer,
                    !abandoned_page && queued_background_search.is_none() && pending_background_search.is_none(),
                )
                .await;
                // WHY: activation or an exit observation can retire the route
                // inside login. Let the loop settle outstanding requests as a
                // local stop before attributing a failure to the server.
                if context.shutdown.load(std::sync::atomic::Ordering::Acquire)
                    || superseded(session.pending_login_deadline.is_some())
                {
                    continue;
                }
                handled?;
                // A login may have waited for selection or been revoked by VPN Guard.
                // Drop the matching lease on every exit, including task cancellation.
                if session.login_accepted && poll_lease.is_none() {
                    let Some(observed) = reachability_writer.tcp_recheck_observation(login_endpoint.bound_port()) else {
                        clear_server_connection_state(&context.state).await;
                        return Ok(ServerSessionExit::IntentionalShutdown);
                    };
                    let now = TokioInstant::now();
                    let after = context.callback_relogin_after.as_ref().map(|deadline| {
                        *deadline.get_or_init(|| now + RELOGIN_INTERVAL)
                    });
                    if session.endpoint.is_ipv4() {
                        session.firewall_recheck = Some(FirewallRecheck::selected(
                            login_endpoint.clone(), observed, session.server_flags, after, now,
                        ));
                    }
                    poll_lease = Some(PollSessionLease::admit(
                        &context.poll_sessions, session.trace_id, server.base_endpoint(), server.entry.base_endpoint_text(),
                    ));
                }
            }
            udp_packet = async {
                if let Some(socket) = server_udp_socket.socket() {
                    let temporary_key = status_probe
                        .and_then(|probe| probe.fallback_at.map(|_| probe.challenge));
                    read_server_udp_packet_with_key(socket, &live_server, temporary_key).await
                } else {
                    std::future::pending::<Result<Option<ServerUdpPacket>>>().await
                }
            } => {
                match udp_packet {
                    Ok(Some(packet)) => {
                        // The receive future may have started before the address changed.
                        if context.public_ip.public_ip_cursor() != udp_address {
                            continue;
                        }
                        // A server IP may host several instances. Only this connection's
                        // outstanding status endpoint can update its offer limits.
                        let Some(probe) = status_probe.filter(|probe| {
                            packet.opcode == super::OP_GLOBSERVSTATRES
                                && probe.endpoint == packet.evidence.peer()
                                && packet.payload.starts_with(&probe.challenge.to_le_bytes())
                        }) else {
                            continue;
                        };
                        let status_ping_ms = u32::try_from(probe.sent_at.elapsed().as_millis()).unwrap_or(u32::MAX);
                        // A concurrent status reader must not separate the event
                        // from the live update. Recheck the grant after the wait.
                        let mut state = tokio::select! {
                            biased;
                            () = context.session_cancel.cancelled() => continue,
                            guard = context.state.write() => guard,
                        };
                        if superseded(false)
                            || !state.connected
                            || state.session_generation != session.trace_id
                            || state.endpoint != Some(live_server.base_endpoint())
                            || context.shutdown.load(std::sync::atomic::Ordering::Acquire)
                            || context.public_ip.public_ip_cursor() != probe.cursor
                            || probe.sent_at.elapsed() >= SERVER_UDP_STATUS_TICK
                            || probe.fallback_at.is_some_and(|at| TokioInstant::now() >= at)
                        {
                            continue;
                        }
                        let mut challenge = Some(probe.challenge);
                        handle_background_udp_packet(
                            &mut live_server,
                            &packet,
                            &mut state,
                            &mut challenge,
                            probe.cursor.address.map(|ip| u32::from_le_bytes(ip.octets())),
                            status_ping_ms,
                            context.server_list_events.as_ref(),
                        );
                        drop(state);
                        // Only a decoded status with the correct challenge consumes it.
                        if challenge.is_none() {
                            status_probe = None;
                            session.observe_live_offer_limits(
                                live_server.entry.soft_files, live_server.entry.hard_files,
                            ).await;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        server_udp_socket.disconnect();
                        warn!(
                            "closing ED2K server UDP helper after receive failure for {}: {error}",
                            server.base_endpoint()
                        );
                    }
                }
            }
            _ = async {
                if let Some(deadline) = status_probe.and_then(|probe| probe.fallback_at) {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if status_probe.is_some_and(|probe| probe.fallback_at.is_some()) => {
                status_probe = None;
                let Ok(socket) = server_udp_socket.get_or_bind().await else {
                    continue;
                };
                if context.public_ip.public_ip_cursor() != udp_address
                    || superseded(false)
                    || context.shutdown.load(std::sync::atomic::Ordering::Acquire)
                {
                    continue;
                }
                // Stock gives the exploratory crypt-ping twenty seconds. A
                // silent server then receives an ordinary framed status ping;
                // the failed probe is not counted as a server failure.
                let mut plaintext_server = live_server.clone();
                plaintext_server.entry.udp_key = 0;
                match send_server_udp_status_request(socket, &plaintext_server).await {
                    Ok(challenge) => {
                        status_probe = Some(ServerStatusProbe {
                            endpoint: server_udp_endpoint(&plaintext_server),
                            challenge,
                            sent_at: TokioInstant::now(),
                            cursor: udp_address,
                            fallback_at: None,
                        });
                    }
                    Err(error) => warn!(
                        "failed to send plaintext ED2K server UDP status fallback to {}: {error}",
                        live_server.base_endpoint()
                    ),
                }
            }
            _ = async {
                if let Some(deadline) = keepalive_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if session.login_accepted && keepalive_deadline.is_some() => {
                // Stock ServerSocket records both sends and receives. The
                // keepalive is an empty offer and leaves the catalog cursor alone.
                session.send_packet(OP_OFFERFILES, &0u32.to_le_bytes()).await?;
                debug!("sent ED2K server keepalive to {}", server.base_endpoint());
            }
            _ = status_tick.tick(), if session.login_accepted => {
                if let Ok(socket) = server_udp_socket.get_or_bind().await
                    && context.public_ip.public_ip_cursor() == udp_address
                    && !superseded(false)
                    && !context.shutdown.load(std::sync::atomic::Ordering::Acquire)
                    && context.udp_poll_schedule.claim(
                        live_server.base_endpoint(),
                        TokioInstant::now(),
                        udp_public_ip,
                        live_server.udp_obfuscation_enabled,
                    ).is_ok()
                {
                    let crypt_discovery = udp_public_ip.is_some() && live_server.udp_obfuscation_enabled;
                    status_probe = None;
                    let request = async {
                        if crypt_discovery {
                            send_server_udp_crypt_status_request(socket, &live_server).await
                        } else {
                            send_server_udp_status_request(socket, &live_server).await
                        }
                    };
                    match request.await {
                        Ok(challenge) => {
                            let sent_at = TokioInstant::now();
                            status_probe = Some(ServerStatusProbe {
                                endpoint: if crypt_discovery {
                                    super::udp::server_udp_crypt_ping_endpoint(&live_server)
                                } else {
                                    server_udp_endpoint(&live_server)
                                },
                                challenge,
                                sent_at,
                                cursor: udp_address,
                                fallback_at: crypt_discovery
                                    .then(|| sent_at + SERVER_CRYPT_PING_FALLBACK_DELAY),
                            });
                        }
                        Err(error) => warn!(
                            "failed to send ED2K server UDP status request to {}: {error}",
                            server.base_endpoint()
                        ),
                    }
                }
            }
        }
    }
}

/// A completed delivery can win the same select as cancellation or expiry.
/// The previous reply is consumed. Only a successful write creates a new
/// outstanding page on this stream.
async fn request_next_keyword_page(
    session: &mut ServerSession,
    pending: &mut Option<PendingBackgroundServerSearch>,
) -> Result<()> {
    let Some(PendingBackgroundServerSearch::Keyword {
        query,
        page_count,
        deadline,
        cancel,
        response,
        ..
    }) = pending.as_ref()
    else {
        unreachable!("only a pending keyword search can request another page");
    };
    if cancel.is_cancelled() || response.is_closed() {
        pending.take();
        session.set_phase(
            ServerSessionPhase::Completed,
            "cancelled before requesting more results",
        );
        return Ok(());
    }
    if TokioInstant::now() >= *deadline {
        let reason = "ED2K background session search timed out before requesting more results";
        session.set_phase(ServerSessionPhase::TimedOut, reason);
        fail_pending_background_search(pending, &BackgroundSearchFailure::timed_out(reason));
        return Ok(());
    }
    session.set_phase(
        ServerSessionPhase::AwaitingMore,
        format!("received background search page {page_count} query={query:?}; requesting more"),
    );
    session
        .send_packet_with_ticket(OP_QUERY_MORE_RESULT, &[], Some((*deadline, cancel)))
        .await
}

pub(super) async fn clear_server_connection_state(state: &Arc<RwLock<Ed2kServerState>>) {
    state.write().await.retire_session();
}
