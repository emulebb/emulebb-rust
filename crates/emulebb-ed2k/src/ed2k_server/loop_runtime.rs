use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use anyhow::Error;
use tokio::{
    sync::{Mutex, Notify, RwLock, watch},
    task::{JoinError, JoinHandle},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::Ed2kRuntimeConfig;
use crate::ed2k_tcp::EMULE_CRYPT_REQUIRES;
use crate::reachability::{ReachabilityUpdate, RuntimeReachabilityWriter, ServerReachabilityLease};

use super::obfuscation::{ServerTransportMode, eligible_for_obfuscated_pass};
use super::server_description_poll::poll_server_descriptions;
use super::server_entry::{
    ConfiguredServerEntry, ResolvedServerEntry, TcpServerCandidates, resolve_tcp_server_candidates,
};
use super::server_events::Ed2kServerListEvent;
use super::types::{
    Ed2kServerConnectPlan, Ed2kServerState, ServerSessionActivation, ServerSessionActivator,
    ServerSessionContext,
};
use super::{
    Ed2kServerFailure, Ed2kServerLoopOptions, Ed2kServerSearchInbox, clear_server_connection_state,
    configured_server_entries, dump_ed2k_server_loop_meta, run_one_server_session,
    session_driver::ServerSessionExit,
};

const ESTABLISHED_SESSION_RECONNECT_DELAY: Duration = Duration::from_secs(3);
const PARALLEL_ATTEMPT_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub(super) const MAX_PARALLEL_LOGINS: usize = 2;

struct AbortOnDropTask<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T> AbortOnDropTask<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    async fn join(&mut self) -> Result<T, JoinError> {
        let result = self
            .handle
            .as_mut()
            .expect("owned task cannot be joined twice")
            .await;
        self.handle.take();
        result
    }
}

impl<T> Drop for AbortOnDropTask<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.as_ref() {
            handle.abort();
        }
    }
}

/// Runs the minimal oracle-shaped ED2K server session loop for the configured endpoints.
pub async fn run_ed2k_server_loop(options: Ed2kServerLoopOptions) {
    run_server_loop(options, super::session_driver::SERVER_UDP_STATUS_TICK).await;
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
async fn run_server_loop(options: Ed2kServerLoopOptions, udp_status_interval: Duration) {
    let Ed2kServerLoopOptions {
        bind_ip,
        nat,
        server_connect_plan,
        hello_identity,
        shared_catalog,
        state,
        mut search_inbox,
        kad_firewall,
        shutdown,
        server_control,
        public_ip,
        udp_poll_schedule,
        reachability_writer,
        server_list_events,
        callback_sessions,
    } = options;
    let server_enabled = server_control.enabled_flag();
    let reconnect_signal = server_control.wake_signal();
    let probes = Arc::clone(&search_inbox.probes);
    search_inbox.retire().await;
    let search_inbox = Arc::new(Mutex::new(search_inbox));
    let mut server_connect_plan = ServerPlanCursor::new(server_connect_plan);
    let initial_config = server_connect_plan.current.config();
    let (poll_sessions, selected_session) = watch::channel(None);
    let mut session_context_base = ServerSessionContext {
        bind_ip,
        egress_route: initial_config.egress_route.clone(),
        probes,
        nat,
        hello_identity: hello_identity.clone(),
        nickname: initial_config.server_nickname(),
        last_client_id: Arc::new(AtomicU32::new(hello_identity.client_id)),
        smart_id: Arc::default(),
        tcp_history: Arc::default(),
        probe_search_term: initial_config.probe_search_term.clone(),
        shared_catalog,
        state: Arc::clone(&state),
        kad_firewall,
        // eMule ServerKeepAliveTimeout: 0 disables the idle keepalive entirely
        // (ServerConnect.cpp:672-674). When enabled it is a minutes-scale value.
        keepalive_interval: initial_config.keepalive_interval(),
        // Server connect budget (eMule CONSERVTIMEOUT = SEC2MS(25), Opcodes.h:109).
        connect_timeout: Duration::from_secs(initial_config.server_connect_timeout_secs.max(1)),
        rotation_interval: (initial_config.session_rotation_secs > 0)
            .then(|| Duration::from_secs(initial_config.session_rotation_secs)),
        callback_relogin_after: None,
        reconnect_plan: Some(server_connect_plan.changes.clone()),
        shutdown: Arc::clone(&shutdown),
        session_cancel: CancellationToken::new(),
        public_ip,
        udp_poll_schedule,
        poll_sessions,
        udp_status_interval,
        activation: ServerSessionActivation::active(),
        server_list_events,
        add_servers_from_server: initial_config.add_servers_from_server,
        offer_files_capability_enabled: initial_config.offer_files_capability_enabled,
        callback_sessions,
    };

    let description_cancel = CancellationToken::new();
    let mut description_task = AbortOnDropTask::new(tokio::spawn(poll_server_descriptions(
        bind_ip,
        server_connect_plan.changes.clone(),
        selected_session,
        session_context_base.public_ip.clone(),
        Arc::clone(&session_context_base.udp_poll_schedule),
        Arc::clone(&shutdown),
        Arc::clone(&server_enabled),
        session_context_base.server_list_events.clone(),
        description_cancel.clone(),
    )));

    let mut retry_listener: Option<(Ed2kServerConnectPlan, String)> = None;
    'server_loop: while !shutdown.load(Ordering::Relaxed) {
        if !server_enabled.load(Ordering::SeqCst) {
            clear_server_connection_state(&state).await;
            server_control.acknowledge_disabled();
            tokio::select! {
                () = reconnect_signal.notified() => {},
                changed = server_connect_plan.changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                },
                () = wait_for_shutdown(&shutdown) => break,
            }
            continue;
        }

        let plan = server_connect_plan.accept().clone();
        let session_context = session_context_for_config(&session_context_base, plan.config());
        let failed_attempt_reconnect_delay =
            Duration::from_secs(plan.config().reconnect_interval_secs.max(1));
        let mut configured_servers = match configured_server_entries(plan.config()) {
            Ok(entries) => entries,
            Err(error) => {
                warn!("invalid live ED2K server connection plan: {error}");
                match wait_for_loop_control(
                    failed_attempt_reconnect_delay,
                    &mut server_connect_plan,
                    &reconnect_signal,
                    &shutdown,
                )
                .await
                {
                    ServerLoopControl::Shutdown => break,
                    ServerLoopControl::DelayElapsed
                    | ServerLoopControl::PlanChanged
                    | ServerLoopControl::ReconnectRequested => continue,
                }
            }
        };
        session_context.tcp_history.apply(&mut configured_servers);
        let mut attempted_any = false;
        // A legacy refresh gets one same-directory attempt. Resolve it afresh
        // under the live plan, including its binding and transport policy.
        let retry = retry_listener.take().filter(|(owner, key)| {
            owner.same_request(&plan)
                && plan.config().reconnect_enabled
                && plan_allows_endpoint(&plan, &configured_servers, key)
        });
        let target_endpoint = plan
            .mode()
            .directed_endpoint()
            .or_else(|| retry.as_ref().map(|(_, key)| key.as_str()));
        let selected_servers = selected_configured_servers(
            &configured_servers,
            target_endpoint,
            plan.mode().is_automatic() && plan.config().auto_connect_static_only,
        );
        let max_attempts =
            max_simultaneous_server_attempts(plan.config().safe_server_connect, target_endpoint);
        if target_endpoint.is_none()
            && !selected_servers.is_empty()
            && (session_context.hello_identity.connect_options != 0
                || (selected_servers.len() > 1
                    && (max_attempts > 1 || session_context.smart_id.prefers_high_id())))
        {
            let config = plan.config();
            // Only the winner draws commands. Retire the shared lanes once
            // per cycle, after every losing attempt has stopped.
            search_inbox.lock().await.reopen();
            let outcome = run_parallel_server_cycle(
                selected_servers,
                &session_context,
                &search_inbox,
                &mut server_connect_plan,
                &reconnect_signal,
                &reachability_writer,
                |configured| async move {
                    let result = resolve_tcp_server_candidates(&configured, bind_ip, config).await;
                    (configured, result)
                },
            )
            .await;
            search_inbox.lock().await.retire().await;
            let reconnect = match &outcome {
                ParallelServerCycleOutcome::Shutdown => break,
                ParallelServerCycleOutcome::PlanChanged => continue,
                ParallelServerCycleOutcome::Exhausted
                | ParallelServerCycleOutcome::SessionEnded => false,
                ParallelServerCycleOutcome::ReconnectRequested => true,
                ParallelServerCycleOutcome::CallbackPortChanged(key) => {
                    session_context_base.callback_relogin_after = Some(Arc::default());
                    retry_listener = Some((plan.clone(), key.clone()));
                    false
                }
            };
            let reconnect_enabled = server_connect_plan.current.config().reconnect_enabled;
            let control = if reconnect {
                if !server_enabled.load(Ordering::SeqCst) || !reconnect_enabled {
                    continue;
                }
                wait_for_loop_control(
                    ESTABLISHED_SESSION_RECONNECT_DELAY,
                    &mut server_connect_plan,
                    &reconnect_signal,
                    &shutdown,
                )
                .await
            } else if !reconnect_enabled
                || matches!(
                    outcome,
                    ParallelServerCycleOutcome::SessionEnded
                        | ParallelServerCycleOutcome::CallbackPortChanged(_)
                )
            {
                wait_for_reconnect(&mut server_connect_plan, &reconnect_signal, &shutdown).await
            } else {
                wait_for_loop_control(
                    failed_attempt_reconnect_delay,
                    &mut server_connect_plan,
                    &reconnect_signal,
                    &shutdown,
                )
                .await
            };
            if control == ServerLoopControl::Shutdown {
                break;
            }
            if control != ServerLoopControl::DelayElapsed {
                retry_listener = None;
            }
            continue;
        }
        let selected_server_count = selected_servers.len();
        for (server_index, configured_server) in selected_servers.into_iter().enumerate() {
            if shutdown.load(Ordering::Relaxed) {
                break 'server_loop;
            }
            attempted_any = true;
            let resolve_result = tokio::select! {
                result = resolve_tcp_server_candidates(&configured_server, bind_ip, plan.config()) => Some(result),
                changed = server_connect_plan.changes.changed() => {
                    if changed.is_err() {
                        break 'server_loop;
                    }
                    None
                },
                () = reconnect_signal.notified() => None,
                () = wait_for_shutdown(&shutdown) => break 'server_loop,
            };
            let Some(resolve_result) = resolve_result else {
                clear_server_connection_state(&state).await;
                continue 'server_loop;
            };
            let was_connected = match resolve_result {
                Ok(candidates) => {
                    let server = &candidates.primary;
                    search_inbox.lock().await.reopen();
                    let outcome = run_controlled_server_session(
                        &candidates,
                        &configured_server,
                        &session_context,
                        &search_inbox,
                        &mut server_connect_plan,
                        &reconnect_signal,
                        &reachability_writer,
                    )
                    .await;
                    search_inbox.lock().await.retire().await;
                    match outcome {
                        ControlledServerSessionOutcome::Finished {
                            result: Ok(ServerSessionExit::ContinueOrder),
                            was_connected,
                        } => was_connected,
                        ControlledServerSessionOutcome::Finished {
                            result: Ok(ServerSessionExit::CallbackPortChanged),
                            ..
                        } => {
                            session_context_base.callback_relogin_after = Some(Arc::default());
                            clear_server_connection_state(&state).await;
                            match wait_for_reconnect(
                                &mut server_connect_plan,
                                &reconnect_signal,
                                &shutdown,
                            )
                            .await
                            {
                                ServerLoopControl::DelayElapsed => {
                                    retry_listener = Some((
                                        plan.clone(),
                                        configured_server.base_endpoint_text(),
                                    ));
                                }
                                ServerLoopControl::Shutdown => break 'server_loop,
                                ServerLoopControl::PlanChanged
                                | ServerLoopControl::ReconnectRequested => {}
                            }
                            continue 'server_loop;
                        }
                        ControlledServerSessionOutcome::ReconnectRequested => {
                            clear_server_connection_state(&state).await;
                            if !server_enabled.load(Ordering::SeqCst) {
                                continue 'server_loop;
                            }
                            if server_connect_plan.current.config().reconnect_enabled
                                && !shutdown.load(Ordering::Relaxed)
                            {
                                let endpoint = server.base_endpoint().to_string();
                                dump_ed2k_server_loop_meta(
                                    &endpoint,
                                    "retry_delay",
                                    format!(
                                        "server loop retry delay reason=reconnect_signal delay_ms={}",
                                        ESTABLISHED_SESSION_RECONNECT_DELAY.as_millis()
                                    ),
                                );
                                match wait_for_loop_control(
                                    ESTABLISHED_SESSION_RECONNECT_DELAY,
                                    &mut server_connect_plan,
                                    &reconnect_signal,
                                    &shutdown,
                                )
                                .await
                                {
                                    ServerLoopControl::DelayElapsed => {
                                        dump_ed2k_server_loop_meta(
                                            &endpoint,
                                            "retry_delay_complete",
                                            "server loop retry delay completed reason=reconnect_signal",
                                        );
                                    }
                                    ServerLoopControl::PlanChanged
                                    | ServerLoopControl::ReconnectRequested => {
                                        dump_ed2k_server_loop_meta(
                                            &endpoint,
                                            "retry_delay_interrupted",
                                            "server loop retry delay interrupted reason=reconnect_signal",
                                        );
                                        info!(
                                            "ED2K server reconnect delay interrupted by explicit reconnect request"
                                        );
                                    }
                                    ServerLoopControl::Shutdown => break 'server_loop,
                                }
                            }
                            continue 'server_loop;
                        }
                        ControlledServerSessionOutcome::Finished {
                            result: Ok(ServerSessionExit::IntentionalShutdown),
                            ..
                        }
                        | ControlledServerSessionOutcome::Shutdown => break 'server_loop,
                        ControlledServerSessionOutcome::PlanChanged => {
                            clear_server_connection_state(&state).await;
                            continue 'server_loop;
                        }
                        ControlledServerSessionOutcome::Finished {
                            result: Err(error),
                            was_connected,
                        } => {
                            let failure =
                                Ed2kServerFailure::from_session_error(&error, was_connected);
                            clear_server_connection_state(&state).await;
                            let endpoint = server.base_endpoint().to_string();
                            dump_ed2k_server_loop_meta(
                                &endpoint,
                                "session_error",
                                format!("server session drop {failure}"),
                            );
                            report_server_failure(
                                &session_context,
                                configured_server.base_endpoint_text(),
                                failure,
                            );
                            warn!(
                                "ED2K server session ended for {} name={}: {error}",
                                server.base_endpoint(),
                                server.entry.display_name()
                            );
                            was_connected
                        }
                    }
                }
                Err(error) => {
                    let endpoint = configured_server.base_endpoint_text();
                    let failure = Ed2kServerFailure::dns(error.to_string());
                    dump_ed2k_server_loop_meta(
                        &endpoint,
                        "resolve_error",
                        format!("server session drop {failure}"),
                    );
                    report_server_failure(&session_context, endpoint, failure);
                    warn!(
                        "failed to resolve ED2K server endpoint {} name={}: {error}",
                        configured_server.base_endpoint_text(),
                        configured_server.display_name()
                    );
                    false
                }
            };

            // A failed login may try the next candidate. Once login succeeded,
            // moving to any other candidate would itself be a reconnect.
            if !server_connect_plan.current.config().reconnect_enabled {
                if was_connected {
                    break;
                }
                continue;
            }
            if !shutdown.load(Ordering::Relaxed)
                && (server_index + 1 == selected_server_count || was_connected)
            {
                let (retry_delay, retry_reason) =
                    session_end_retry_delay(was_connected, failed_attempt_reconnect_delay);
                let endpoint = configured_server.base_endpoint_text();
                dump_ed2k_server_loop_meta(
                    &endpoint,
                    "retry_delay",
                    format!(
                        "server loop retry delay reason={} delay_ms={}",
                        retry_reason,
                        retry_delay.as_millis()
                    ),
                );
                let control = if was_connected {
                    wait_for_reconnect(&mut server_connect_plan, &reconnect_signal, &shutdown).await
                } else {
                    wait_for_loop_control(
                        retry_delay,
                        &mut server_connect_plan,
                        &reconnect_signal,
                        &shutdown,
                    )
                    .await
                };
                match control {
                    ServerLoopControl::DelayElapsed => {
                        dump_ed2k_server_loop_meta(
                            &endpoint,
                            "retry_delay_complete",
                            format!("server loop retry delay completed reason={retry_reason}"),
                        );
                        if was_connected && server_connect_plan.current != plan {
                            continue 'server_loop;
                        }
                    }
                    ServerLoopControl::PlanChanged | ServerLoopControl::ReconnectRequested => {
                        dump_ed2k_server_loop_meta(
                            &endpoint,
                            "retry_delay_interrupted",
                            "server loop retry delay interrupted reason=reconnect_signal",
                        );
                        info!(
                            "ED2K server reconnect delay interrupted by explicit reconnect request"
                        );
                        continue 'server_loop;
                    }
                    ServerLoopControl::Shutdown => break 'server_loop,
                }
            }
        }
        if !server_connect_plan.current.config().reconnect_enabled {
            if wait_for_reconnect(&mut server_connect_plan, &reconnect_signal, &shutdown).await
                == ServerLoopControl::Shutdown
            {
                break;
            }
            continue;
        }

        if !attempted_any && !shutdown.load(Ordering::Relaxed) {
            dump_ed2k_server_loop_meta(
                "none",
                "retry_delay",
                format!(
                    "server loop retry delay reason=no_configured_server_selected delay_ms={}",
                    failed_attempt_reconnect_delay.as_millis()
                ),
            );
            match wait_for_loop_control(
                failed_attempt_reconnect_delay,
                &mut server_connect_plan,
                &reconnect_signal,
                &shutdown,
            )
            .await
            {
                ServerLoopControl::Shutdown => break,
                ServerLoopControl::PlanChanged | ServerLoopControl::ReconnectRequested => continue,
                ServerLoopControl::DelayElapsed => {}
            }
            dump_ed2k_server_loop_meta(
                "none",
                "retry_delay_complete",
                "server loop retry delay completed reason=no_configured_server_selected",
            );
        }
    }
    description_cancel.cancel();
    let _ = description_task.join().await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerLoopControl {
    DelayElapsed,
    PlanChanged,
    ReconnectRequested,
    Shutdown,
}

fn session_context_for_config(
    base: &ServerSessionContext,
    config: &Ed2kRuntimeConfig,
) -> ServerSessionContext {
    let mut context = base.clone();
    context.nickname = config.server_nickname();
    context
        .probe_search_term
        .clone_from(&config.probe_search_term);
    context.keepalive_interval = config.keepalive_interval();
    context.connect_timeout = Duration::from_secs(config.server_connect_timeout_secs.max(1));
    context.rotation_interval = (config.session_rotation_secs > 0)
        .then(|| Duration::from_secs(config.session_rotation_secs));
    context.add_servers_from_server = config.add_servers_from_server;
    context.offer_files_capability_enabled = config.offer_files_capability_enabled;
    context
}

async fn wait_for_shutdown(shutdown: &Arc<std::sync::atomic::AtomicBool>) {
    while !shutdown.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_loop_control(
    delay: Duration,
    server_connect_plan: &mut ServerPlanCursor,
    reconnect_signal: &Notify,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
) -> ServerLoopControl {
    tokio::select! {
        () = tokio::time::sleep(delay) => ServerLoopControl::DelayElapsed,
        changed = server_connect_plan.changes.changed() => {
            if changed.is_ok() {
                ServerLoopControl::PlanChanged
            } else {
                ServerLoopControl::Shutdown
            }
        }
        () = reconnect_signal.notified() => ServerLoopControl::ReconnectRequested,
        () = wait_for_shutdown(shutdown) => ServerLoopControl::Shutdown,
    }
}

// The TCP supervisor must remember which request it has acted on. Reading
// the newest watch value only after a disconnect could swallow a racing retry.
struct ServerPlanCursor {
    changes: watch::Receiver<Ed2kServerConnectPlan>,
    current: Ed2kServerConnectPlan,
}

impl ServerPlanCursor {
    fn new(mut changes: watch::Receiver<Ed2kServerConnectPlan>) -> Self {
        let current = changes.borrow_and_update().clone();
        Self { changes, current }
    }

    fn accept(&mut self) -> &Ed2kServerConnectPlan {
        self.current = self.changes.borrow_and_update().clone();
        &self.current
    }
}

// Only an operator request can bypass the established-session backoff. A
// directory refresh can change eligibility or policy without requesting a dial.
async fn wait_for_reconnect(
    plans: &mut ServerPlanCursor,
    reconnect_signal: &Notify,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
) -> ServerLoopControl {
    let delay = if plans.current.config().reconnect_enabled {
        ESTABLISHED_SESSION_RECONNECT_DELAY
    } else {
        info!(
            "ED2K automatic server reconnect disabled by settings; waiting for an explicit retry request"
        );
        Duration::ZERO
    };
    let cooldown = tokio::time::sleep(delay);
    tokio::pin!(cooldown);
    loop {
        let next = plans.changes.borrow_and_update().clone();
        if !next.same_request(&plans.current) {
            return ServerLoopControl::PlanChanged;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown) => return ServerLoopControl::Shutdown,
            () = reconnect_signal.notified() => return ServerLoopControl::ReconnectRequested,
            changed = plans.changes.changed() => {
                if changed.is_err() {
                    return ServerLoopControl::Shutdown;
                }
            }
            () = &mut cooldown, if next.config().reconnect_enabled => {
                plans.current = next;
                return ServerLoopControl::DelayElapsed;
            }
        }
    }
}

enum ControlledServerSessionOutcome {
    Finished {
        result: Result<ServerSessionExit, Error>,
        was_connected: bool,
    },
    PlanChanged,
    ReconnectRequested,
    Shutdown,
}

async fn run_controlled_server_session(
    candidates: &TcpServerCandidates,
    configured_server: &ConfiguredServerEntry,
    context: &ServerSessionContext,
    search_inbox: &Arc<Mutex<Ed2kServerSearchInbox>>,
    server_connect_plan: &mut ServerPlanCursor,
    reconnect_signal: &Notify,
    runtime_reachability: &RuntimeReachabilityWriter,
) -> ControlledServerSessionOutcome {
    let Some(mut reachability) = runtime_reachability.begin_server_session() else {
        return ControlledServerSessionOutcome::Shutdown;
    };
    if reachability.activate() == ReachabilityUpdate::RejectedStale {
        return ControlledServerSessionOutcome::Shutdown;
    }
    let reachability_writer = reachability.writer();
    let mut session_context = context.clone();
    let session_cancel = CancellationToken::new();
    session_context.session_cancel = session_cancel.clone();
    let session = run_one_server_session(
        candidates,
        &session_context,
        search_inbox,
        &reachability_writer,
        None,
    );
    tokio::pin!(session);
    // Accepted IDCHANGE assigns a new generation. Unlike the connected flag,
    // it survives a session retiring its state before the driver returns.
    let initial_generation = context.state.read().await.session_generation;
    loop {
        tokio::select! {
            result = &mut session => {
                reachability.retire();
                let was_connected = context.state.read().await.session_generation != initial_generation;
                return ControlledServerSessionOutcome::Finished { result, was_connected };
            }
            changed = server_connect_plan.changes.changed() => {
                if changed.is_err() {
                    reachability.retire();
                    session_cancel.cancel();
                    let _ = (&mut session).await;
                    return ControlledServerSessionOutcome::Shutdown;
                }
                let next_plan = server_connect_plan.accept();
                let connected = context.state.read().await.session_generation != initial_generation;
                if !connected || !plan_allows_configured_server(next_plan, configured_server) {
                    reachability.retire();
                    session_cancel.cancel();
                    let _ = (&mut session).await;
                    return ControlledServerSessionOutcome::PlanChanged;
                }
            }
            () = reconnect_signal.notified() => {
                reachability.retire();
                session_cancel.cancel();
                let _ = (&mut session).await;
                return ControlledServerSessionOutcome::ReconnectRequested;
            }
            () = wait_for_shutdown(&context.shutdown) => {
                reachability.retire();
                session_cancel.cancel();
                let _ = (&mut session).await;
                return ControlledServerSessionOutcome::Shutdown;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParallelServerCycleOutcome {
    Exhausted,
    SessionEnded,
    PlanChanged,
    CallbackPortChanged(String),
    ReconnectRequested,
    Shutdown,
}

struct ParallelServerAttempt {
    configured: ConfiguredServerEntry,
    server: ResolvedServerEntry,
    state: Arc<RwLock<Ed2kServerState>>,
    activation: ServerSessionActivator,
    cancel: CancellationToken,
    reachability: ServerReachabilityLease,
    task: AbortOnDropTask<Result<ServerSessionExit, Error>>,
}

impl ParallelServerAttempt {
    fn request_retirement(&mut self) {
        self.reachability.retire();
        self.activation.retire();
        self.cancel.cancel();
    }

    async fn join_retired(&mut self) {
        if let Err(error) = self.task.join().await
            && !error.is_cancelled()
        {
            warn!("ED2K parallel server task failed during retirement: {error}");
        }
    }
}

/// An unpinned sweep keeps one attempt with Safe Connect and up to two otherwise.
/// Each attempt gets private state so a losing socket cannot overwrite the
/// selected session. Smart ID may defer a LowID before choosing a winner.
async fn run_parallel_server_cycle<Fut>(
    configured_servers: Vec<ConfiguredServerEntry>,
    context: &ServerSessionContext,
    search_inbox: &Arc<Mutex<Ed2kServerSearchInbox>>,
    server_connect_plan: &mut ServerPlanCursor,
    reconnect_signal: &Notify,
    runtime_reachability: &RuntimeReachabilityWriter,
    resolve: impl Fn(ConfiguredServerEntry) -> Fut,
) -> ParallelServerCycleOutcome
where
    Fut: Future<Output = (ConfiguredServerEntry, anyhow::Result<TcpServerCandidates>)>,
{
    let public_state = &context.state;
    {
        let mut state = public_state.write().await;
        state.retire_session();
        state.connecting = true;
    }
    let max_attempts = max_simultaneous_server_attempts(
        server_connect_plan.current.config().safe_server_connect,
        None,
    );
    let connect_options = context.hello_identity.connect_options;
    let mut transport = if connect_options == 0 {
        ServerTransportMode::Plaintext
    } else {
        ServerTransportMode::Obfuscated
    };
    let mut pending: VecDeque<_> = configured_servers
        .iter()
        .filter(|server| {
            !transport.is_obfuscated() || eligible_for_obfuscated_pass(connect_options, server)
        })
        .cloned()
        .collect();
    let mut active = Vec::<ParallelServerAttempt>::new();
    let mut deferred_low_ids = VecDeque::new();
    let mut after_low_id_fallback = VecDeque::new();
    let mut allow_low_id_deferral = true;
    let mut resolving = std::pin::pin!(None);

    loop {
        if context.shutdown.load(Ordering::Relaxed) {
            resolving.set(None);
            return retire_parallel_cycle(
                &mut active,
                public_state,
                ParallelServerCycleOutcome::Shutdown,
            )
            .await;
        }

        match server_connect_plan.changes.has_changed() {
            Ok(true) => {
                resolving.set(None);
                return retire_parallel_cycle(
                    &mut active,
                    public_state,
                    ParallelServerCycleOutcome::PlanChanged,
                )
                .await;
            }
            Ok(false) => {}
            Err(_) => {
                resolving.set(None);
                return retire_parallel_cycle(
                    &mut active,
                    public_state,
                    ParallelServerCycleOutcome::Shutdown,
                )
                .await;
            }
        }

        let prefer_high_id = allow_low_id_deferral && context.smart_id.prefers_high_id();
        let mut candidate = None;
        for (index, attempt) in active.iter().enumerate() {
            let state = attempt.state.read().await;
            let Some(client_id) = state.client_id.filter(|_| state.connected) else {
                continue;
            };
            let low_id = super::is_low_id(client_id);
            if !prefer_high_id || !low_id {
                candidate = Some((index, low_id));
                break;
            }
            candidate.get_or_insert((index, low_id));
        }
        if let Some((winner_index, low_id)) = candidate {
            if low_id
                && prefer_high_id
                && (active.len() > 1 || !pending.is_empty() || resolving.is_some())
                && context.smart_id.defer_low_id()
            {
                let mut deferred = active.swap_remove(winner_index);
                if deferred_low_ids.is_empty() {
                    // Count sockets and DNS already in flight toward the
                    // alternative budget, including attempts that may fail.
                    let in_flight = active.len() + usize::from(resolving.is_some());
                    let limit = usize::from(super::types::SMART_ID_MAX_ALTERNATIVES)
                        .saturating_sub(in_flight);
                    if pending.len() > limit {
                        after_low_id_fallback = pending.split_off(limit);
                    }
                }
                tracing::debug!(endpoint = %deferred.server.base_endpoint(), "Smart ID deferred a LowID assignment");
                deferred_low_ids.push_back(deferred.configured.clone());
                deferred.request_retirement();
                deferred.join_retired().await;
                continue;
            }
            // The losing DNS future owns no session state. Drop it before
            // retiring any sockets or activating the selected attempt.
            resolving.set(None);
            let winner = active.swap_remove(winner_index);
            retire_parallel_attempts(&mut active).await;
            return mirror_winning_server_session(
                winner,
                public_state,
                context,
                server_connect_plan,
                reconnect_signal,
            )
            .await;
        }

        let can_fall_back =
            transport.is_obfuscated() && connect_options & EMULE_CRYPT_REQUIRES == 0;
        let mut index = 0;
        while index < active.len() {
            if !active[index].task.is_finished() {
                index += 1;
                continue;
            }
            let attempt = active.swap_remove(index);
            let was_connected = attempt.state.read().await.connected;
            let mut attempt = attempt;
            match attempt.task.join().await {
                Ok(Ok(ServerSessionExit::IntentionalShutdown)) => {
                    return ParallelServerCycleOutcome::Shutdown;
                }
                // Only the activated winner can observe a callback change.
                Ok(Ok(
                    ServerSessionExit::ContinueOrder | ServerSessionExit::CallbackPortChanged,
                )) => {}
                // A failed probe is not a failed server while its clear
                // endpoint is still eligible in the next pass.
                Ok(Err(_)) if can_fall_back => {}
                Ok(Err(error)) => report_parallel_attempt_failure(
                    context,
                    &attempt.configured,
                    Some(&attempt.server),
                    Ed2kServerFailure::from_session_error(&error, was_connected),
                ),
                Err(error) if error.is_cancelled() => {}
                Err(error) => warn!("ED2K parallel server attempt task failed: {error}"),
            }
        }

        if resolving.is_none()
            && active.len() < max_attempts
            && let Some(configured) = pending.pop_front()
        {
            // DNS consumes one attempt slot, but does not block observation
            // of a socket that is already negotiating login.
            resolving.set(Some(resolve(configured)));
        }
        if active.is_empty() && pending.is_empty() && resolving.is_none() {
            if !deferred_low_ids.is_empty() {
                // Keep Safe Connect's socket limit even when all alternatives
                // fail. Retry the proven LowID routes before changing transport.
                pending.append(&mut deferred_low_ids);
                allow_low_id_deferral = false;
                continue;
            }
            if !after_low_id_fallback.is_empty() {
                // The proven routes failed on retry. Continue the ordinary
                // server sweep with the entries outside the Smart ID budget.
                pending.append(&mut after_low_id_fallback);
                continue;
            }
            // WHY: Stock finishes the entire encrypted pass, including pending
            // logins and DNS, before opening any plaintext connection.
            if can_fall_back {
                transport = ServerTransportMode::Plaintext;
                pending.extend(configured_servers.iter().cloned());
                dump_ed2k_server_loop_meta(
                    "none",
                    "automatic_transport_fallback",
                    "encrypted server pass exhausted; trying plaintext endpoints",
                );
                continue;
            }
            clear_server_connection_state(public_state).await;
            return ParallelServerCycleOutcome::Exhausted;
        }
        let (configured, result) = tokio::select! {
            biased;
            changed = server_connect_plan.changes.changed() => {
                resolving.set(None);
                let outcome = if changed.is_ok() {
                    ParallelServerCycleOutcome::PlanChanged
                } else {
                    ParallelServerCycleOutcome::Shutdown
                };
                return retire_parallel_cycle(&mut active, public_state, outcome).await;
            }
            () = reconnect_signal.notified() => {
                resolving.set(None);
                return retire_parallel_cycle(
                    &mut active,
                    public_state,
                    ParallelServerCycleOutcome::ReconnectRequested,
                ).await;
            }
            () = wait_for_shutdown(&context.shutdown) => {
                resolving.set(None);
                return retire_parallel_cycle(
                    &mut active,
                    public_state,
                    ParallelServerCycleOutcome::Shutdown,
                ).await;
            }
            () = tokio::time::sleep(PARALLEL_ATTEMPT_POLL_INTERVAL), if !active.is_empty() => {
                continue;
            }
            result = async {
                resolving.as_mut().as_pin_mut().expect("active DNS lookup").await
            }, if resolving.is_some() => result,
        };
        resolving.set(None);
        match result {
            Ok(candidates) => {
                let Some(reachability) = runtime_reachability.begin_server_session() else {
                    return retire_parallel_cycle(
                        &mut active,
                        public_state,
                        ParallelServerCycleOutcome::Shutdown,
                    )
                    .await;
                };
                let reachability_writer = reachability.writer();
                let attempt_state = Arc::new(RwLock::new(Ed2kServerState::default()));
                let mut attempt_context = context.clone();
                attempt_context.state = Arc::clone(&attempt_state);
                let (activation, activator) = ServerSessionActivation::pending();
                attempt_context.activation = activation;
                let cancel = CancellationToken::new();
                attempt_context.session_cancel = cancel.clone();
                let server = candidates.primary.clone();
                let attempt_inbox = Arc::clone(search_inbox);
                let task = AbortOnDropTask::new(tokio::spawn(async move {
                    run_one_server_session(
                        &candidates,
                        &attempt_context,
                        &attempt_inbox,
                        &reachability_writer,
                        Some(transport),
                    )
                    .await
                }));
                active.push(ParallelServerAttempt {
                    configured,
                    server,
                    state: attempt_state,
                    activation: activator,
                    cancel,
                    reachability,
                    task,
                });
            }
            Err(_) if can_fall_back => {}
            Err(error) => report_parallel_attempt_failure(
                context,
                &configured,
                None,
                Ed2kServerFailure::dns(error.to_string()),
            ),
        }
    }
}

async fn retire_parallel_attempts(attempts: &mut Vec<ParallelServerAttempt>) {
    for attempt in attempts.iter_mut() {
        attempt.request_retirement();
    }
    for attempt in attempts.iter_mut() {
        attempt.join_retired().await;
    }
    attempts.clear();
}

async fn retire_parallel_cycle(
    attempts: &mut Vec<ParallelServerAttempt>,
    public_state: &Arc<RwLock<Ed2kServerState>>,
    outcome: ParallelServerCycleOutcome,
) -> ParallelServerCycleOutcome {
    retire_parallel_attempts(attempts).await;
    clear_server_connection_state(public_state).await;
    outcome
}

fn max_simultaneous_server_attempts(
    safe_server_connect: bool,
    target_endpoint: Option<&str>,
) -> usize {
    if safe_server_connect || target_endpoint.is_some() {
        1
    } else {
        MAX_PARALLEL_LOGINS
    }
}

async fn mirror_winning_server_session(
    mut winner: ParallelServerAttempt,
    public_state: &Arc<RwLock<Ed2kServerState>>,
    context: &ServerSessionContext,
    server_connect_plan: &mut ServerPlanCursor,
    reconnect_signal: &Notify,
) -> ParallelServerCycleOutcome {
    *public_state.write().await = winner.state.read().await.clone();
    if winner.reachability.activate() == ReachabilityUpdate::RejectedStale {
        winner.activation.retire();
        winner.cancel.cancel();
        let _ = winner.task.join().await;
        clear_server_connection_state(public_state).await;
        return ParallelServerCycleOutcome::Shutdown;
    }
    winner.activation.activate();
    loop {
        *public_state.write().await = winner.state.read().await.clone();
        if winner.task.is_finished() {
            let outcome = match winner.task.join().await {
                Ok(Ok(ServerSessionExit::IntentionalShutdown)) => {
                    ParallelServerCycleOutcome::Shutdown
                }
                Ok(Ok(ServerSessionExit::CallbackPortChanged)) => {
                    ParallelServerCycleOutcome::CallbackPortChanged(
                        winner.configured.base_endpoint_text(),
                    )
                }
                Ok(Ok(ServerSessionExit::ContinueOrder)) => {
                    ParallelServerCycleOutcome::SessionEnded
                }
                Ok(Err(error)) => {
                    report_parallel_attempt_failure(
                        context,
                        &winner.configured,
                        Some(&winner.server),
                        Ed2kServerFailure::from_session_error(&error, true),
                    );
                    ParallelServerCycleOutcome::SessionEnded
                }
                Err(error) => {
                    warn!("ED2K parallel winning server task failed: {error}");
                    ParallelServerCycleOutcome::SessionEnded
                }
            };
            winner.reachability.retire();
            clear_server_connection_state(public_state).await;
            return outcome;
        }
        tokio::select! {
            () = tokio::time::sleep(PARALLEL_ATTEMPT_POLL_INTERVAL) => {}
            changed = server_connect_plan.changes.changed() => {
                if changed.is_err() {
                    winner.reachability.retire();
                    winner.activation.retire();
                    winner.cancel.cancel();
                    let _ = winner.task.join().await;
                    clear_server_connection_state(public_state).await;
                    return ParallelServerCycleOutcome::Shutdown;
                }
                let next_plan = server_connect_plan.accept();
                if !plan_allows_configured_server(next_plan, &winner.configured) {
                    winner.reachability.retire();
                    winner.activation.retire();
                    winner.cancel.cancel();
                    let _ = winner.task.join().await;
                    clear_server_connection_state(public_state).await;
                    return ParallelServerCycleOutcome::PlanChanged;
                }
            }
            () = reconnect_signal.notified() => {
                winner.reachability.retire();
                winner.activation.retire();
                winner.cancel.cancel();
                let _ = winner.task.join().await;
                clear_server_connection_state(public_state).await;
                return ParallelServerCycleOutcome::ReconnectRequested;
            }
            () = wait_for_shutdown(&context.shutdown) => {
                winner.reachability.retire();
                winner.activation.retire();
                winner.cancel.cancel();
                let _ = winner.task.join().await;
                clear_server_connection_state(public_state).await;
                return ParallelServerCycleOutcome::Shutdown;
            }
        }
    }
}

fn report_parallel_attempt_failure(
    context: &ServerSessionContext,
    configured: &ConfiguredServerEntry,
    server: Option<&ResolvedServerEntry>,
    failure: Ed2kServerFailure,
) {
    report_server_failure(context, configured.base_endpoint_text(), failure.clone());
    warn!(
        "ED2K parallel server attempt failed for {} resolved={}: {failure}",
        configured.base_endpoint_text(),
        server
            .map(|entry| entry.base_endpoint().to_string())
            .unwrap_or_else(|| "unresolved".to_string())
    );
}

fn report_server_failure(
    context: &ServerSessionContext,
    endpoint: String,
    failure: Ed2kServerFailure,
) {
    if let Some(sender) = context.server_list_events.as_ref() {
        let _ = sender.send(Ed2kServerListEvent::ConnectionFailed { endpoint, failure });
    }
}

fn selected_configured_servers(
    configured_servers: &[ConfiguredServerEntry],
    target_endpoint: Option<&str>,
    automatic_static_only: bool,
) -> Vec<ConfiguredServerEntry> {
    let Some(target_endpoint) = target_endpoint else {
        return configured_servers
            .iter()
            .filter(|entry| !automatic_static_only || entry.static_server)
            .cloned()
            .collect();
    };
    if let Some(target) = configured_servers.iter().find(|entry| {
        entry
            .base_endpoint_text()
            .eq_ignore_ascii_case(target_endpoint)
    }) {
        // WHY: an explicit REST/UI server selection is a pinned session. Falling
        // through to imported server.met rows makes parity/live runs silently
        // leave the selected server after a disconnect.
        return vec![target.clone()];
    }
    Vec::new()
}

fn plan_allows_configured_server(
    plan: &Ed2kServerConnectPlan,
    configured_server: &ConfiguredServerEntry,
) -> bool {
    let Ok(configured_servers) = configured_server_entries(plan.config()) else {
        return false;
    };
    plan_allows_endpoint(
        plan,
        &configured_servers,
        &configured_server.base_endpoint_text(),
    )
}

// The TCP supervisor and detached UDP task can observe a directory update
// in either order. Both must authorize the login against the same policy.
pub(super) fn plan_allows_endpoint(
    plan: &Ed2kServerConnectPlan,
    configured: &[ConfiguredServerEntry],
    endpoint: &str,
) -> bool {
    if plan
        .mode()
        .directed_endpoint()
        .is_some_and(|target| !target.eq_ignore_ascii_case(endpoint))
    {
        return false;
    }
    let static_only = plan.mode().is_automatic() && plan.config().auto_connect_static_only;
    configured.iter().any(|candidate| {
        (!static_only || candidate.static_server)
            && candidate
                .base_endpoint_text()
                .eq_ignore_ascii_case(endpoint)
    })
}

fn session_end_retry_delay(
    was_connected: bool,
    failed_attempt_delay: Duration,
) -> (Duration, &'static str) {
    if was_connected {
        (
            ESTABLISHED_SESSION_RECONNECT_DELAY,
            "established_session_drop",
        )
    } else {
        (failed_attempt_delay, "connect_or_session_end")
    }
}

#[cfg(test)]
mod tests {
    mod reconnect;
    mod retirement;

    use std::sync::atomic::AtomicBool;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        task::JoinHandle,
        time::timeout,
    };
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{
        NatManager,
        ed2k_server::{
            Ed2kBackgroundSearchInterrupted, Ed2kServerConnectMode, Ed2kServerControlHandle,
            Ed2kServerListEventReceiver, Ed2kServerSearchHandle, OP_IDCHANGE, OP_LOGINREQUEST,
            OP_SEARCHREQUEST, OP_SERVERIDENT, OP_SERVERLIST, OP_SERVERMESSAGE, OP_SERVERSTATUS,
            ServerUdpPollSchedule, ed2k_server_control_channel, ed2k_server_list_event_channel,
            encode_packet, new_ed2k_server_search_channel, search_keyword_via_background_session,
        },
        ed2k_tcp::{Ed2kHelloIdentity, ed2k_callback_session_channel, emule_connect_options},
        ed2k_transfer::IndexedSharedCatalog,
        kad_firewall::KadFirewallState,
        reachability::{
            ExternalReachability, ReachabilityRuntimeAuthority, ReachabilityRuntimeLease,
        },
    };

    struct TestServerLoop {
        plan: watch::Sender<Ed2kServerConnectPlan>,
        state: Arc<RwLock<Ed2kServerState>>,
        reachability: ExternalReachability,
        shutdown: Arc<AtomicBool>,
        server_control: Ed2kServerControlHandle,
        search: Ed2kServerSearchHandle,
        events: Ed2kServerListEventReceiver,
        reachability_lease: ReachabilityRuntimeLease,
        task: JoinHandle<()>,
    }

    fn test_config(endpoints: Vec<String>, safe_server_connect: bool) -> Ed2kRuntimeConfig {
        Ed2kRuntimeConfig {
            server_endpoints: endpoints,
            obfuscation_enabled: false,
            server_connect_timeout_secs: 2,
            reconnect_interval_secs: 60,
            safe_server_connect,
            server_keepalive_minutes: 0,
            ..Ed2kRuntimeConfig::default()
        }
    }

    fn spawn_test_server_loop(initial_plan: Ed2kServerConnectPlan) -> TestServerLoop {
        let connect_options = emule_connect_options(initial_plan.config().obfuscation_enabled);
        spawn_test_server_loop_with_connect_options(initial_plan, connect_options)
    }

    fn spawn_test_server_loop_with_connect_options(
        initial_plan: Ed2kServerConnectPlan,
        connect_options: u8,
    ) -> TestServerLoop {
        spawn_test_server_loop_with_status_interval(
            initial_plan,
            connect_options,
            super::super::session_driver::SERVER_UDP_STATUS_TICK,
            Arc::default(),
        )
    }

    fn spawn_test_server_loop_with_status_interval(
        initial_plan: Ed2kServerConnectPlan,
        connect_options: u8,
        udp_status_interval: Duration,
        udp_poll_schedule: Arc<ServerUdpPollSchedule>,
    ) -> TestServerLoop {
        let (plan, plan_rx) = watch::channel(initial_plan);
        let state = Arc::new(RwLock::new(Ed2kServerState::default()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (server_control, server_control_rx) = ed2k_server_control_channel(true);
        let (search, search_inbox) = new_ed2k_server_search_channel(1);
        let (callback_sessions, _callback_inbox) = ed2k_callback_session_channel();
        let (server_list_events, events) = ed2k_server_list_event_channel();
        let reachability_authority = ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let options = Ed2kServerLoopOptions {
            bind_ip: crate::test_bind_ip(),
            nat: Arc::new(NatManager::default()),
            server_connect_plan: plan_rx,
            hello_identity: Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0x11; 16],
                client_id: 0,
                tcp_port: 4662,
                udp_port: 4672,
                server_ip: 0,
                server_port: 0,
                connect_options,
                direct_udp_callback: false,
            },
            shared_catalog: Arc::new(RwLock::new(IndexedSharedCatalog::default())),
            state: Arc::clone(&state),
            search_inbox,
            kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
            shutdown: Arc::clone(&shutdown),
            server_control: server_control_rx,
            public_ip: reachability.clone(),
            udp_poll_schedule,
            reachability_writer: reachability_lease.writer(),
            server_list_events: Some(server_list_events),
            callback_sessions,
        };
        let task = tokio::spawn(run_server_loop(options, udp_status_interval));
        TestServerLoop {
            plan,
            state,
            reachability,
            shutdown,
            server_control,
            search,
            events,
            reachability_lease,
            task,
        }
    }

    async fn stop_test_server_loop(runtime: TestServerLoop) {
        runtime.shutdown.store(true, Ordering::SeqCst);
        runtime.server_control.wake_supervisor();
        timeout(Duration::from_secs(2), runtime.task)
            .await
            .expect("server loop should stop promptly")
            .expect("server loop task should not panic");
    }

    #[tokio::test]
    async fn retired_parallel_activation_wakes_pending_session() {
        let (activation, activator) = ServerSessionActivation::pending();
        let waiter = tokio::spawn(async move { activation.wait_until_active().await });

        activator.retire();

        assert!(
            !timeout(Duration::from_secs(1), waiter)
                .await
                .expect("retired activation waiter should complete")
                .unwrap()
        );
    }

    #[tokio::test]
    async fn disabling_server_lane_skips_reconnect_delay() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut stream = accept_login(listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(vec![endpoint.to_string()], true),
            Ed2kServerConnectMode::Manual,
        ));
        wait_for_connected_endpoint(&runtime.state, endpoint).await;

        timeout(
            Duration::from_secs(1),
            runtime.server_control.disable_and_wait(),
        )
        .await
        .expect("server lane should retire without reconnect delay")
        .unwrap();

        let state = runtime.state.read().await.clone();
        assert!(!state.connecting);
        assert!(!state.connected);
        assert_eq!(state.endpoint, None);
        stop_test_server_loop(runtime).await;
        timeout(Duration::from_secs(2), server)
            .await
            .expect("test server should observe disabled session closure")
            .unwrap();
    }

    #[tokio::test]
    async fn forced_outer_abort_aborts_parallel_session_tasks() {
        let first_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first_listener.local_addr().unwrap();
        let second_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second_endpoint = second_listener.local_addr().unwrap();
        let (accepted, mut accepted_rx) = tokio::sync::mpsc::channel(2);
        let mut servers = Vec::new();
        for listener in [first_listener, second_listener] {
            let accepted = accepted.clone();
            servers.push(tokio::spawn(async move {
                let stream = accept_login(listener).await;
                accepted.send(()).await.unwrap();
                drain_until_closed(stream).await;
            }));
        }
        drop(accepted);
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(
                vec![first_endpoint.to_string(), second_endpoint.to_string()],
                false,
            ),
            Ed2kServerConnectMode::Manual,
        ));
        for _ in 0..2 {
            timeout(Duration::from_secs(5), accepted_rx.recv())
                .await
                .expect("parallel attempts should both connect")
                .expect("parallel attempt signal should remain open");
        }

        runtime.task.abort();
        timeout(Duration::from_secs(1), runtime.task)
            .await
            .expect("outer server loop should abort")
            .expect_err("outer server loop should report cancellation");

        for server in servers {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("parallel server should observe descendant task closure")
                .unwrap();
        }
    }

    async fn accept_login(listener: TcpListener) -> TcpStream {
        accept_login_on(&listener).await
    }

    async fn accept_login_on(listener: &TcpListener) -> TcpStream {
        accept_login_with_port(listener).await.0
    }

    async fn accept_login_with_port(listener: &TcpListener) -> (TcpStream, u16) {
        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("server loop should connect")
            .expect("test server should accept connection");
        let mut header = [0u8; 6];
        timeout(Duration::from_secs(5), stream.read_exact(&mut header))
            .await
            .expect("server loop should send login")
            .expect("test server should read login header");
        assert_eq!(header[5], OP_LOGINREQUEST);
        let payload_len =
            usize::try_from(u32::from_le_bytes(header[1..5].try_into().unwrap())).unwrap() - 1;
        let mut payload = vec![0; payload_len];
        stream.read_exact(&mut payload).await.unwrap();
        (
            stream,
            u16::from_le_bytes(payload[20..22].try_into().unwrap()),
        )
    }

    #[tokio::test]
    async fn serial_login_refreshes_its_callback_port_only_after_admission() {
        verify_callback_port_refresh(false).await;
    }

    #[tokio::test]
    async fn parallel_winner_refreshes_its_callback_port_only_after_admission() {
        verify_callback_port_refresh(true).await;
    }

    #[tokio::test]
    async fn firewall_recheck_disabled_legacy_reconnect_keeps_the_established_socket() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut config = test_config(vec![endpoint.to_string()], true);
        config.reconnect_enabled = true;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Directed(endpoint.to_string()),
        ));
        let mut stream = accept_login_on(&listener).await;
        establish_login_with_id(&mut stream, 47).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        let generation = runtime.state.read().await.session_generation;
        config.reconnect_enabled = false;
        let disabled = runtime.plan.borrow().with_updated_config(config);
        runtime.plan.send_replace(disabled);
        send_server_status(&mut stream, 21, 42).await;
        wait_for_server_status(&runtime, 21, 42).await;
        runtime
            .reachability_lease
            .writer()
            .set_nat_mapped_ports(crate::reachability::NatPortGrant::new(41002, None), None);
        assert!(
            timeout(Duration::from_millis(120), stream.read_u8())
                .await
                .is_err()
        );
        send_server_status(&mut stream, 23, 46).await;
        wait_for_server_status(&runtime, 23, 46).await;
        assert_eq!(runtime.state.read().await.session_generation, generation);
        assert!(
            timeout(Duration::from_millis(120), listener.accept())
                .await
                .is_err()
        );
        stop_test_server_loop(runtime).await;
    }

    // Each path needs its own runtime. The virtual advances of one case
    // must not reduce the next case's real-clock connect budget.
    async fn verify_callback_port_refresh(parallel: bool) {
        use crate::reachability::NatPortGrant;

        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut config = test_config(vec![endpoint.to_string()], !parallel);
        config.reconnect_enabled = true;
        // Dial deadlines use the real monotonic clock. Keep that separate
        // budget above the virtual time advanced for the grant timer.
        config.server_connect_timeout_secs = 900;
        let mode = if parallel {
            // Trigger the parallel admission path without a second network peer.
            config.obfuscation_enabled = true;
            Ed2kServerConnectMode::Automatic
        } else {
            Ed2kServerConnectMode::Directed(endpoint.to_string())
        };
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(config, mode));
        let writer = runtime.reachability_lease.writer();
        if parallel {
            reject_encrypted_probe(&listener).await;
        }
        let (mut first, port) = accept_login_with_port(&listener).await;
        assert_eq!(port, 4662);
        writer.set_nat_mapped_ports(NatPortGrant::new(41001, None), None);
        // The mapping arrived after sending OP_LOGINREQUEST but before
        // OP_IDCHANGE. Never cancel a pending attempt on that evidence.
        assert!(
            timeout(Duration::from_millis(120), listener.accept())
                .await
                .is_err()
        );
        establish_login(&mut first).await;
        let (mut second, port) = accept_login_with_port(&listener).await;
        assert_eq!(port, 41001);
        // A slow replacement must not consume part of the cooldown.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::time::resume();
        establish_login(&mut second).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        let client_id = runtime.state.read().await.client_id;
        assert!(client_id.is_some());
        let check_listener = |state: &Ed2kServerState, expected| {
            assert!(state.connected);
            assert_eq!(state.client_id, client_id);
            assert_eq!(
                state.tcp_firewalled(),
                expected,
                "login proof crossed assignments"
            );
        };
        check_listener(&*runtime.state.read().await, Some(false));
        writer.set_nat_mapped_ports(
            NatPortGrant::new(
                41001,
                Some(tokio::time::Instant::now() + Duration::from_secs(600)),
            ),
            NatPortGrant::new(42002, None),
        );
        check_listener(&*runtime.state.read().await, Some(false));
        tokio::time::pause();
        writer.set_nat_mapped_ports(NatPortGrant::new(41002, None), None);
        check_listener(&*runtime.state.read().await, None);
        writer.set_nat_mapped_ports(NatPortGrant::new(41001, None), None);
        check_listener(&*runtime.state.read().await, None);
        writer.set_nat_mapped_ports(NatPortGrant::new(41002, None), None);
        tokio::time::advance(Duration::from_secs(585)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        assert!(
            timeout(Duration::from_millis(120), listener.accept())
                .await
                .is_err(),
            "slow login consumed the callback cooldown"
        );
        writer.set_nat_mapped_ports(NatPortGrant::new(41003, None), None);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(16)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        let (mut third, port) = accept_login_with_port(&listener).await;
        assert_eq!(port, 41003);
        establish_login(&mut third).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        check_listener(&*runtime.state.read().await, Some(false));
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn connected_udp_status_poll_preserves_cadence_when_runtime_is_replaced() {
        use super::super::tests::bind_status_poll_test_server;
        use super::super::{OP_EDONKEYPROT, OP_GLOBSERVSTATREQ};

        let (listener, udp) = bind_status_poll_test_server().await;
        let endpoint = listener.local_addr().unwrap();
        let plan = Ed2kServerConnectPlan::new(
            test_config(vec![endpoint.to_string()], true),
            Ed2kServerConnectMode::Manual,
        );
        let schedule = Arc::new(ServerUdpPollSchedule::default());
        let tick = Duration::from_millis(50);
        let start_runtime = || {
            spawn_test_server_loop_with_status_interval(
                plan.clone(),
                emule_connect_options(false),
                tick,
                Arc::clone(&schedule),
            )
        };

        let first = start_runtime();
        let mut stream = accept_login_on(&listener).await;
        establish_login(&mut stream).await;
        wait_for_connected_endpoint(&first.state, endpoint).await;
        let mut packet = [0u8; 64];
        let (len, _) = timeout(Duration::from_secs(1), udp.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, 6);
        assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
        stop_test_server_loop(first).await;

        let replacement = start_runtime();
        let mut stream = accept_login_on(&listener).await;
        establish_login(&mut stream).await;
        wait_for_connected_endpoint(&replacement.state, endpoint).await;
        assert!(
            timeout(tick * 5, udp.recv_from(&mut packet)).await.is_err(),
            "a replacement P2P runtime must honor the daemon's existing poll deadline"
        );
        stop_test_server_loop(replacement).await;
    }

    #[tokio::test]
    async fn connected_udp_status_poll_preserves_cadence_and_rejects_a_superseded_address_reply() {
        use std::net::Ipv4Addr;

        use super::super::tests::bind_status_poll_test_server;
        use super::super::{OP_EDONKEYPROT, OP_GLOBSERVSTATREQ, OP_GLOBSERVSTATRES};

        let (listener, udp) = bind_status_poll_test_server().await;
        let first = listener.local_addr().unwrap();
        let (other_listener, other_udp) = bind_status_poll_test_server().await;
        let second = other_listener.local_addr().unwrap();
        let tick = Duration::from_millis(50);
        let runtime = spawn_test_server_loop_with_status_interval(
            Ed2kServerConnectPlan::new(
                test_config(vec![first.to_string()], true),
                Ed2kServerConnectMode::Manual,
            ),
            emule_connect_options(false),
            tick,
            Arc::default(),
        );
        let mut stream = accept_login_on(&listener).await;
        establish_login(&mut stream).await;
        wait_for_connected_endpoint(&runtime.state, first).await;

        let mut packet = [0u8; 64];
        let (len, client) = timeout(Duration::from_secs(1), udp.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, 6);
        assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);

        let changed_ip = Ipv4Addr::new(198, 51, 100, 11);
        establish_login_with_id(&mut stream, u32::from_le_bytes(changed_ip.octets())).await;
        timeout(Duration::from_secs(1), async {
            while runtime.reachability.get() != Some(changed_ip) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut late = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
        late.extend_from_slice(&packet[2..6]);
        late.extend_from_slice(&9u32.to_le_bytes());
        late.extend_from_slice(&18u32.to_le_bytes());
        late.resize(42, 0);
        late[38..42].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        udp.send_to(&late, client).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), async {
                loop {
                    if runtime.state.read().await.server_udp_key.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_err()
        );
        assert_eq!(runtime.state.read().await.server_users, None);

        runtime.server_control.request_reconnect();
        let mut reconnected = accept_login_on(&listener).await;
        establish_login_with_id(&mut reconnected, u32::from_le_bytes(changed_ip.octets())).await;
        wait_for_connected_endpoint(&runtime.state, first).await;
        assert!(
            timeout(Duration::from_millis(150), udp.recv_from(&mut packet))
                .await
                .is_err()
        );

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            test_config(vec![second.to_string()], true),
            Ed2kServerConnectMode::Manual,
        ));
        let mut switched = accept_login_on(&other_listener).await;
        establish_login_with_id(&mut switched, u32::from_le_bytes(changed_ip.octets())).await;
        wait_for_connected_endpoint(&runtime.state, second).await;
        let (len, _) = timeout(Duration::from_secs(1), other_udp.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, 6);
        assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
        stop_test_server_loop(runtime).await;
    }

    async fn reject_encrypted_probe(listener: &TcpListener) {
        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let marker = timeout(Duration::from_secs(5), stream.read_u8())
            .await
            .unwrap()
            .unwrap();
        assert!(!matches!(
            marker,
            super::super::OP_EDONKEYPROT | super::super::OP_EMULEPROT | super::super::OP_PACKEDPROT
        ));
    }

    async fn establish_login(stream: &mut TcpStream) {
        establish_login_with_id(stream, u32::from_le_bytes([0x10, 0x20, 0x30, 0x40])).await;
    }

    async fn establish_login_with_id(stream: &mut TcpStream, client_id: u32) {
        stream
            .write_all(&encode_packet(OP_IDCHANGE, &client_id.to_le_bytes(), false).unwrap())
            .await
            .unwrap();
    }

    async fn seed_smart_id() -> (TestServerLoop, TcpStream) {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(vec![endpoint.to_string()], true),
            Ed2kServerConnectMode::Directed(endpoint.to_string()),
        ));
        let mut peer = accept_login(listener).await;
        establish_login(&mut peer).await;
        timeout(Duration::from_secs(2), async {
            while !runtime.reachability.is_known() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        (runtime, peer)
    }

    async fn expect_deferred_smart_id_login(listener: &TcpListener, assignments: &[u32]) {
        let mut peer = accept_login_on(listener).await;
        for &client_id in assignments {
            establish_login_with_id(&mut peer, client_id).await;
        }
        assert_deferred_without_publication(&mut peer).await;
    }

    async fn assert_deferred_without_publication(peer: &mut TcpStream) {
        let mut byte = [0];
        let read = timeout(Duration::from_secs(2), peer.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(&read, Ok(0))
                || read
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
            "deferred session must close before startup: {read:?}"
        );
    }

    #[tokio::test]
    async fn smart_id_accepts_the_first_cold_automatic_low_id_without_seeking_a_better_server() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = first.local_addr().unwrap();
        let config = test_config(
            vec![
                endpoint.to_string(),
                second.local_addr().unwrap().to_string(),
            ],
            true,
        );
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        let mut peer = accept_login(first).await;
        establish_login_with_id(&mut peer, 9).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        assert_eq!(runtime.state.read().await.client_id, Some(9));
        assert!(
            timeout(Duration::from_millis(100), second.accept())
                .await
                .is_err()
        );
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn smart_id_keeps_an_in_flight_automatic_high_id_candidate_after_deferring_low_id() {
        let (runtime, _seed) = seed_smart_id().await;
        let low = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let high = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = high.local_addr().unwrap();
        let config = test_config(
            vec![low.local_addr().unwrap().to_string(), endpoint.to_string()],
            false,
        );
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        // No replies until both servers received a login. A second dial
        // to the winning endpoint cannot satisfy this test.
        let (mut loser, mut winner) = tokio::join!(accept_login(low), accept_login(high));
        send_server_status(&mut loser, 11, 101).await;
        establish_login_with_id(&mut loser, 0).await;
        establish_login_with_id(&mut loser, 7).await;
        assert_deferred_without_publication(&mut loser).await;
        assert_ne!(runtime.state.read().await.client_id, Some(7));
        let id = u32::from_le_bytes([0x44, 0x33, 0x22, 0x11]);
        establish_login_with_id(&mut winner, id).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        assert_eq!(runtime.state.read().await.client_id, Some(id));
        assert_eq!(runtime.state.read().await.server_users, None);
        assert_eq!(runtime.state.read().await.server_files, None);
        assert_eq!(runtime.reachability.octets(), id.to_le_bytes());
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn smart_id_tries_two_alternatives_with_and_without_safe_connect() {
        for (safe_connect, first_assignments) in [
            (true, [1].as_slice()),
            (false, [1].as_slice()),
            (true, [0, 1].as_slice()),
            (false, [0, 1].as_slice()),
        ] {
            // A zero assignment on the first socket leaves it pending and
            // does not spend either of the two nonzero LowID deferrals.
            let (runtime, _seed) = seed_smart_id().await;
            let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let third = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let fourth = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let third_endpoint = third.local_addr().unwrap();
            let endpoints = [&first, &second, &third, &fourth]
                .map(|listener| listener.local_addr().unwrap().to_string());
            runtime.plan.send_replace(Ed2kServerConnectPlan::new(
                test_config(endpoints.to_vec(), safe_connect),
                Ed2kServerConnectMode::Automatic,
            ));
            expect_deferred_smart_id_login(&first, first_assignments).await;
            expect_deferred_smart_id_login(&second, &[2]).await;
            let mut winner = accept_login_on(&third).await;
            establish_login_with_id(&mut winner, 3).await;
            wait_for_connected_endpoint(&runtime.state, third_endpoint).await;
            assert_eq!(runtime.state.read().await.client_id, Some(3));
            stop_test_server_loop(runtime).await;
        }
    }

    #[tokio::test]
    async fn smart_id_retries_a_deferred_low_id_when_no_alternative_logs_in() {
        let (runtime, _seed) = seed_smart_id().await;
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let third = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let outside_budget = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first.local_addr().unwrap();
        let config = Ed2kRuntimeConfig {
            reconnect_enabled: false,
            ..test_config(
                [&first, &second, &third, &outside_budget]
                    .map(|listener| listener.local_addr().unwrap().to_string())
                    .to_vec(),
                true,
            )
        };
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        expect_deferred_smart_id_login(&first, &[1]).await;
        drop(accept_login(second).await);
        drop(accept_login(third).await);
        let mut fallback = accept_login_on(&first).await;
        establish_login_with_id(&mut fallback, 7).await;
        wait_for_connected_endpoint(&runtime.state, first_endpoint).await;
        assert_eq!(runtime.state.read().await.client_id, Some(7));
        assert!(
            timeout(Duration::from_millis(100), outside_budget.accept())
                .await
                .is_err()
        );
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn smart_id_selects_a_high_id_alternative_then_honors_a_directed_low_id() {
        let (runtime, _seed) = seed_smart_id().await;
        let low = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let high = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let low_endpoint = low.local_addr().unwrap();
        let high_endpoint = high.local_addr().unwrap();
        let config = test_config(
            vec![low_endpoint.to_string(), high_endpoint.to_string()],
            true,
        );
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Manual,
        ));
        expect_deferred_smart_id_login(&low, &[1]).await;
        let mut winner = accept_login(high).await;
        establish_login(&mut winner).await;
        wait_for_connected_endpoint(&runtime.state, high_endpoint).await;

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Directed(low_endpoint.to_string()),
        ));
        let mut directed = accept_login_on(&low).await;
        establish_login_with_id(&mut directed, 9).await;
        wait_for_connected_endpoint(&runtime.state, low_endpoint).await;
        assert_eq!(runtime.state.read().await.client_id, Some(9));
        stop_test_server_loop(runtime).await;
    }

    async fn read_client_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header).await.unwrap();
        let payload_len =
            u32::from_le_bytes(header[1..5].try_into().unwrap()).saturating_sub(1) as usize;
        let mut payload = vec![0; payload_len];
        stream.read_exact(&mut payload).await.unwrap();
        (header[5], payload)
    }

    async fn drain_until_closed(mut stream: TcpStream) {
        let mut buffer = [0; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    async fn wait_for_connected_endpoint(
        state: &Arc<RwLock<Ed2kServerState>>,
        endpoint: std::net::SocketAddr,
    ) {
        timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = state.read().await.clone();
                if snapshot.connected && snapshot.endpoint == Some(endpoint) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server loop should establish the selected endpoint");
    }

    async fn wait_for_connection_failures(
        events: &mut Ed2kServerListEventReceiver,
        expected: usize,
    ) {
        timeout(Duration::from_secs(5), async {
            let mut failures = 0;
            while failures < expected {
                if matches!(
                    events.recv().await,
                    Some(Ed2kServerListEvent::ConnectionFailed { .. })
                ) {
                    failures += 1;
                }
            }
        })
        .await
        .expect("server loop should report all failed attempts");
    }

    fn server(endpoint: &str) -> ConfiguredServerEntry {
        ConfiguredServerEntry::from_endpoint_text(endpoint).unwrap()
    }

    #[test]
    fn targeted_server_is_pinned_without_fallbacks() {
        let servers = vec![
            server("192.0.2.1:4661"),
            server("192.0.2.2:4661"),
            server("192.0.2.3:4661"),
        ];

        let selected = selected_configured_servers(&servers, Some("192.0.2.2:4661"), true);

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].base_endpoint_text(), "192.0.2.2:4661");
    }

    #[test]
    fn unknown_target_is_not_synthesized_back_into_the_live_directory() {
        let servers = vec![server("192.0.2.1:4661"), server("192.0.2.2:4661")];

        let selected = selected_configured_servers(&servers, Some("192.0.2.99:4661"), true);

        assert!(selected.is_empty());
    }

    #[test]
    fn invalid_unknown_target_has_no_fallbacks() {
        let servers = vec![server("192.0.2.1:4661"), server("192.0.2.2:4661")];

        let selected = selected_configured_servers(&servers, Some("not-a-server"), true);

        assert!(selected.is_empty());
    }

    #[test]
    fn automatic_static_only_filters_without_reordering() {
        let mut dynamic = server("192.0.2.1:4661");
        dynamic.static_server = false;
        let static_server = server("192.0.2.2:4661");
        let mut dynamic_two = server("192.0.2.3:4661");
        dynamic_two.static_server = false;
        let servers = vec![dynamic, static_server, dynamic_two];

        let selected = selected_configured_servers(&servers, None, true);

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].base_endpoint_text(), "192.0.2.2:4661");
    }

    #[test]
    fn explicit_target_bypasses_automatic_static_only_filter() {
        let mut dynamic = server("192.0.2.1:4661");
        dynamic.static_server = false;

        let selected = selected_configured_servers(&[dynamic], Some("192.0.2.1:4661"), true);

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].base_endpoint_text(), "192.0.2.1:4661");
    }

    #[test]
    fn established_session_drop_uses_fast_reconnect_delay() {
        let failed_attempt_delay = Duration::from_secs(60);

        assert_eq!(
            session_end_retry_delay(true, failed_attempt_delay),
            (Duration::from_secs(3), "established_session_drop")
        );
        assert_eq!(
            session_end_retry_delay(false, failed_attempt_delay),
            (failed_attempt_delay, "connect_or_session_end")
        );
    }

    #[test]
    fn safe_connect_and_explicit_targets_limit_parallel_attempts() {
        assert_eq!(max_simultaneous_server_attempts(true, None), 1);
        assert_eq!(max_simultaneous_server_attempts(false, None), 2);
        assert_eq!(
            max_simultaneous_server_attempts(false, Some("192.0.2.2:4661")),
            1
        );
    }

    #[tokio::test]
    async fn encrypted_server_wins_before_plaintext_fallback_with_both_safe_connect_modes() {
        for safe_connect in [true, false] {
            let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let second_crypt = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let first_endpoint = first.local_addr().unwrap();
            let second_endpoint = second.local_addr().unwrap();
            let mut config = test_config(
                vec![first_endpoint.to_string(), second_endpoint.to_string()],
                safe_connect,
            );
            config.obfuscation_enabled = true;
            config.server_entries.push(crate::config::Ed2kServerEntry {
                host: second_endpoint.ip().to_string(),
                port: second_endpoint.port(),
                obfuscation_port_tcp: second_crypt.local_addr().unwrap().port(),
                ..Default::default()
            });
            let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
                config,
                Ed2kServerConnectMode::Automatic,
            ));
            reject_encrypted_probe(&first).await;
            let (mut stream, mut send_cipher, _, _) = timeout(
                Duration::from_secs(5),
                crate::ed2k_server::tests::accept_obfuscated_login(second_crypt),
            )
            .await
            .expect("the eligible server must receive an encrypted login");
            let mut assignment =
                encode_packet(OP_IDCHANGE, &[0x10, 0x20, 0x30, 0x40], false).unwrap();
            send_cipher.apply(&mut assignment);
            stream.write_all(&assignment).await.unwrap();
            wait_for_connected_endpoint(&runtime.state, second_endpoint).await;
            assert!(
                timeout(Duration::from_millis(150), first.accept())
                    .await
                    .is_err()
            );
            assert!(
                timeout(Duration::from_millis(150), second.accept())
                    .await
                    .is_err()
            );
            stop_test_server_loop(runtime).await;
        }
    }

    #[tokio::test]
    async fn directed_login_never_inherits_the_last_servers_verified_tcp_port() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let crypt = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let crypt_port = crypt.local_addr().unwrap().port();
        let mut config = test_config(vec![first_addr.to_string(), second_addr.to_string()], true);
        config.obfuscation_enabled = true;
        config.server_entries.push(crate::config::Ed2kServerEntry {
            host: first_addr.ip().to_string(),
            port: first_addr.port(),
            obfuscation_port_tcp: crypt_port,
            ..Default::default()
        });
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Directed(first_addr.to_string()),
        ));
        let (mut stream, mut send_cipher, _, _) = timeout(
            Duration::from_secs(5),
            crate::ed2k_server::tests::accept_obfuscated_login(crypt),
        )
        .await
        .unwrap();
        let mut assignment = encode_packet(OP_IDCHANGE, &[0x10, 0x20, 0x30, 0x40], false).unwrap();
        send_cipher.apply(&mut assignment);
        stream.write_all(&assignment).await.unwrap();
        wait_for_connected_endpoint(&runtime.state, first_addr).await;
        assert_eq!(
            runtime.state.read().await.server_obfuscation_port_tcp,
            Some(crypt_port)
        );

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Directed(second_addr.to_string()),
        ));
        reject_encrypted_probe(&second).await;
        let mut plain = accept_login_on(&second).await;
        establish_login(&mut plain).await;
        wait_for_connected_endpoint(&runtime.state, second_addr).await;
        assert_eq!(runtime.state.read().await.server_obfuscation_port_tcp, None);
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn selected_plaintext_id_change_supplies_the_next_encrypted_listener() {
        let base = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let alternate = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = base.local_addr().unwrap();
        let port = alternate.local_addr().unwrap().port();
        let mut config = test_config(vec![endpoint.to_string()], true);
        config.obfuscation_enabled = true;
        config.reconnect_enabled = false;
        let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Directed(endpoint.to_string()),
        ));
        let assignment = |advertised: u16| {
            let words = [
                0x4030_2010_u32,
                super::super::SERVER_TCP_FLAG_TCPOBFUSCATION,
                u32::from(endpoint.port()),
                0,
                u32::from(advertised),
                5555,
            ];
            let payload = words.map(u32::to_le_bytes).concat();
            encode_packet(OP_IDCHANGE, &payload, false).unwrap()
        };

        reject_encrypted_probe(&base).await;
        let mut plain = accept_login_on(&base).await;
        plain.write_all(&assignment(port)).await.unwrap();
        for event in [
            Ed2kServerListEvent::ConnectSucceeded {
                endpoint: endpoint.to_string(),
                obfuscation_tcp_port: None,
            },
            Ed2kServerListEvent::TcpListenerAdvertised {
                endpoint: endpoint.to_string(),
                port,
            },
        ] {
            assert_eq!(
                timeout(Duration::from_secs(2), runtime.events.recv())
                    .await
                    .unwrap(),
                Some(event)
            );
        }
        assert_eq!(runtime.state.read().await.endpoint, Some(endpoint));

        // No UDP feedback or plan refresh. History alone must select the
        // advertised port despite the failed probe on the ordinary port.
        runtime.server_control.request_reconnect();
        let (mut crypt, mut send_cipher, _, _) = timeout(
            Duration::from_secs(5),
            crate::ed2k_server::tests::accept_obfuscated_login(alternate),
        )
        .await
        .unwrap();
        let mut conflicting = assignment(endpoint.port());
        send_cipher.apply(&mut conflicting);
        crypt.write_all(&conflicting).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), runtime.events.recv())
                .await
                .unwrap(),
            Some(Ed2kServerListEvent::ConnectSucceeded {
                endpoint: endpoint.to_string(),
                obfuscation_tcp_port: Some(port),
            })
        );
        {
            let state = runtime.state.read().await;
            assert_eq!(state.endpoint, Some(endpoint));
            assert_eq!(state.server_obfuscation_port_tcp, Some(port));
        }
        assert!(runtime.events.try_recv().is_err());
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn speculative_ordinary_port_is_dialled_once_across_automatic_and_directed_sweeps() {
        for (safe, directed, udp_metadata) in [
            (true, false, true),
            (false, false, false),
            (false, true, true),
        ] {
            let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let mut config = test_config(vec![endpoint.to_string()], safe);
            config.obfuscation_enabled = true;
            if udp_metadata {
                config.server_entries.push(crate::config::Ed2kServerEntry {
                    host: endpoint.ip().to_string(),
                    port: endpoint.port(),
                    udp_flags: super::super::SERVER_UDP_FLAG_EXT_GETSOURCES2,
                    udp_key: 42,
                    udp_key_ip: 1,
                    obfuscation_port_udp: 4777,
                    ..Default::default()
                });
            }
            let mode = if directed {
                Ed2kServerConnectMode::Directed(endpoint.to_string())
            } else {
                Ed2kServerConnectMode::Automatic
            };
            let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(config, mode));
            reject_encrypted_probe(&listener).await;
            let mut first = accept_login_on(&listener).await;
            establish_login(&mut first).await;
            wait_for_connected_endpoint(&runtime.state, endpoint).await;
            runtime.server_control.request_reconnect();
            let mut second = accept_login_on(&listener).await;
            establish_login(&mut second).await;
            wait_for_connected_endpoint(&runtime.state, endpoint).await;
            stop_test_server_loop(runtime).await;
        }
    }

    #[tokio::test]
    async fn plaintext_pass_waits_for_pending_encrypted_login() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first.local_addr().unwrap();
        let mut config = test_config(
            vec![
                first_endpoint.to_string(),
                second.local_addr().unwrap().to_string(),
            ],
            false,
        );
        config.obfuscation_enabled = true;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        reject_encrypted_probe(&first).await;
        let (pending_login, _, _, _) = timeout(
            Duration::from_secs(5),
            crate::ed2k_server::tests::accept_obfuscated_login(second),
        )
        .await
        .unwrap();
        assert!(
            timeout(Duration::from_millis(150), first.accept())
                .await
                .is_err()
        );
        drop(pending_login);
        let mut stream = accept_login(first).await;
        establish_login(&mut stream).await;
        wait_for_connected_endpoint(&runtime.state, first_endpoint).await;
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn directed_connection_retains_same_server_plaintext_fallback() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first.local_addr().unwrap();
        let mut config = test_config(
            vec![
                first_endpoint.to_string(),
                second.local_addr().unwrap().to_string(),
            ],
            false,
        );
        config.obfuscation_enabled = true;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Directed(first_endpoint.to_string()),
        ));
        reject_encrypted_probe(&first).await;
        let mut stream = accept_login(first).await;
        establish_login(&mut stream).await;
        wait_for_connected_endpoint(&runtime.state, first_endpoint).await;
        assert!(
            timeout(Duration::from_millis(150), second.accept())
                .await
                .is_err()
        );
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn obfuscated_server_login_advertises_peer_preferences() {
        use crate::ed2k_server::{
            CT_SERVER_FLAGS,
            tag_codec::{DecodedTagValue, decode_tag_value},
        };
        use crate::ed2k_string::Ed2kStringEncoding;

        let preferred = emule_connect_options(true);
        for (options, expected) in [
            (preferred, 0x0719),
            (preferred | EMULE_CRYPT_REQUIRES, 0x0f19),
        ] {
            let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let mut config = test_config(vec![listener.local_addr().unwrap().to_string()], true);
            config.obfuscation_enabled = true;
            let runtime = spawn_test_server_loop_with_connect_options(
                Ed2kServerConnectPlan::new(config, Ed2kServerConnectMode::Automatic),
                options,
            );
            let (_stream, _, _, login) = timeout(
                Duration::from_secs(5),
                crate::ed2k_server::tests::accept_obfuscated_login(listener),
            )
            .await
            .expect("the endpoint-only server should receive the obfuscated login");
            stop_test_server_loop(runtime).await;

            // The six-byte header precedes the hash, client ID, TCP port and tag count.
            assert_eq!(login[5], OP_LOGINREQUEST);
            let count = u32::from_le_bytes(login[28..32].try_into().unwrap());
            let mut tags = &login[32..];
            let mut flags = Vec::new();
            for _ in 0..count {
                let (name, value, rest) =
                    decode_tag_value(tags, Ed2kStringEncoding::Legacy).unwrap();
                if name == Some(CT_SERVER_FLAGS) {
                    flags.push(value);
                }
                tags = rest;
            }
            assert!(tags.is_empty());
            assert_eq!(flags, [Some(DecodedTagValue::Unsigned(expected))]);
        }
    }

    #[tokio::test]
    async fn required_encryption_sweep_has_no_plaintext_pass() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let config = test_config(
            vec![
                first.local_addr().unwrap().to_string(),
                second.local_addr().unwrap().to_string(),
            ],
            true,
        );
        let runtime = spawn_test_server_loop_with_connect_options(
            Ed2kServerConnectPlan::new(config, Ed2kServerConnectMode::Automatic),
            emule_connect_options(true) | EMULE_CRYPT_REQUIRES,
        );
        reject_encrypted_probe(&first).await;
        reject_encrypted_probe(&second).await;
        timeout(Duration::from_secs(5), async {
            while runtime.state.read().await.connecting {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            timeout(Duration::from_millis(150), first.accept())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), second.accept())
                .await
                .is_err()
        );
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn live_plan_adds_server_without_restarting_the_loop() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut stream = accept_login(listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(Vec::new(), true),
            Ed2kServerConnectMode::Manual,
        ));

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            test_config(vec![endpoint.to_string()], true),
            Ed2kServerConnectMode::Manual,
        ));

        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        stop_test_server_loop(runtime).await;
        timeout(Duration::from_secs(2), server)
            .await
            .expect("test server should observe loop shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn reconnect_disabled_loop_accepts_later_directed_plan() {
        let initial_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let initial_endpoint = initial_listener.local_addr().unwrap();
        let replacement_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let replacement_endpoint = replacement_listener.local_addr().unwrap();
        let (close_initial, close_initial_rx) = oneshot::channel();
        let initial_server = tokio::spawn(async move {
            let mut stream = accept_login(initial_listener).await;
            establish_login(&mut stream).await;
            let _ = close_initial_rx.await;
            drop(stream);
        });
        let replacement_server = tokio::spawn(async move {
            let mut stream = accept_login(replacement_listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let mut initial_config = test_config(vec![initial_endpoint.to_string()], true);
        initial_config.reconnect_enabled = false;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            initial_config,
            Ed2kServerConnectMode::Manual,
        ));
        wait_for_connected_endpoint(&runtime.state, initial_endpoint).await;
        assert!(runtime.reachability.is_known());
        close_initial.send(()).unwrap();
        initial_server.await.unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = runtime.state.read().await.clone();
                if snapshot.endpoint.is_none() && !snapshot.connecting && !snapshot.connected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed session should return to idle state");
        assert_eq!(runtime.reachability.get(), None);

        let mut replacement_config = test_config(vec![replacement_endpoint.to_string()], true);
        replacement_config.reconnect_enabled = false;
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            replacement_config,
            Ed2kServerConnectMode::Directed(replacement_endpoint.to_string()),
        ));

        wait_for_connected_endpoint(&runtime.state, replacement_endpoint).await;
        assert!(runtime.reachability.is_known());
        stop_test_server_loop(runtime).await;
        timeout(Duration::from_secs(2), replacement_server)
            .await
            .expect("replacement server should observe loop shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn parallel_login_wins_while_another_hostname_is_still_resolving() {
        struct NotifyOnDrop(Arc<Notify>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        let bind_ip = crate::test_bind_ip();
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let lookup_started = Arc::new(Notify::new());
        let lookup_dropped = Arc::new(Notify::new());
        let server = tokio::spawn({
            let lookup_started = Arc::clone(&lookup_started);
            async move {
                let mut stream = accept_login(listener).await;
                lookup_started.notified().await;
                establish_login(&mut stream).await;
                drain_until_closed(stream).await;
            }
        });
        let config = test_config(
            vec![endpoint.to_string(), "delayed.example:4661".to_string()],
            false,
        );
        let candidates = configured_server_entries(&config).unwrap();
        let (_plan, plan_rx) = watch::channel(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Automatic,
        ));
        let state = Arc::new(RwLock::new(Ed2kServerState::default()));
        let (_search, inbox) = new_ed2k_server_search_channel(1);
        let inbox = Arc::new(Mutex::new(inbox));
        let (callback_sessions, _callbacks) = ed2k_callback_session_channel();
        let authority = ReachabilityRuntimeAuthority::new();
        let reachability = authority.begin_runtime();
        let context = ServerSessionContext {
            bind_ip,
            egress_route: config.egress_route.clone(),
            probes: Arc::default(),
            nat: Arc::new(NatManager::default()),
            hello_identity: Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0x11; 16],
                client_id: 0,
                tcp_port: 4662,
                udp_port: 4672,
                server_ip: 0,
                server_port: 0,
                connect_options: 0,
                direct_udp_callback: false,
            },
            nickname: config.server_nickname(),
            last_client_id: Arc::new(AtomicU32::new(0)),
            smart_id: Arc::default(),
            tcp_history: Arc::default(),
            probe_search_term: None,
            shared_catalog: Arc::new(RwLock::new(IndexedSharedCatalog::default())),
            state: Arc::clone(&state),
            kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
            keepalive_interval: None,
            connect_timeout: Duration::from_secs(2),
            rotation_interval: None,
            callback_relogin_after: None,
            reconnect_plan: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            session_cancel: CancellationToken::new(),
            public_ip: authority.reader(),
            udp_poll_schedule: Arc::default(),
            poll_sessions: tokio::sync::watch::Sender::new(None),
            udp_status_interval: super::super::session_driver::SERVER_UDP_STATUS_TICK,
            activation: ServerSessionActivation::active(),
            server_list_events: None,
            add_servers_from_server: false,
            offer_files_capability_enabled: false,
            callback_sessions,
        };
        let reconnect = Notify::new();
        let writer = reachability.writer();
        let mut plan_rx = ServerPlanCursor::new(plan_rx);
        let cycle = run_parallel_server_cycle(
            candidates,
            &context,
            &inbox,
            &mut plan_rx,
            &reconnect,
            &writer,
            |configured| {
                let config = &config;
                let lookup_started = Arc::clone(&lookup_started);
                let lookup_dropped = Arc::clone(&lookup_dropped);
                async move {
                    if configured.host == "delayed.example" {
                        let _cancel_witness = NotifyOnDrop(lookup_dropped);
                        lookup_started.notify_one();
                        std::future::pending::<()>().await;
                    }
                    let result = resolve_tcp_server_candidates(&configured, bind_ip, config).await;
                    (configured, result)
                }
            },
        );
        let observe = async {
            wait_for_connected_endpoint(&state, endpoint).await;
            timeout(Duration::from_secs(1), lookup_dropped.notified())
                .await
                .expect("losing DNS future should be dropped before activation");
            context.shutdown.store(true, Ordering::SeqCst);
        };
        let (outcome, ()) = tokio::join!(cycle, observe);
        assert_eq!(outcome, ParallelServerCycleOutcome::Shutdown);
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn parallel_attempt_publishes_only_selected_session_side_effects() {
        let losing_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let losing_endpoint = losing_listener.local_addr().unwrap();
        let winning_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let winning_endpoint = winning_listener.local_addr().unwrap();
        let (loser_sent, loser_sent_rx) = oneshot::channel();
        let losing_server = tokio::spawn(async move {
            let mut stream = accept_login(losing_listener).await;
            let mut server_list = vec![1, 192, 0, 2, 44];
            server_list.extend_from_slice(&4661u16.to_le_bytes());
            stream
                .write_all(&encode_packet(OP_SERVERLIST, &server_list, false).unwrap())
                .await
                .unwrap();
            send_pre_login_metadata(&mut stream, "Losing server", "0.0", "loser.example").await;
            send_server_status(&mut stream, 11, 101).await;
            let _ = loser_sent.send(());
            drain_until_closed(stream).await;
        });
        let winning_id = u32::from_le_bytes([0x44, 0x33, 0x22, 0x11]);
        let winning_server = tokio::spawn(async move {
            let mut stream = accept_login(winning_listener).await;
            loser_sent_rx.await.unwrap();
            send_server_status(&mut stream, 22, 202).await;
            send_pre_login_metadata(&mut stream, "Winning café", "1.0", "winner.example").await;
            send_server_status(&mut stream, 33, 303).await;
            stream
                .write_all(&encode_packet(OP_SERVERSTATUS, &[0; 7], false).unwrap())
                .await
                .unwrap();
            establish_login_with_id(&mut stream, winning_id).await;
            drain_until_closed(stream).await;
        });
        let mut config = test_config(
            vec![losing_endpoint.to_string(), winning_endpoint.to_string()],
            false,
        );
        config.add_servers_from_server = true;
        let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));

        wait_for_connected_endpoint(&runtime.state, winning_endpoint).await;
        assert_eq!(runtime.reachability.octets(), [0x44, 0x33, 0x22, 0x11]);
        assert_eq!(
            timeout(Duration::from_secs(2), runtime.events.recv())
                .await
                .expect("winning login should publish a server event"),
            Some(Ed2kServerListEvent::ConnectSucceeded {
                endpoint: winning_endpoint.to_string(),
                obfuscation_tcp_port: None,
            })
        );
        assert_eq!(
            timeout(Duration::from_secs(2), runtime.events.recv())
                .await
                .expect("winning pre-login identity should publish metadata"),
            Some(Ed2kServerListEvent::MetadataUpdated {
                endpoint: winning_endpoint.to_string(),
                udp_evidence: None,
                name: Some("Winning café".to_string()),
                description: None,
                dynamic_host: None,
                version: None,
                auxiliary_ports: Vec::new(),
            })
        );
        assert_eq!(
            timeout(Duration::from_secs(2), runtime.events.recv())
                .await
                .expect("winning pre-login banner should publish metadata"),
            Some(Ed2kServerListEvent::MetadataUpdated {
                endpoint: winning_endpoint.to_string(),
                udp_evidence: None,
                name: None,
                description: None,
                dynamic_host: Some("winner.example".to_string()),
                version: Some("1.0".to_string()),
                auxiliary_ports: Vec::new(),
            })
        );
        timeout(Duration::from_secs(2), async {
            loop {
                let state = runtime.state.read().await;
                if state.server_version.as_deref() == Some("1.0") {
                    assert_eq!(state.server_name.as_deref(), Some("Winning café"));
                    assert_eq!(state.server_dynamic_host.as_deref(), Some("winner.example"));
                    assert_eq!(
                        (state.server_users, state.server_files),
                        (Some(33), Some(303))
                    );
                    break;
                }
                drop(state);
                tokio::time::sleep(PARALLEL_ATTEMPT_POLL_INTERVAL).await;
            }
        })
        .await
        .expect("winning pre-login identity should reach the public state");
        assert!(
            timeout(Duration::from_millis(250), runtime.events.recv())
                .await
                .is_err(),
            "the losing attempt must not publish pre-activation server-list work"
        );

        let reachability = runtime.reachability.clone();
        stop_test_server_loop(runtime).await;
        assert_eq!(
            reachability.get(),
            None,
            "retired parallel winner must revoke its server public IP"
        );
        for server in [losing_server, winning_server] {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("parallel test server should observe connection closure")
                .unwrap();
        }
    }

    async fn send_server_status(stream: &mut TcpStream, users: u32, files: u32) {
        let payload = [users.to_le_bytes(), files.to_le_bytes()].concat();
        stream
            .write_all(&encode_packet(OP_SERVERSTATUS, &payload, false).unwrap())
            .await
            .unwrap();
    }

    async fn wait_for_server_status(runtime: &TestServerLoop, users: u32, files: u32) {
        timeout(Duration::from_secs(2), async {
            loop {
                let state = runtime.state.read().await;
                if state.server_users == Some(users) {
                    assert_eq!(state.server_files, Some(files));
                    break;
                }
                drop(state);
                tokio::time::sleep(PARALLEL_ATTEMPT_POLL_INTERVAL).await;
            }
        })
        .await
        .expect("status should reach the selected server");
    }

    #[tokio::test]
    async fn automatic_sequential_login_retires_the_failed_candidates_metadata() {
        let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = second.local_addr().unwrap();
        let mut config = test_config(
            vec![
                first.local_addr().unwrap().to_string(),
                endpoint.to_string(),
            ],
            true,
        );
        config.reconnect_enabled = false;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        let mut failed = accept_login(first).await;
        send_pre_login_metadata(&mut failed, "First", "17.6", "alpha.example").await;
        send_server_status(&mut failed, 11, 101).await;
        wait_for_server_status(&runtime, 11, 101).await;
        assert_eq!(
            runtime.state.read().await.server_name.as_deref(),
            Some("First")
        );
        drop(failed);

        let mut selected = accept_login(second).await;
        {
            let state = runtime.state.read().await;
            assert_eq!(state.endpoint, Some(endpoint));
            assert!(state.connecting);
            assert_eq!((state.server_users, state.server_files), (None, None));
            assert!(state.server_name.is_none() && state.server_dynamic_host.is_none());
        }
        establish_login(&mut selected).await;
        wait_for_connected_endpoint(&runtime.state, endpoint).await;
        send_server_status(&mut selected, 44, 404).await;
        wait_for_server_status(&runtime, 44, 404).await;
        assert!(runtime.state.read().await.server_version.is_none());
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn single_pending_and_directed_logins_accept_status_in_either_order() {
        for (directed, status_first) in [(false, true), (false, false), (true, true), (true, false)]
        {
            let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let mut config = test_config(vec![endpoint.to_string()], true);
            // Connect options put even a single automatic target behind activation.
            config.obfuscation_enabled = !directed;
            let mode = if directed {
                Ed2kServerConnectMode::Directed(endpoint.to_string())
            } else {
                Ed2kServerConnectMode::Automatic
            };
            let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(config, mode));
            if !directed {
                reject_encrypted_probe(&listener).await;
            }
            let mut stream = accept_login(listener).await;
            if status_first {
                send_server_status(&mut stream, 22, 202).await;
                if directed {
                    wait_for_server_status(&runtime, 22, 202).await;
                }
            }
            establish_login(&mut stream).await;
            wait_for_connected_endpoint(&runtime.state, endpoint).await;
            if status_first {
                wait_for_server_status(&runtime, 22, 202).await;
            }
            send_server_status(&mut stream, 44, 404).await;
            wait_for_server_status(&runtime, 44, 404).await;
            stop_test_server_loop(runtime).await;
        }
    }

    async fn send_pre_login_metadata(
        stream: &mut TcpStream,
        name: &str,
        version: &str,
        host: &str,
    ) {
        let mut ident = vec![0; 22];
        ident.extend_from_slice(&1u32.to_le_bytes());
        super::super::tag_codec::push_short_string_tag(
            &mut ident,
            super::super::ST_SERVERNAME,
            name,
            crate::ed2k_string::Ed2kStringEncoding::from_unicode_support(true),
        );
        stream
            .write_all(&encode_packet(OP_SERVERIDENT, &ident, false).unwrap())
            .await
            .unwrap();
        let message = format!("server version {version}\n[emDynIP: {host}]");
        let mut payload = u16::try_from(message.len()).unwrap().to_le_bytes().to_vec();
        payload.extend_from_slice(message.as_bytes());
        stream
            .write_all(&encode_packet(OP_SERVERMESSAGE, &payload, false).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn plan_change_interrupts_claimed_background_work_before_replacement() {
        let initial_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let initial_endpoint = initial_listener.local_addr().unwrap();
        let replacement_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let replacement_endpoint = replacement_listener.local_addr().unwrap();
        let (request_observed, request_observed_rx) = oneshot::channel();
        let initial_server = tokio::spawn(async move {
            let mut stream = accept_login(initial_listener).await;
            establish_login(&mut stream).await;
            loop {
                let (opcode, _) = read_client_frame(&mut stream).await;
                if opcode == OP_SEARCHREQUEST {
                    request_observed.send(()).unwrap();
                    break;
                }
            }
            drain_until_closed(stream).await;
        });
        let replacement_server = tokio::spawn(async move {
            let mut stream = accept_login(replacement_listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let mut initial_config = test_config(vec![initial_endpoint.to_string()], true);
        initial_config.reconnect_enabled = false;
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            initial_config,
            Ed2kServerConnectMode::Manual,
        ));
        wait_for_connected_endpoint(&runtime.state, initial_endpoint).await;

        let search_handle = runtime.search.clone();
        let search = tokio::spawn(async move {
            search_keyword_via_background_session(
                &search_handle,
                "superseded query",
                Default::default(),
                Duration::from_secs(10),
                &CancellationToken::new(),
                None,
            )
            .await
        });
        timeout(Duration::from_secs(2), request_observed_rx)
            .await
            .expect("initial server should receive the claimed search")
            .unwrap();

        let mut replacement_config = test_config(vec![replacement_endpoint.to_string()], true);
        replacement_config.reconnect_enabled = false;
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            replacement_config,
            Ed2kServerConnectMode::Directed(replacement_endpoint.to_string()),
        ));

        let error = timeout(Duration::from_secs(2), search)
            .await
            .expect("superseded search should complete promptly")
            .unwrap()
            .expect_err("superseded search should be retryable-interrupted");
        assert!(
            error
                .downcast_ref::<Ed2kBackgroundSearchInterrupted>()
                .is_some(),
            "unexpected superseded search error: {error:#}"
        );
        wait_for_connected_endpoint(&runtime.state, replacement_endpoint).await;

        stop_test_server_loop(runtime).await;
        for server in [initial_server, replacement_server] {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("test server should observe session closure")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn reconnect_disabled_parallel_exhaustion_accepts_later_directed_plan() {
        let first_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first_listener.local_addr().unwrap();
        let second_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second_endpoint = second_listener.local_addr().unwrap();
        let replacement_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let replacement_endpoint = replacement_listener.local_addr().unwrap();
        let mut failed_servers = Vec::new();
        for listener in [first_listener, second_listener] {
            failed_servers.push(tokio::spawn(async move {
                let stream = accept_login(listener).await;
                drop(stream);
            }));
        }
        let replacement_server = tokio::spawn(async move {
            let mut stream = accept_login(replacement_listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let mut initial_config = test_config(
            vec![first_endpoint.to_string(), second_endpoint.to_string()],
            false,
        );
        initial_config.reconnect_enabled = false;
        let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            initial_config,
            Ed2kServerConnectMode::Manual,
        ));
        wait_for_connection_failures(&mut runtime.events, 2).await;
        assert!(
            timeout(Duration::from_millis(250), runtime.plan.closed())
                .await
                .is_err(),
            "parallel exhaustion must retain the live plan receiver"
        );

        let mut replacement_config = test_config(vec![replacement_endpoint.to_string()], false);
        replacement_config.reconnect_enabled = false;
        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            replacement_config,
            Ed2kServerConnectMode::Directed(replacement_endpoint.to_string()),
        ));

        wait_for_connected_endpoint(&runtime.state, replacement_endpoint).await;
        stop_test_server_loop(runtime).await;
        failed_servers.push(replacement_server);
        for server in failed_servers {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("test server should observe connection closure")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn directed_plan_change_cancels_pending_target_and_connects_unpinned_server() {
        let target_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let target_endpoint = target_listener.local_addr().unwrap();
        let fallback_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let fallback_endpoint = fallback_listener.local_addr().unwrap();
        let (target_login, target_login_rx) = oneshot::channel();
        let target_server = tokio::spawn(async move {
            let stream = accept_login(target_listener).await;
            let _ = target_login.send(());
            drain_until_closed(stream).await;
        });
        let fallback_server = tokio::spawn(async move {
            let mut stream = accept_login(fallback_listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let config = test_config(
            vec![target_endpoint.to_string(), fallback_endpoint.to_string()],
            true,
        );
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            config.clone(),
            Ed2kServerConnectMode::Directed(target_endpoint.to_string()),
        ));
        timeout(Duration::from_secs(5), target_login_rx)
            .await
            .expect("directed target should receive a login")
            .unwrap();

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Manual,
        ));

        wait_for_connected_endpoint(&runtime.state, fallback_endpoint).await;
        stop_test_server_loop(runtime).await;
        for server in [target_server, fallback_server] {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("test server should observe connection closure")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn parallel_plan_change_prevents_stale_attempts_from_winning() {
        let first_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let first_endpoint = first_listener.local_addr().unwrap();
        let second_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let second_endpoint = second_listener.local_addr().unwrap();
        let replacement_listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let replacement_endpoint = replacement_listener.local_addr().unwrap();
        let (accepted, mut accepted_rx) = tokio::sync::mpsc::channel(2);
        let (release, release_rx) = watch::channel(false);
        let mut stale_servers = Vec::new();
        for listener in [first_listener, second_listener] {
            let accepted = accepted.clone();
            let mut release_rx = release_rx.clone();
            stale_servers.push(tokio::spawn(async move {
                let mut stream = accept_login(listener).await;
                send_server_status(&mut stream, 11, 101).await;
                accepted.send(()).await.unwrap();
                release_rx.wait_for(|released| *released).await.unwrap();
                let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
                let _ = stream
                    .write_all(&encode_packet(OP_IDCHANGE, &high_id.to_le_bytes(), false).unwrap())
                    .await;
                drain_until_closed(stream).await;
            }));
        }
        drop(accepted);
        let replacement_server = tokio::spawn(async move {
            let mut stream = accept_login(replacement_listener).await;
            establish_login(&mut stream).await;
            drain_until_closed(stream).await;
        });
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(
                vec![first_endpoint.to_string(), second_endpoint.to_string()],
                false,
            ),
            Ed2kServerConnectMode::Manual,
        ));
        for _ in 0..2 {
            timeout(Duration::from_secs(5), accepted_rx.recv())
                .await
                .expect("parallel attempts should both connect")
                .expect("parallel attempt signal should remain open");
        }

        runtime.plan.send_replace(Ed2kServerConnectPlan::new(
            test_config(vec![replacement_endpoint.to_string()], false),
            Ed2kServerConnectMode::Manual,
        ));
        release.send_replace(true);

        wait_for_connected_endpoint(&runtime.state, replacement_endpoint).await;
        assert_eq!(runtime.state.read().await.server_users, None);
        assert_eq!(runtime.state.read().await.server_files, None);
        stop_test_server_loop(runtime).await;
        stale_servers.push(replacement_server);
        for server in stale_servers {
            timeout(Duration::from_secs(2), server)
                .await
                .expect("test server should observe connection closure")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn metadata_poll_starts_on_low_id_and_stops_with_the_selected_session() {
        use super::super::tests::bind_status_poll_test_server;
        use super::super::{OP_EDONKEYPROT, OP_GLOBSERVSTATREQ, OP_GLOBSERVSTATRES};

        let (primary, _active_udp) = bind_status_poll_test_server().await;
        let first = primary.local_addr().unwrap();
        let (other, udp) = bind_status_poll_test_server().await;
        let second = other.local_addr().unwrap();
        let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
            test_config(vec![first.to_string(), second.to_string()], true),
            Ed2kServerConnectMode::Directed(first.to_string()),
        ));
        let mut peer = accept_login_on(&primary).await;
        let mut data = [0u8; 128];
        assert!(
            timeout(Duration::from_millis(150), udp.recv_from(&mut data))
                .await
                .is_err()
        );
        establish_login_with_id(&mut peer, 42).await;
        let (len, client) = timeout(Duration::from_secs(2), udp.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, 6);
        assert_eq!(&data[..2], &[OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
        assert_eq!(runtime.reachability.get(), None);
        timeout(
            Duration::from_secs(2),
            runtime.server_control.disable_and_wait(),
        )
        .await
        .unwrap()
        .unwrap();
        let mut late = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
        late.extend_from_slice(&data[2..6]);
        late.extend_from_slice(&123u32.to_le_bytes());
        late.extend_from_slice(&456u32.to_le_bytes());
        udp.send_to(&late, client).await.unwrap();
        // A reply to a retired UDP port can report ICMP port unreachable
        // to the sender (WSAECONNRESET on Windows). Keep checking the
        // original window for a datagram even after that notification.
        timeout(Duration::from_millis(250), async {
            let reply = udp.recv_from(&mut data).await;
            if reply.as_ref().is_err_and(|error| {
                error.kind() == std::io::ErrorKind::ConnectionRefused
                    || cfg!(windows) && error.kind() == std::io::ErrorKind::ConnectionReset
            }) {
                return udp.recv_from(&mut data).await;
            }
            reply
        })
        .await
        .expect_err("a retired status response must not trigger a description request");
        stop_test_server_loop(runtime).await;
    }

    #[tokio::test]
    async fn metadata_poll_connected_status_loses_authority_after_public_address_round_trip() {
        use super::super::tests::bind_status_poll_test_server;
        use super::super::{OP_EDONKEYPROT, OP_GLOBSERVSTATREQ, OP_GLOBSERVSTATRES};

        let (listener, udp) = bind_status_poll_test_server().await;
        let endpoint = listener.local_addr().unwrap().to_string();
        let runtime = spawn_test_server_loop_with_status_interval(
            Ed2kServerConnectPlan::new(
                test_config(vec![endpoint.clone()], true),
                Ed2kServerConnectMode::Directed(endpoint),
            ),
            emule_connect_options(false),
            Duration::from_millis(50),
            Arc::default(),
        );
        let writer = runtime.reachability_lease.writer();
        let first = std::net::Ipv4Addr::new(198, 51, 100, 10);
        writer.set_fallback_public_ip(first);
        let mut peer = accept_login_on(&listener).await;
        establish_login_with_id(&mut peer, 42).await;
        let mut data = [0u8; 128];
        let (len, client) = timeout(Duration::from_secs(2), udp.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, 6);
        assert_eq!(&data[..2], &[OP_EDONKEYPROT, OP_GLOBSERVSTATREQ]);
        assert_eq!(runtime.reachability.get(), Some(first));
        writer.set_fallback_public_ip(std::net::Ipv4Addr::new(198, 51, 100, 11));
        writer.set_fallback_public_ip(first);
        let mut reply = vec![OP_EDONKEYPROT, OP_GLOBSERVSTATRES];
        reply.extend_from_slice(&data[2..6]);
        reply.extend_from_slice(&123u32.to_le_bytes());
        reply.extend_from_slice(&456u32.to_le_bytes());
        udp.send_to(&reply, client).await.unwrap();
        assert!(
            timeout(Duration::from_millis(250), udp.recv_from(&mut data))
                .await
                .is_err()
        );
        {
            let state = runtime.state.read().await;
            assert!(state.connected);
            assert_eq!(state.server_users, None);
        }
        stop_test_server_loop(runtime).await;
    }
}
