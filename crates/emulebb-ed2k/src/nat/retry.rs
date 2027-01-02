//! Retry ownership is scoped to the route, independently of native client lifetimes.

use super::{
    Arc, Duration, Instant, ManagerRetirement, MappedEndpoint, MappingDeadline, MappingExposure,
    MappingLease, MappingSpec, Mutex, NatBackend, NatConfig, NatStatus, Ordering,
    PortMappingProvider, Result, RwLock, SystemTime, anyhow, bail,
};

const DISCOVERY_RETRY: Duration = Duration::from_secs(3600);
const RECOVERY_INITIAL: Duration = Duration::from_secs(30);
const RECOVERY_MAX: Duration = Duration::from_secs(300);
const MIN_REFRESH: Duration = Duration::from_millis(250);

/// In-memory state for one admitted route. Use a fresh instance on a network
/// change. A same-route manager restart must neither forget a failure nor
/// inherit a retired manager's grants.
#[derive(Clone, Default)]
pub struct NatRetryHistory(pub(super) Arc<Mutex<History>>);

impl NatRetryHistory {
    /// Do not reconstruct a strict runtime and rebind sockets while all
    /// configured providers are cooling down. None means manual refresh only.
    pub fn automatic_start_at(&self, config: &NatConfig) -> Option<Instant> {
        let now = Instant::now();
        if !config.enabled || !config.require_initial_mapping || config.backend_order.is_empty() {
            return Some(now);
        }
        // A live manager already serializes reconciliation and retirement.
        let Ok(state) = self.0.try_lock() else {
            return Some(now);
        };
        config
            .backend_order
            .iter()
            .filter_map(|backend| {
                let retry = match backend {
                    NatBackend::Upnp => &state.upnp.required,
                    NatBackend::PcpNatpmp => &state.pcp.required,
                };
                if retry.ready(now) {
                    Some(now)
                } else {
                    retry.deadline()
                }
            })
            .min()
    }

    /// Re-arm a failed startup without opening ports on a disconnected client.
    pub fn allow_manual_retry(&self) -> bool {
        let Ok(mut state) = self.0.try_lock() else {
            return false;
        };
        let History { upnp, pcp } = &mut *state;
        for provider in [upnp, pcp] {
            provider.required.wait = Wait::Ready;
            for (_, retry) in &mut provider.preferred {
                retry.wait = Wait::Ready;
            }
        }
        true
    }
}

#[derive(Default)]
pub(super) struct History {
    upnp: BackendHistory,
    pcp: BackendHistory,
}

#[derive(Default)]
struct BackendHistory {
    required: Retry,
    preferred: Vec<(MappingSpec, Retry)>,
    // Independent wake-up while required mappings are unavailable.
    partial: RefreshSchedule,
}

/// One selected owner can have a timed renewal alongside independent
/// discovery and recovery cooldowns. Only the grant follows wall time.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RefreshSchedule {
    retry: Option<Instant>,
    renewal: Option<MappingDeadline>,
}

impl RefreshSchedule {
    fn retry_at(retry: Option<Instant>) -> Self {
        Self {
            retry,
            renewal: None,
        }
    }

    fn include_retry(&mut self, retry: Option<Instant>) {
        self.retry = self.retry.into_iter().chain(retry).min();
    }

    fn include_partial(&mut self, partial: Self) {
        // Only one backend may maintain a partial set of mappings.
        debug_assert!(self.renewal.is_none());
        self.include_retry(partial.retry);
        self.renewal = partial.renewal;
    }

    fn scheduled(self) -> bool {
        self.retry.is_some() || self.renewal.is_some()
    }

    fn include_grants(
        &mut self,
        config: &NatConfig,
        status: &NatStatus,
        now: Instant,
        wall: SystemTime,
    ) {
        if status.mappings.is_empty() {
            return;
        }
        let at = next_mapping_refresh(config, status, now, wall);
        if status
            .mappings
            .iter()
            .any(|grant| grant.lease.deadline().is_some())
        {
            // Anchor before publication. Sleep can occur even before the
            // manager polls the timer for the first time.
            self.renewal = Some(MappingDeadline::from_confirmation(
                at,
                wall,
                wall.checked_add(at - now).unwrap_or(wall),
            ));
        } else {
            self.include_retry(Some(at));
        }
    }

    pub(super) fn next_check(self, now: Instant, wall: SystemTime) -> Option<Instant> {
        self.retry
            .into_iter()
            .chain(self.renewal.map(|wake| wake.next_check(now, wall)))
            .min()
    }

    pub(super) async fn wait(self) {
        loop {
            let now = Instant::now();
            let Some(check) = self.next_check(now, SystemTime::now()) else {
                return std::future::pending().await;
            };
            if check <= now {
                return;
            }
            tokio::time::sleep_until(check).await;
        }
    }
}

#[derive(Default)]
struct Retry {
    worked: bool,
    recovery: Option<Duration>,
    wait: Wait,
}

#[derive(Default)]
enum Wait {
    #[default]
    Ready,
    Until(Instant),
    Manual,
}

impl Retry {
    fn ready(&self, now: Instant) -> bool {
        match self.wait {
            Wait::Ready => true,
            Wait::Until(at) => now >= at,
            Wait::Manual => false,
        }
    }

    fn success(&mut self) {
        *self = Self {
            worked: true,
            ..Self::default()
        };
    }

    fn failed(&mut self, now: Instant, refused: bool) {
        self.wait = if refused {
            Wait::Manual
        } else if self.worked {
            let delay = self.recovery.unwrap_or(RECOVERY_INITIAL);
            self.recovery = Some((delay * 2).min(RECOVERY_MAX));
            Wait::Until(now + delay)
        } else {
            Wait::Until(now + DISCOVERY_RETRY)
        };
    }

    fn deadline(&self) -> Option<Instant> {
        match self.wait {
            Wait::Until(at) => Some(at),
            _ => None,
        }
    }
}

/// A gateway lookup proved that the old mapping is no longer usable.
/// Preserve that evidence even when the replacement request also failed.
#[derive(Debug)]
pub(super) struct InvalidatedMapping(pub(super) MappingSpec);

impl std::fmt::Display for InvalidatedMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gateway invalidated the prior {} mapping", self.0.name)
    }
}

pub(super) fn add_refused(error: &emulebb_miniupnpc::AddPortMappingError) -> bool {
    matches!(error.code, Some(401 | 606))
}

pub(super) fn permanent_refusal(error: &anyhow::Error) -> bool {
    error.is::<emulebb_pcpnatpmp::MappingRefusal>()
        || error.is::<super::miniupnpc::UnpinnableUpnp>()
        || error.is::<emulebb_miniupnpc::MappingLookupRefusal>()
        || error
            .downcast_ref::<emulebb_miniupnpc::AddPortMappingError>()
            .is_some_and(add_refused)
}

impl BackendHistory {
    fn request(
        &mut self,
        mappings: &[MappingSpec],
        manual: bool,
        now: Instant,
    ) -> Vec<MappingSpec> {
        self.preferred.retain(|(spec, _)| mappings.contains(spec));
        let mut requested = Vec::with_capacity(mappings.len());
        for spec in mappings {
            if spec.exposure == MappingExposure::Preferred {
                let retry =
                    if let Some((_, retry)) = self.preferred.iter().find(|(key, _)| key == spec) {
                        retry
                    } else {
                        self.preferred.push((spec.clone(), Retry::default()));
                        &self.preferred.last().expect("just inserted mapping").1
                    };
                if !manual && !retry.ready(now) {
                    continue;
                }
            }
            requested.push(spec.clone());
        }
        requested
    }

    fn record_preferred(
        &mut self,
        config: &NatConfig,
        requested: &[MappingSpec],
        status: &NatStatus,
        now: Instant,
    ) -> RefreshSchedule {
        for (spec, retry) in &mut self.preferred {
            if requested.contains(spec) {
                if has_current_mapping(spec, status, now) {
                    retry.success();
                } else {
                    retry.failed(now, status.refused_mappings.contains(spec));
                }
            }
        }
        let mut next = RefreshSchedule::retry_at(
            self.preferred
                .iter()
                .filter_map(|(_, retry)| retry.deadline())
                .min(),
        );
        next.include_grants(config, status, now, SystemTime::now());
        next
    }
}

pub(super) fn next_mapping_refresh(
    config: &NatConfig,
    status: &NatStatus,
    now: Instant,
    wall: SystemTime,
) -> Instant {
    let renew_margin = Duration::from_secs(config.renew_margin_secs);
    let mut delay = Duration::from_secs(
        u64::from(config.lease_duration_secs)
            .saturating_sub(config.renew_margin_secs)
            .max(30),
    );
    for mapping in &status.mappings {
        if let Some(deadline) = mapping.lease.deadline() {
            let remaining = deadline.remaining_at(now, wall);
            let refresh = deadline
                .renewal_delay(now, wall)
                .unwrap_or_else(|| remaining - renew_margin.min(remaining / 2));
            delay = delay.min(refresh);
        }
    }
    now + delay.max(MIN_REFRESH)
}

fn matches_spec(mapping: &MappedEndpoint, spec: &MappingSpec) -> bool {
    mapping.name == spec.name
        && mapping.local_addr == spec.local_addr
        && mapping.protocol == spec.protocol
}

fn has_current_mapping(spec: &MappingSpec, status: &NatStatus, now: Instant) -> bool {
    status.mappings.iter().any(|mapping| {
        matches_spec(mapping, spec)
            && mapping.external_addr.port() != 0
            && mapping.is_current_at(now)
    })
}

fn same_gateway(previous: &NatStatus, current: &NatStatus) -> bool {
    previous.backend == current.backend
        && previous.protocol == current.protocol
        && previous.gateway_generation == current.gateway_generation
        && previous.gateway == current.gateway
}

// In a live native session a shorter lease or a failed sibling must not
// pulse every retained flow. Keep the original deadlines for skipped grants.
fn defer_current(
    requested: &mut Vec<MappingSpec>,
    status: &NatStatus,
    now: Instant,
) -> Vec<MappingSpec> {
    let wall = SystemTime::now();
    requested
        .extract_if(.., |spec| {
            status.mappings.iter().any(|grant| {
                matches_spec(grant, spec)
                    && grant
                        .lease
                        .deadline()
                        .and_then(|d| d.renewal_delay(now, wall))
                        .is_some_and(|delay| !delay.is_zero())
            })
        })
        .collect()
}

fn merge_deferred(
    requested: &[MappingSpec],
    deferred: &[MappingSpec],
    live: &NatStatus,
    snapshot: &mut NatStatus,
    result: Result<()>,
    now: Instant,
) -> Result<()> {
    if deferred.is_empty() {
        return result;
    }
    let required_deferred = deferred
        .iter()
        .any(|spec| spec.exposure == MappingExposure::Required);
    if let Err(error) = result {
        if !required_deferred {
            return Err(error);
        }
        // A UDP-only renewal failed. Keep the healthy TCP owner and its timer,
        // without crediting the failed or deferred UDP lease as a success.
        *snapshot = live.clone();
        snapshot.mappings.clear();
        snapshot.refused_mappings.clear();
        snapshot.invalidated_mappings.clear();
        snapshot.last_error = Some(format!("preferred mapping failed: {error:#}"));
        if permanent_refusal(&error) {
            snapshot.refused_mappings = requested.to_vec();
        }
    }
    retain_timed_grants(deferred, live, snapshot, now);
    snapshot
        .mappings
        .sort_by_key(|grant| grant.protocol != super::TransportProtocol::Tcp);
    if required_deferred
        && deferred.iter().any(|spec| {
            spec.exposure == MappingExposure::Required && !has_current_mapping(spec, snapshot, now)
        })
    {
        bail!("required mapping expired or changed during independent renewal");
    }
    Ok(())
}

// Recreate only the missing transports. RFC 6886 §3.7 spreads recreation
// across five seconds. Keep PCP requests at least four seconds apart.
// Permanent ACL refusals stay latched until an operator or route change.
fn recover_gateway(
    history: &mut BackendHistory,
    config: &NatConfig,
    mappings: &[MappingSpec],
    status: &NatStatus,
    refused: bool,
    now: Instant,
) -> (Result<()>, RefreshSchedule) {
    use rand::RngExt;
    let minimum = if status.protocol.as_deref() == Some("nat_pmp_v0") {
        MIN_REFRESH
    } else {
        Duration::from_secs(4)
    };
    let resume = now + rand::rng().random_range(minimum..=Duration::from_secs(5));
    let recover = |retry: &mut Retry, present: bool, denied: bool| {
        if present {
            retry.success();
        } else if denied {
            retry.failed(now, true);
        } else if retry.worked && !matches!(retry.wait, Wait::Manual) {
            retry.wait = Wait::Until(resume);
        }
    };
    let required = mappings
        .iter()
        .filter(|s| s.exposure == MappingExposure::Required)
        .all(|s| has_current_mapping(s, status, now));
    recover(&mut history.required, required, refused);
    for (spec, retry) in &mut history.preferred {
        recover(
            retry,
            has_current_mapping(spec, status, now),
            status.refused_mappings.contains(spec),
        );
    }
    let mut next = history.record_preferred(config, &[], status, now);
    if required {
        history.partial = RefreshSchedule::default();
        (Ok(()), next)
    } else {
        history.partial = next;
        next.include_retry(history.required.deadline());
        (
            Err(anyhow!("gateway restarted, awaiting required TCP mapping")),
            next,
        )
    }
}

fn retain_timed_grants(
    specs: &[MappingSpec],
    previous: &NatStatus,
    current: &mut NatStatus,
    now: Instant,
) {
    if !same_gateway(previous, current) {
        return;
    }
    for spec in specs {
        if current.invalidated_mappings.contains(spec) || has_current_mapping(spec, current, now) {
            continue;
        }
        if let Some(grant) = previous.mappings.iter().find(|mapping| {
            matches_spec(mapping, spec)
                && matches!(mapping.lease, MappingLease::Finite(_))
                && mapping.is_current_at(now)
        }) {
            current.mappings.push(grant.clone());
            if let Some(scope) = previous.port_scopes.get(grant.protocol) {
                current.port_scopes.set(grant.protocol, scope);
            }
        }
    }
}

pub(super) async fn reconcile_once(
    config: &NatConfig,
    mappings: &[MappingSpec],
    providers: &[Arc<dyn PortMappingProvider>],
    status: Arc<RwLock<NatStatus>>,
    retirement: &ManagerRetirement,
    state: &mut History,
    manual: bool,
) -> (Result<()>, RefreshSchedule) {
    let mut order = config.backend_order.clone();
    // Keep a working owner through renewals. A replacement manager starts
    // in configured order, subject to the route's existing cooldowns.
    let owner = status.read().await.backend;
    order.sort_by_key(|backend| Some(*backend) != owner);
    let mut errors = Vec::new();
    let mut wakeups = RefreshSchedule::default();
    // A mapping-specific TCP refusal is not a gateway outage. Let the
    // selected backend maintain UDP only after trying all full candidates.
    // Never start two competing partial owners, or accept UDP for strict startup.
    let mut partial = None;
    let mut candidates = order.into_iter();
    loop {
        let (backend, preferred_only) = match candidates.next() {
            Some(full) => (full, false),
            None => match partial.take() {
                Some(degraded) => (degraded, true),
                None => break,
            },
        };
        if retirement.is_requested() {
            return (
                Err(anyhow!("NAT manager has stopped")),
                RefreshSchedule::default(),
            );
        }
        let Some(provider) = providers
            .iter()
            .find(|provider| provider.backend() == backend)
        else {
            errors.push(format!("{backend}: backend not available in this build"));
            continue;
        };
        let history = match backend {
            NatBackend::Upnp => &mut state.upnp,
            NatBackend::PcpNatpmp => &mut state.pcp,
        };
        let now = Instant::now();
        let eligible = owner.map_or(!config.require_initial_mapping, |current| {
            current == backend
        });
        if preferred_only {
            let Some(due) = history.partial.next_check(now, SystemTime::now()) else {
                continue;
            };
            if !manual && due > now {
                wakeups.include_partial(history.partial);
                continue;
            }
        } else if !manual && !history.required.ready(now) {
            if eligible && history.partial.scheduled() {
                partial.get_or_insert(backend);
            }
            errors.push(format!("{backend}: automatic retry deferred"));
            wakeups.include_retry(history.required.deadline());
            continue;
        }
        let mut requested = history.request(mappings, manual, now);
        if preferred_only {
            requested.retain(|spec| spec.exposure == MappingExposure::Preferred);
        }
        let mut deferred = Vec::new();
        if !manual && !preferred_only && backend == NatBackend::PcpNatpmp && owner == Some(backend)
        {
            let live = status.read().await;
            deferred = defer_current(&mut requested, &live, now);
            if requested.is_empty() && !deferred.is_empty() {
                let mut healthy = live.clone();
                healthy
                    .mappings
                    .retain(|grant| deferred.iter().any(|spec| matches_spec(grant, spec)));
                return (Ok(()), history.record_preferred(config, &[], &healthy, now));
            }
        }
        if requested.is_empty() {
            let next = history
                .preferred
                .iter()
                .filter_map(|(_, retry)| retry.deadline())
                .min();
            if preferred_only {
                history.partial = RefreshSchedule::retry_at(next);
            }
            wakeups.include_retry(next);
            errors.push(format!("{backend}: all mappings deferred"));
            continue;
        }

        // Stage each attempt privately so an old grant cannot satisfy a fallback,
        // and a late native response cannot publish after route retirement.
        let attempt = Arc::new(RwLock::new(NatStatus::default()));
        let result = provider
            .reconcile(config, &requested, Arc::clone(&attempt))
            .await;
        let mut snapshot = std::mem::take(&mut *attempt.write().await);
        let mut live = status.write().await;
        let now = Instant::now();
        if retirement.is_requested() {
            // WHY: a late grant cannot satisfy strict startup. Cool just the
            // attempted provider so an untouched fallback can run next.
            if !preferred_only
                && !retirement.route_lost.load(Ordering::Acquire)
                && (retirement.initial_timeout.load(Ordering::Acquire)
                    || result
                        .as_ref()
                        .is_err_and(|error| !error.is::<super::MappingStopped>()))
            {
                history
                    .required
                    .failed(now, result.as_ref().is_err_and(permanent_refusal));
                for (spec, retry) in &mut history.preferred {
                    if snapshot.refused_mappings.contains(spec) {
                        retry.failed(now, true);
                    }
                }
            }
            return (
                Err(anyhow!("NAT manager has stopped")),
                RefreshSchedule::default(),
            );
        }
        // A previous native owner still draining is not a gateway failure.
        // Defer this local conflict without an hour of discovery backoff or
        // an overlapping fallback write to the same port.
        if result
            .as_ref()
            .is_err_and(|error| error.is::<super::miniupnpc::Busy>())
        {
            let retry = now + Duration::from_secs(1);
            if preferred_only {
                history.partial = RefreshSchedule::retry_at(Some(retry));
            } else {
                history.required.wait = Wait::Until(retry);
            }
            wakeups.include_retry(Some(retry));
            errors.push(format!("{backend}: local gateway worker busy"));
            break;
        }
        snapshot.mappings.retain(|mapping| {
            if mapping.backend != backend
                || !requested.iter().any(|spec| matches_spec(mapping, spec))
            {
                return false;
            }
            if mapping.external_addr.port() != 0 && mapping.is_current_at(now) {
                return true;
            }
            if let Some(spec) = requested.iter().find(|spec| matches_spec(mapping, spec)) {
                snapshot.invalidated_mappings.push(spec.clone());
            }
            false
        });
        if backend == NatBackend::PcpNatpmp
            && live.backend == Some(backend)
            && snapshot.backend == Some(backend)
            && snapshot.gateway_generation != live.gateway_generation
        {
            let denied = result.as_ref().is_err_and(permanent_refusal);
            let denied_required = denied
                && requested
                    .iter()
                    .any(|s| s.exposure == MappingExposure::Required);
            if denied && !denied_required {
                snapshot.refused_mappings.clone_from(&requested);
            }
            // An epoch reset retires every pre-restart grant, even on error.
            // No fallback provider may race the selected owner's recreation.
            if snapshot.gateway.is_none() {
                live.mappings.clear();
                live.gateway_generation = snapshot.gateway_generation;
                live.observed_external_addresses.clear();
                if let Some(gateway) = &mut live.gateway {
                    gateway.external_ip = None;
                }
                live.refused_mappings = snapshot.refused_mappings;
            } else {
                *live = snapshot;
            }
            return recover_gateway(history, config, mappings, &live, denied_required, now);
        }
        let result = merge_deferred(&requested, &deferred, &live, &mut snapshot, result, now);
        if preferred_only {
            if let Err(error) = result {
                if permanent_refusal(&error) {
                    snapshot.refused_mappings.clone_from(&requested);
                }
                snapshot.mappings.clear();
                errors.push(format!("{backend} preferred: {error:#}"));
            }
            history.partial = history.record_preferred(config, &requested, &snapshot, now);
            wakeups.include_partial(history.partial);
            if snapshot.mappings.is_empty() {
                live.mappings.retain(|grant| {
                    grant.lease.valid_until().is_some()
                        && grant.is_current_at(now)
                        && !snapshot
                            .invalidated_mappings
                            .iter()
                            .any(|spec| matches_spec(grant, spec))
                });
            } else {
                retain_timed_grants(mappings, &live, &mut snapshot, now);
                *live = snapshot;
            }
            // The required mapping still failed. No strict success, TCP
            // cooldown reset or fallback promotion from an independent UDP grant.
            continue;
        }
        let result = result.and_then(|()| {
            if let Some(missing) = requested.iter().find(|spec| {
                spec.exposure == MappingExposure::Required
                    && !has_current_mapping(spec, &snapshot, now)
            }) {
                bail!("no current grant for required mapping {}", missing.name);
            }
            Ok(())
        });
        match result {
            Ok(()) => {
                // WHY: a failed or deferred renewal need not revoke a live
                // UDP lease. Schedule from fresh evidence first so retaining
                // its original expiry cannot reset the retry or renew it.
                history.required.success();
                history.partial = RefreshSchedule::default();
                let next = history.record_preferred(config, &requested, &snapshot, now);
                retain_timed_grants(mappings, &live, &mut snapshot, now);
                *live = snapshot;
                return (Ok(()), next);
            }
            Err(error) => {
                if live.backend == Some(backend) {
                    if let Some(InvalidatedMapping(spec)) =
                        error.downcast_ref::<InvalidatedMapping>()
                    {
                        snapshot.invalidated_mappings.push(spec.clone());
                    }
                    live.mappings.retain(|mapping| {
                        mapping.lease.valid_until().is_some()
                            && mapping.is_current_at(now)
                            && !snapshot
                                .invalidated_mappings
                                .iter()
                                .any(|spec| matches_spec(mapping, spec))
                    });
                }
                let refused = permanent_refusal(&error);
                history.required.failed(now, refused);
                let mapping_failure = refused
                    || !snapshot.invalidated_mappings.is_empty()
                    || error.is::<emulebb_miniupnpc::AddPortMappingError>()
                    // A retained TCP lease can time out even as UDP renewals
                    // still work. This is separate from initial discovery.
                    || error.is::<super::pcpnatpmp::RetainedRenewal>()
                    || error.is::<emulebb_pcpnatpmp::TerminalMappingFailure>()
                    || error.is::<InvalidatedMapping>();
                if eligible
                    && !error.is::<super::miniupnpc::UnpinnableUpnp>()
                    && mapping_failure
                    && mappings
                        .iter()
                        .any(|spec| spec.exposure == MappingExposure::Preferred)
                {
                    if !history.partial.scheduled() {
                        history.partial = RefreshSchedule::retry_at(Some(now));
                    }
                    partial.get_or_insert(backend);
                } else {
                    history.partial = RefreshSchedule::default();
                }
                wakeups.include_retry(history.required.deadline());
                errors.push(format!("{backend}: {error:#}"));
            }
        }
    }
    let count = config.backend_order.len();
    let noun = if count == 1 { "backend" } else { "backends" };
    (
        Err(anyhow!(
            "NAT reconcile failed after {count} {noun}: {}",
            errors.join("; ")
        )),
        wakeups,
    )
}

#[cfg(test)]
pub(super) fn partial_pcp_renewal(history: &mut History) -> &mut MappingDeadline {
    history.pcp.partial.renewal.as_mut().unwrap()
}

#[cfg(test)]
mod schedule_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn partial_renewal_retains_only_the_unchanged_gateway_and_transport_scope() {
        use crate::nat::TransportProtocol::{Tcp, Udp};
        let spec = MappingSpec {
            name: "kad_udp".into(),
            local_addr: ([192, 168, 1, 50], 4672).into(),
            protocol: Udp,
            exposure: MappingExposure::Preferred,
            preferred_external_port: None,
        };
        let grant = MappedEndpoint {
            name: spec.name.clone(),
            protocol: spec.protocol,
            local_addr: spec.local_addr,
            external_addr: ([93, 184, 216, 34], 41328).into(),
            lease: MappingLease::finite(Duration::from_secs(120)),
            backend: NatBackend::Upnp,
        };
        let mut previous = NatStatus {
            backend: Some(NatBackend::Upnp),
            gateway_generation: 7,
            mappings: vec![grant.clone()],
            ..Default::default()
        };
        previous.port_scopes.set(Udp, [7; 32]);
        previous.port_scopes.set(Tcp, [3; 32]);
        for gateway_generation in [7, 8] {
            let mut current = NatStatus {
                backend: Some(NatBackend::Upnp),
                gateway_generation,
                ..Default::default()
            };
            current.port_scopes.set(Tcp, [9; 32]);
            retain_timed_grants(
                std::slice::from_ref(&spec),
                &previous,
                &mut current,
                Instant::now(),
            );
            assert_eq!(current.port_scopes.get(Tcp), Some([9; 32]));
            assert_eq!(
                current.port_scopes.get(Udp),
                (gateway_generation == 7).then_some([7; 32])
            );
            assert_eq!(
                current.mappings.first(),
                (gateway_generation == 7).then_some(&grant)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_partial_renewal_wakes_before_an_unrelated_retry() {
        let now = Instant::now();
        let wall = SystemTime::now() - Duration::from_secs(150);
        let retry = now + Duration::from_secs(30);
        let mut next = RefreshSchedule::retry_at(Some(retry));
        let renewal = Duration::from_secs(60);
        let partial = RefreshSchedule {
            retry: None,
            renewal: Some(MappingDeadline::from_confirmation(
                now + renewal,
                wall,
                wall + renewal,
            )),
        };
        next.include_partial(partial);
        assert_eq!(
            next.next_check(now, wall),
            Some(now + Duration::from_secs(10))
        );
        assert_eq!(partial.next_check(now, wall + renewal), Some(now));
        next.wait().await;
        assert_eq!(Instant::now(), now);
        assert_eq!(
            RefreshSchedule::retry_at(Some(retry)).next_check(now, wall + renewal),
            Some(retry)
        );
    }
}
