//! Retry ownership is scoped to the route, independently of native client lifetimes.

use super::{
    Arc, Duration, Instant, ManagerRetirement, MappedEndpoint, MappingExposure, MappingLease,
    MappingSpec, Mutex, NatBackend, NatConfig, NatStatus, Ordering, PortMappingProvider, Result,
    RwLock, anyhow, bail,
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

pub(super) fn add_refused(error: &emulebb_miniupnpc::AddPortMappingError) -> bool {
    matches!(error.code, Some(401 | 606))
}

pub(super) fn permanent_refusal(error: &anyhow::Error) -> bool {
    error.is::<emulebb_pcpnatpmp::MappingRefusal>()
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

    fn accepted(
        &mut self,
        config: &NatConfig,
        requested: &[MappingSpec],
        status: &NatStatus,
        now: Instant,
    ) -> Option<Instant> {
        self.required.success();
        for (spec, retry) in &mut self.preferred {
            if requested.contains(spec) {
                if has_current_mapping(spec, status, now) {
                    retry.success();
                } else {
                    retry.failed(now, status.refused_mappings.contains(spec));
                }
            }
        }
        let renew =
            (!status.mappings.is_empty()).then(|| next_mapping_refresh(config, status, now));
        self.preferred
            .iter()
            .filter_map(|(_, retry)| retry.deadline())
            .chain(renew)
            .min()
    }
}

pub(super) fn next_mapping_refresh(
    config: &NatConfig,
    status: &NatStatus,
    now: Instant,
) -> Instant {
    let renew_margin = Duration::from_secs(config.renew_margin_secs);
    let mut delay = Duration::from_secs(
        u64::from(config.lease_duration_secs)
            .saturating_sub(config.renew_margin_secs)
            .max(30),
    );
    for mapping in &status.mappings {
        if let Some(deadline) = mapping.lease.valid_until() {
            let remaining = deadline.saturating_duration_since(now);
            delay = delay.min(remaining - renew_margin.min(remaining / 2));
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

fn retain_preferred_grants(
    specs: &[MappingSpec],
    previous: &NatStatus,
    current: &mut NatStatus,
    now: Instant,
) {
    if previous.backend != current.backend
        || previous.protocol != current.protocol
        || previous.gateway != current.gateway
    {
        return;
    }
    for spec in specs {
        if spec.exposure != MappingExposure::Preferred
            || current.invalidated_mappings.contains(spec)
            || has_current_mapping(spec, current, now)
        {
            continue;
        }
        if let Some(grant) = previous.mappings.iter().find(|mapping| {
            matches_spec(mapping, spec)
                && matches!(mapping.lease, MappingLease::Finite { expires_at } if now < expires_at)
        }) {
            current.mappings.push(grant.clone());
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
) -> (Result<()>, Option<Instant>) {
    let mut order = config.backend_order.clone();
    // Keep a working owner through renewals. A replacement manager starts
    // in configured order, subject to the route's existing cooldowns.
    let owner = status.read().await.backend;
    order.sort_by_key(|backend| Some(*backend) != owner);
    let mut errors = Vec::new();
    let mut wakeups = Vec::new();
    for backend in order {
        if retirement.is_requested() {
            return (Err(anyhow!("NAT manager has stopped")), None);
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
        if !manual && !history.required.ready(now) {
            errors.push(format!("{backend}: automatic retry deferred"));
            wakeups.extend(history.required.deadline());
            continue;
        }
        let requested = history.request(mappings, manual, now);
        if requested.is_empty() {
            wakeups.extend(
                history
                    .preferred
                    .iter()
                    .filter_map(|(_, retry)| retry.deadline()),
            );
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
            if !retirement.route_lost.load(Ordering::Acquire)
                && (retirement.initial_timeout.load(Ordering::Acquire) || result.is_err())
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
            return (Err(anyhow!("NAT manager has stopped")), None);
        }
        snapshot.mappings.retain(|mapping| {
            if mapping.backend != backend {
                return false;
            }
            if mapping.external_addr.port() != 0 && mapping.is_current_at(now) {
                return true;
            }
            if let Some(spec) = requested.iter().find(|spec| {
                spec.exposure == MappingExposure::Preferred && matches_spec(mapping, spec)
            }) {
                snapshot.invalidated_mappings.push(spec.clone());
            }
            false
        });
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
                let next = history.accepted(config, &requested, &snapshot, now);
                retain_preferred_grants(mappings, &live, &mut snapshot, now);
                *live = snapshot;
                return (Ok(()), next);
            }
            Err(error) => {
                history.required.failed(now, permanent_refusal(&error));
                wakeups.extend(history.required.deadline());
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
        wakeups.into_iter().min(),
    )
}
