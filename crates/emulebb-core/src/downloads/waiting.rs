//! Closed public reasons derive from live controls, never retained source hints.
use super::*;
use crate::{
    core_state::CoreState,
    download_attempts::{DownloadAttemptControl, ResourceWait},
};

/// Why a queued download is not currently executing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadWaitingReason {
    Network,
    Sources,
    Resources,
}

/// Current cause for a queued job. A missing deadline is not a permanent failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadWaitingDetail {
    pub code: DownloadWaitingCode,
    /// Earliest retry in Unix seconds, rounded up. Capacity can defer it further.
    pub next_eligible_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadWaitingCode {
    NetworkUnavailable,
    AwaitingSources,
    StorageUnavailable,
    SchedulerCapacity,
}

// WHY: the scheduler owns a monotonic deadline. Project only its remaining
// time at read time, never persist a wall-clock deadline or schedule a wake.
fn next_eligible_at(deadline: tokio::time::Instant) -> Option<u64> {
    let left = deadline.checked_duration_since(tokio::time::Instant::now())?;
    if left.is_zero() {
        return None;
    }
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .checked_add(left)?;
    at.as_secs().checked_add(u64::from(at.subsec_nanos() != 0))
}

pub(crate) struct WaitingObservation {
    network_available: bool,
    resource_waits: std::collections::HashMap<JobToken, ResourceWait>,
}

impl WaitingObservation {
    pub(crate) fn capture(
        transport_available: bool,
        state: &CoreState,
        attempts: &DownloadAttemptControl,
    ) -> Self {
        let settings = &state.settings.values().network;
        Self {
            network_available: transport_available
                && (settings.ed2k_enabled || settings.kad_enabled),
            resource_waits: attempts.resource_waits(),
        }
    }

    fn cause(&self, token: JobToken) -> (DownloadWaitingCode, Option<tokio::time::Instant>) {
        use DownloadWaitingCode as Code;
        if !self.network_available {
            return (Code::NetworkUnavailable, None);
        }
        match self.resource_waits.get(&token) {
            Some(ResourceWait::Storage { eligible_at }) => {
                (Code::StorageUnavailable, Some(*eligible_at))
            }
            Some(ResourceWait::Capacity) => (Code::SchedulerCapacity, None),
            None => (Code::AwaitingSources, None),
        }
    }

    pub(super) fn reason(&self, token: JobToken) -> DownloadWaitingReason {
        use DownloadWaitingCode as Code;
        match self.cause(token).0 {
            Code::NetworkUnavailable => DownloadWaitingReason::Network,
            Code::AwaitingSources => DownloadWaitingReason::Sources,
            Code::StorageUnavailable | Code::SchedulerCapacity => DownloadWaitingReason::Resources,
        }
    }

    pub(super) fn detail(&self, token: JobToken) -> DownloadWaitingDetail {
        let (code, deadline) = self.cause(token);
        DownloadWaitingDetail {
            code,
            next_eligible_at: deadline.and_then(next_eligible_at),
        }
    }
}

impl EmulebbCore {
    /// Server disconnection alone does not disable direct peer networking.
    pub(crate) fn download_transport_available(&self) -> bool {
        let admitted = self.admitted_ed2k_network();
        let Some(network) = admitted.as_deref() else {
            return false;
        };
        if self.vpn_guard_status().startup_blocked {
            return false;
        }
        let explicit_binding = network
            .p2p_bind_interface
            .as_ref()
            .is_some_and(|name| !name.trim().is_empty())
            || network.p2p_bind_ip.is_some_and(|ip| !ip.is_unspecified());
        // WHY: an interface can disappear without a VPN-policy fault. Reuse the
        // same resolver as network status once per observation, never per job.
        !explicit_binding
            || self
                .network_binding_status()
                .is_some_and(|binding| binding.resolve_result == "resolved")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn waiting_detail_projects_only_live_evidence_for_the_observed_generation() {
        use DownloadWaitingCode as Code;
        let core =
            EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
        let job = super::super::tests::admit(&core, 303, Some(16), DownloadIntent::Started);
        let guard = core
            .download_attempts
            .try_prepare(job.token, job.file_hash.parse().unwrap())
            .unwrap();
        let state = core.state.lock().await;
        let observe =
            |transport| WaitingObservation::capture(transport, &state, &core.download_attempts);
        guard.mark_ready(Some(
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        ));
        assert_eq!(
            observe(true).detail(job.token),
            DownloadWaitingDetail {
                code: Code::SchedulerCapacity,
                next_eligible_at: None,
            }
        );
        assert!(guard.defer_for_storage(None));
        drop(guard);
        let waiting = observe(true);
        let detail = waiting.detail(job.token);
        assert_eq!(waiting.reason(job.token), DownloadWaitingReason::Resources);
        assert_eq!(detail.code, Code::StorageUnavailable);
        assert!(detail.next_eligible_at.is_some());
        assert_eq!(
            observe(false).detail(job.token),
            DownloadWaitingDetail {
                code: Code::NetworkUnavailable,
                next_eligible_at: None,
            }
        );
        let mut successor = job.token;
        successor.generation += 1;
        let unknown = DownloadWaitingDetail {
            code: Code::AwaitingSources,
            next_eligible_at: None,
        };
        assert_eq!(waiting.detail(successor), unknown);
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        assert_eq!(
            observe(true).detail(job.token),
            DownloadWaitingDetail {
                code: Code::StorageUnavailable,
                next_eligible_at: None,
            }
        );
        tokio::time::advance(std::time::Duration::from_secs(25)).await;
        assert_eq!(observe(true).detail(job.token), unknown);
    }

    #[tokio::test]
    async fn explicit_missing_interface_is_network_wait_without_a_vpn_fault() {
        let root = crate::unique_runtime_dir("download-waiting-binding");
        let mut core =
            EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
        super::super::tests::admit(&core, 302, Some(16), DownloadIntent::Started);
        let mut network = crate::tests::test_network_config_with_store(
            &root,
            Default::default(),
            Default::default(),
        );
        network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
        network.p2p_bind_ip = None;
        core.ed2k_network = Some(std::sync::Arc::new(network.clone()));
        let page = core.download_page(Default::default()).await.unwrap();
        assert_eq!(
            page.downloads[0].waiting_reason,
            Some(DownloadWaitingReason::Sources)
        );
        drop(page);
        network.p2p_bind_interface =
            Some("missing-interface-45bf32c0-5785-4c21-9079-c4f246978653".into());
        core.ed2k_network = Some(std::sync::Arc::new(network));
        assert!(!core.vpn_guard_status().startup_blocked);
        let page = core.download_page(Default::default()).await.unwrap();
        assert_eq!(
            page.downloads[0].waiting_reason,
            Some(DownloadWaitingReason::Network)
        );
    }

    #[tokio::test]
    async fn reasons_use_live_token_evidence_and_only_queued_summaries_expose_them() {
        let core =
            EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
        let mut job = super::super::tests::admit(&core, 301, Some(16), DownloadIntent::Started);
        let guard = core
            .download_attempts
            .try_prepare(job.token, job.file_hash.parse().unwrap())
            .unwrap();
        let state = core.state.lock().await;
        let observe =
            |transport| WaitingObservation::capture(transport, &state, &core.download_attempts);
        assert_eq!(
            observe(true).reason(job.token),
            DownloadWaitingReason::Sources
        );
        guard.mark_ready(None);
        assert_eq!(
            observe(true).reason(job.token),
            DownloadWaitingReason::Resources
        );
        assert_eq!(
            observe(false).reason(job.token),
            DownloadWaitingReason::Network
        );
        let waiting = observe(true);
        let summary = summary_from_job(job.clone(), None, &[], &[], &waiting, |_| {
            panic!("a queued download must not read the live rate")
        });
        assert_eq!(summary.download_rate_bytes_per_second, 0);
        assert_eq!(
            summary.waiting_reason,
            Some(DownloadWaitingReason::Resources)
        );
        let mut successor = job.token;
        successor.generation += 1;
        assert_eq!(waiting.reason(successor), DownloadWaitingReason::Sources);
        let active = summary_from_job(
            job.clone(),
            None,
            &[(job.token, false)],
            &[],
            &waiting,
            |token| {
                assert_eq!(token, job.token);
                2048
            },
        );
        assert_eq!(active.download_rate_bytes_per_second, 2048);
        job.intent = DownloadIntent::Stopped;
        assert!(
            summary_from_job(job, None, &[], &[], &waiting, |_| 0)
                .waiting_reason
                .is_none()
        );
    }
}
