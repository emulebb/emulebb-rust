//! One serial, binding-scoped schedule per Kad firewall requester.

use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use emulebb_kad_dht::DhtNode;
use tokio::sync::watch;

pub(super) type ProbeBinding = (Option<Ipv4Addr>, u64);

/// Absence of a usable seed/helper is not a completed firewall check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Round {
    AwaitingContact,
    DiscoveryFailed,
    Completed,
}

const INITIAL_RETRY: Duration = Duration::from_secs(5);
const MAX_LOCAL_RETRY: Duration = Duration::from_secs(60);
const MIN_NETWORK_RETRY: Duration = Duration::from_secs(30);
const MAX_NETWORK_RETRY: Duration = Duration::from_secs(300);

pub(super) struct FirewallSchedule {
    signal: watch::Receiver<u64>,
    interval: Duration,
    wait: Option<Duration>,
    retry: Duration,
}

impl FirewallSchedule {
    pub(super) fn new(signal: watch::Receiver<u64>, warmup_secs: u64, interval_secs: u64) -> Self {
        Self {
            signal,
            interval: Duration::from_secs(interval_secs.max(60)),
            wait: Some(Duration::from_secs(warmup_secs)),
            retry: INITIAL_RETRY,
        }
    }

    pub(super) async fn next(
        &mut self,
        dht: &DhtNode,
        shutdown: &AtomicBool,
    ) -> Option<ProbeBinding> {
        self.wait_until_ready(shutdown, || (dht.is_running(), dht.is_bootstrapped()))
            .await
            .then(|| dht.udp_probe_binding())
    }

    async fn wait_until_ready(
        &mut self,
        shutdown: &AtomicBool,
        status: impl Fn() -> (bool, bool),
    ) -> bool {
        while !shutdown.load(Ordering::SeqCst) {
            tokio::select! {
                biased;
                signal = self.signal.changed() => {
                    if signal.is_err() {
                        return false;
                    }
                    self.retry = INITIAL_RETRY;
                }
                () = tokio::time::sleep(self.wait.unwrap_or_default()), if self.wait.is_some() => {}
            }
            self.signal.borrow_and_update();
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            match status() {
                (false, _) => self.wait = None, // resume signals both requesters
                (true, false) => self.schedule(Round::AwaitingContact),
                (true, true) => return true,
            }
        }
        false
    }

    /// A changed TCP grant needs fresh helpers even on a stable Kad socket.
    /// Allow a burst of lease changes to settle before spending wire traffic.
    pub(super) fn tcp_remapped(&mut self) {
        self.wait = Some(MIN_NETWORK_RETRY);
        self.retry = INITIAL_RETRY;
    }

    pub(super) fn finish(&mut self, round: Round, current: impl FnOnce() -> bool) {
        // WHY: absorb manual requests covered by this round before reading the
        // binding. A concurrent resume/IP change is then either seen here or
        // remains an unread wakeup. Never start two rounds on one transport.
        self.signal.borrow_and_update();
        if current() {
            self.schedule(round);
        } else {
            self.wait = Some(Duration::ZERO);
            self.retry = INITIAL_RETRY;
        }
    }

    fn schedule(&mut self, round: Round) {
        let (delay, cap) = match round {
            Round::Completed => {
                self.wait = Some(self.interval);
                self.retry = INITIAL_RETRY;
                return;
            }
            Round::AwaitingContact => (self.retry.min(MAX_LOCAL_RETRY), MAX_LOCAL_RETRY),
            // UDP referral lookups and failed sends cost wire traffic.
            Round::DiscoveryFailed => (self.retry.max(MIN_NETWORK_RETRY), MAX_NETWORK_RETRY),
        };
        self.wait = Some(delay.min(self.interval));
        self.retry = delay.saturating_mul(3).min(cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn both_requesters_retry_after_late_bootstrap_then_keep_their_cadence() {
        let (tx, rx) = watch::channel(0);
        let mut udp = FirewallSchedule::new(rx.clone(), 30, 3600);
        let mut tcp = FirewallSchedule::new(rx, 45, 3600);
        let shutdown = AtomicBool::new(false);
        let start = Instant::now();
        let ready = || (true, start.elapsed() >= Duration::from_secs(50));
        assert_eq!(
            tokio::join!(
                udp.wait_until_ready(&shutdown, ready),
                tcp.wait_until_ready(&shutdown, ready)
            ),
            (true, true)
        );
        assert_eq!(start.elapsed().as_secs(), 50);
        // A burst of manual requests is covered by the current rounds.
        tx.send(1).unwrap();
        tx.send(2).unwrap();
        udp.finish(Round::Completed, || true);
        tcp.finish(Round::Completed, || true);
        assert_eq!(
            tokio::join!(
                udp.wait_until_ready(&shutdown, ready),
                tcp.wait_until_ready(&shutdown, ready)
            ),
            (true, true)
        );
        assert_eq!(start.elapsed().as_secs(), 3650);
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_waits_for_resume_and_a_replaced_binding_stays_pending() {
        let (tx, rx) = watch::channel(0);
        let mut schedule = FirewallSchedule::new(rx, 30, 3600);
        let shutdown = AtomicBool::new(false);
        let start = Instant::now();
        let state = || (start.elapsed() >= Duration::from_secs(90), true);
        let resume = async {
            tokio::time::sleep(Duration::from_secs(90)).await;
            tx.send(1).unwrap();
        };
        assert!(tokio::join!(schedule.wait_until_ready(&shutdown, state), resume).0);
        assert_eq!(start.elapsed().as_secs(), 90);
        tx.send(2).unwrap();
        schedule.finish(Round::Completed, || false);
        assert!(schedule.wait_until_ready(&shutdown, state).await);
        assert!(start.elapsed() < Duration::from_secs(91));
        shutdown.store(true, Ordering::SeqCst);
        assert!(!schedule.wait_until_ready(&shutdown, state).await);
    }

    #[tokio::test(start_paused = true)]
    async fn missing_helpers_back_off_and_manual_recheck_wakes_both_transports() {
        let (tx, rx) = watch::channel(0);
        let mut tcp = FirewallSchedule::new(rx.clone(), 45, 3600);
        let mut udp = FirewallSchedule::new(rx, 30, 3600);
        let shutdown = AtomicBool::new(false);
        let start = Instant::now();
        for (local, discovery) in [(5, 30), (15, 90), (45, 270), (60, 300), (60, 300)] {
            tcp.finish(Round::AwaitingContact, || true);
            udp.finish(Round::DiscoveryFailed, || true);
            assert_eq!(tcp.wait, Some(Duration::from_secs(local)));
            assert_eq!(udp.wait, Some(Duration::from_secs(discovery)));
        }
        tx.send(1).unwrap();
        for driver in [&mut tcp, &mut udp] {
            assert!(driver.wait_until_ready(&shutdown, || (true, true)).await);
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
