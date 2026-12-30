//! Per-binding progress hints only. These samples never affect peer timeouts,
//! contact trust, packet budgets, or the lifetime of an outstanding search.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::Instant;

use super::RpcManager;

const CAPACITY: usize = 32;
const MIN_RESPONDERS: usize = 8;
const FRESH: Duration = Duration::from_secs(180);

#[derive(Default)]
pub(super) struct Progress {
    epoch: u64,
    samples: VecDeque<(Ipv4Addr, Instant, Duration)>,
}

impl Progress {
    fn refresh(&mut self, epoch: u64, now: Instant) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.samples.clear();
        }
        self.samples
            .retain(|&(_, at, _)| now.saturating_duration_since(at) < FRESH);
    }

    pub(super) fn observe(&mut self, epoch: u64, ip: Ipv4Addr, at: Instant, elapsed: Duration) {
        self.refresh(epoch, at);
        if let Some(index) = self.samples.iter().position(|&(addr, _, _)| addr == ip) {
            if self.samples[index].1 >= at {
                return;
            }
            self.samples.remove(index);
        }
        if self.samples.len() == CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back((ip, at, elapsed));
    }

    fn wait(&mut self, epoch: u64, now: Instant) -> Option<Duration> {
        self.refresh(epoch, now);
        let n = self.samples.len();
        if n < MIN_RESPONDERS {
            return None;
        }
        let mut times = [Duration::ZERO; CAPACITY];
        for (slot, sample) in times.iter_mut().zip(&self.samples) {
            *slot = sample.2;
        }
        times[..n].sort_unstable();
        // Use the slow tail and its spread above the median. Never delay a
        // search beyond stock, or race a fast reply with a sub-tick burst.
        let tail = times[(9 * n).div_ceil(10) - 1];
        let spread = tail.saturating_sub(times[(n - 1) / 2]);
        Some(
            tail.saturating_add(spread.saturating_mul(2))
                .saturating_add(Duration::from_millis(150))
                .clamp(Duration::from_millis(750), Duration::from_secs(3)),
        )
    }
}

impl RpcManager {
    /// Estimated idle grace for a foreground value search on this binding.
    /// None means that the caller must keep its ordinary cold-start delay.
    pub fn lookup_progress_wait(&self) -> Option<Duration> {
        let mut progress = self.inner.progress.lock();
        let wait = progress.wait(self.udp_probe_epoch(), Instant::now());
        tracing::trace!(
            responders = progress.samples.len(),
            wait_ms = ?wait.map(|value| value.as_millis()),
            "Kad value lookup progress estimate"
        );
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_progress_needs_recent_distinct_replies_on_the_same_binding() {
        let mut progress = Progress::default();
        let start = Instant::now();
        let fast = Duration::from_millis(40);
        for i in 0..100 {
            progress.observe(1, Ipv4Addr::LOCALHOST, start + fast * i, fast);
        }
        let now = start + Duration::from_secs(5);
        assert_eq!(progress.wait(1, now), None);
        for i in 1..=64 {
            progress.observe(1, Ipv4Addr::new(192, 0, 2, i), now, fast);
        }
        assert_eq!(progress.samples.len(), CAPACITY);
        assert_eq!(progress.wait(1, now), Some(Duration::from_millis(750)));
        let later = now + FRESH;
        for i in 1..MIN_RESPONDERS {
            progress.observe(1, Ipv4Addr::new(192, 0, 2, i as u8), later, fast);
        }
        assert_eq!(progress.wait(1, later), None);
        progress.observe(1, Ipv4Addr::LOCALHOST, later, Duration::from_secs(2));
        assert_eq!(progress.wait(1, later), Some(Duration::from_secs(3)));
        assert_eq!(progress.wait(2, later), None);
        assert!(progress.samples.is_empty());
    }
}
