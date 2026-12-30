use parking_lot::Mutex;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

/// Token bucket rate limiter.
/// `max_pps = 0` means unlimited.
pub struct RateLimiter {
    max_pps: u32,
    state: Mutex<RateState>,
    accelerated: Notify,
}

struct RateState {
    pps: u32,
    tokens: f64,
    last_refill: Instant,
}

impl RateState {
    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        let rate = f64::from(self.pps);
        self.tokens = (self.tokens + elapsed * rate).min(rate);
        self.last_refill = now;
    }

    fn set_rate(&mut self, pps: u32, now: Instant) -> bool {
        // Settle the previous interval at the previous rate. Increasing
        // capacity never refills the bucket or revalues elapsed time.
        self.refill(now);
        self.tokens = self.tokens.min(f64::from(pps));
        let accelerated = pps > self.pps;
        self.pps = pps;
        accelerated
    }
}

impl RateLimiter {
    pub fn new(max_pps: u32) -> Self {
        Self {
            max_pps,
            accelerated: Notify::new(),
            state: Mutex::new(RateState {
                pps: max_pps,
                tokens: f64::from(max_pps),
                last_refill: Instant::now(),
            }),
        }
    }

    /// Keep the active class and global rates coherent. Both operations
    /// lock in the same class-before-global order used for send admission.
    pub(crate) fn class_rates(&self, global: &Self) -> (u32, u32) {
        let class = self.state.lock();
        let total = global.state.lock();
        (class.pps, total.pps)
    }

    pub(crate) fn set_class_rate(&self, global: &Self, requested: u32, headroom: u32) -> u32 {
        if self.max_pps == 0 || global.max_pps == 0 {
            return self.max_pps;
        }
        let pps = requested.clamp(1, self.max_pps.min(global.max_pps));
        let total_pps = pps.saturating_add(headroom).min(global.max_pps);
        let (class_faster, total_faster) = {
            let mut class = self.state.lock();
            let mut total = global.state.lock();
            if class.pps == pps && total.pps == total_pps {
                return pps;
            }
            let now = Instant::now();
            (class.set_rate(pps, now), total.set_rate(total_pps, now))
        };
        if class_faster {
            self.accelerated.notify_waiters();
        }
        if total_faster {
            global.accelerated.notify_waiters();
        }
        pps
    }

    /// Returns true immediately if a token is available (non-blocking).
    pub fn try_acquire(&self) -> bool {
        self.try_or_wait().is_none()
    }

    fn try_or_wait(&self) -> Option<Duration> {
        if self.max_pps == 0 {
            return None;
        }
        let mut state = self.state.lock();
        state.refill(Instant::now());
        if state.tokens >= 1.0 {
            state.tokens -= 1.0;
            None
        } else {
            let wait = Duration::from_secs_f64(1.0 / f64::from(state.pps));
            Some(wait.max(Duration::from_nanos(1)))
        }
    }

    /// A queued send may still lose its destination or be withdrawn.
    pub(crate) async fn reserve(&self) -> RatePermit<'_> {
        self.acquire().await;
        RatePermit {
            limiter: self,
            committed: false,
        }
    }

    /// Wait until a token is available.
    pub async fn acquire(&self) {
        loop {
            // Subscribe first so a concurrent increase cannot strand a
            // waiter until the old timer fires. Wakeups still need credit.
            let accelerated = self.accelerated.notified();
            let Some(wait) = self.try_or_wait() else {
                return;
            };
            let _ = timeout(wait, accelerated).await;
        }
    }
}

/// Return unspent credit on cancellation, including while waiting for a
/// second budget. The token bucket still caps any accumulated credit.
pub(crate) struct RatePermit<'a> {
    limiter: &'a RateLimiter,
    committed: bool,
}

impl RatePermit<'_> {
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for RatePermit<'_> {
    fn drop(&mut self) {
        if !self.committed && self.limiter.max_pps != 0 {
            let mut state = self.limiter.state.lock();
            state.tokens = (state.tokens + 1.0).min(f64::from(state.pps));
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_try_acquire_tokens_available() {
        let rl = RateLimiter::new(10);
        // Should succeed immediately since bucket starts full
        assert!(rl.try_acquire());
    }

    #[test]
    fn test_try_acquire_bucket_empty() {
        let rl = RateLimiter::new(2);
        // Drain the bucket (starts with 2 tokens)
        assert!(rl.try_acquire());
        assert!(rl.try_acquire());
        // Now empty
        assert!(!rl.try_acquire());
    }

    #[tokio::test(start_paused = true)]
    async fn increasing_rate_preserves_only_credit_earned_at_the_old_rate() {
        let class = RateLimiter::new(16);
        let global = RateLimiter::new(22);
        assert_eq!(class.set_class_rate(&global, 2, 6), 2);
        for _ in 0..2 {
            assert!(class.try_acquire());
        }
        for _ in 0..8 {
            assert!(global.try_acquire());
        }
        assert!(!class.try_acquire());
        assert!(!global.try_acquire());

        tokio::time::advance(Duration::from_millis(250)).await;
        assert_eq!(class.set_class_rate(&global, 16, 6), 16);
        // Half a class token and two global tokens, even after scaling up.
        assert!(!class.try_acquire());
        assert!(global.try_acquire());
        assert!(global.try_acquire());
        assert!(!global.try_acquire());
        tokio::time::advance(Duration::from_micros(31_250)).await;
        assert!(class.try_acquire());
        assert!(!class.try_acquire());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_reservations_obey_the_reduced_caps_after_reconfiguration() {
        let class = RateLimiter::new(16);
        let global = RateLimiter::new(22);
        let mut pending = Vec::new();
        for _ in 0..16 {
            pending.push((class.reserve().await, global.reserve().await));
        }
        class.set_class_rate(&global, 2, 6);
        drop(pending);
        class.set_class_rate(&global, 16, 6);
        for _ in 0..2 {
            class.reserve().await.commit();
        }
        for _ in 0..8 {
            global.reserve().await.commit();
        }
        assert!(!class.try_acquire());
        assert!(!global.try_acquire());
    }

    #[tokio::test(start_paused = true)]
    async fn an_existing_waiter_rechecks_credit_on_acceleration() {
        let class = RateLimiter::new(16);
        let global = RateLimiter::new(22);
        class.set_class_rate(&global, 1, 6);
        assert!(class.try_acquire());
        let pending = class.acquire();
        tokio::pin!(pending);
        assert!(timeout(Duration::ZERO, &mut pending).await.is_err());
        class.set_class_rate(&global, 16, 6);
        timeout(Duration::from_millis(100), pending).await.unwrap();
        assert!(!class.try_acquire());
    }

    #[test]
    fn test_unlimited_always_true() {
        let rl = RateLimiter::new(0);
        for _ in 0..1000 {
            assert!(rl.try_acquire());
        }
    }
}
