use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Tracks incoming Kad requests per IP and opcode family to detect flooding.
///
/// This mirrors the oracle `CPacketTracking::InTrackListIsAllowedPacket`
/// (`PacketTracking.cpp`): a continuous **token bucket** per (IP, opcode) rather
/// than a fixed counting window. Each bucket holds up to `MIN2MS(1)` (= one
/// window's worth of) millisecond-tokens; idle time refills tokens 1:1, and each
/// request spends `window / max_packets` tokens (i.e. `MIN2MS(1) / N` for the
/// oracle's N-per-minute budgets). A request whose post-spend balance is negative
/// is dropped. Only traffic with receiver-key proof spends the separate
/// punitive budget, whose balance below `-3 * cap` results in a ban.
/// Only request families are throttled here;
/// reply validation is handled by [`OutboundRequestTracker`].
pub struct PacketTracker {
    /// Per-(IP, bucket) token-bucket state.
    buckets: HashMap<PacketTrackerKey, PacketBucketState>,
    limits: HashMap<PacketTrackerBucket, PacketTrackerLimit>,
    default_limit: PacketTrackerLimit,
    /// IPs banned after a massive request flood (oracle
    /// `theApp.clientlist->AddBannedClient`), with the instant the ban lifts.
    /// While banned, every inbound Kad packet from the IP is dropped.
    banned_until: HashMap<IpAddr, Instant>,
}

/// How long a massive-flood ban holds an IP (oracle client-ban duration,
/// `CClientList::AddBannedClient` -> `CLIENTBANTIME` = 1 hour).
const MASSIVE_FLOOD_BAN: Duration = Duration::from_secs(60 * 60);
/// Aggregate bound for live buckets and bans between maintenance passes.
const MAX_TRACKER_ENTRIES: usize = 64 * 1024;

/// Continuous token-bucket state for one (IP, opcode) request stream (oracle
/// `TrackedRequestIn_Struct`).
#[derive(Debug, Clone, Copy)]
struct TokenBucketState {
    /// Remaining millisecond-tokens (oracle `m_tokens`); may go negative.
    tokens: i64,
    /// When this bucket was last charged (oracle `m_dwLatest`).
    last_tick: Instant,
}

impl TokenBucketState {
    fn spend(&mut self, now: Instant, cap: i64, cost: i64) -> i64 {
        let elapsed_ms =
            i64::try_from(now.duration_since(self.last_tick).as_millis()).unwrap_or(i64::MAX);
        self.tokens = self
            .tokens
            .saturating_add(elapsed_ms)
            .min(cap)
            .saturating_sub(cost);
        self.last_tick = now;
        self.tokens
    }
}

struct PacketBucketState {
    quota: TokenBucketState,
    attributed: TokenBucketState,
}

/// Flood-tracking key for one inbound packet family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketTrackerKey {
    /// Source IP that owns this budget.
    pub ip: IpAddr,
    /// Kad packet family that owns this budget.
    pub bucket: PacketTrackerBucket,
}

/// Inbound Kad request family with distinct oracle-shaped rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketTrackerBucket {
    /// `KADEMLIA2_BOOTSTRAP_REQ`.
    BootstrapReq,
    /// `KADEMLIA2_HELLO_REQ`.
    HelloReq,
    /// `KADEMLIA2_REQ`.
    FindNodeReq,
    /// Keyword searches use their own stock 3/min budget.
    SearchKeyReq,
    /// Source searches use their own stock 3/min budget.
    SearchSourceReq,
    /// Notes searches use their own stock 3/min budget.
    SearchNotesReq,
    /// Keyword publish requests use the eMule 4/min budget.
    PublishKeyReq,
    /// Source publish requests use the eMule 3/min budget.
    PublishSourceReq,
    /// Notes publish requests use the eMule 2/min budget.
    PublishNotesReq,
    /// Firewall-check requests share the oracle 2/min budget.
    FirewalledReq,
    /// Buddy lookup requests share the oracle 2/min budget.
    FindBuddyReq,
    /// Callback requests use the oracle 1/min budget.
    CallbackReq,
    /// Ping requests use the oracle 2/min budget.
    PingReq,
    /// Search responses keep the relaxed harvest budget used by the current runtime.
    SearchRes,
    /// Fallback bucket for any packet family not classified explicitly.
    Default,
}

impl PacketTrackerBucket {
    /// Stable human-readable label used in logs.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::BootstrapReq => "bootstrap_req",
            Self::HelloReq => "hello_req",
            Self::FindNodeReq => "find_node_req",
            Self::SearchKeyReq | Self::SearchSourceReq | Self::SearchNotesReq => "search_req",
            Self::PublishKeyReq => "publish_key_req",
            Self::PublishSourceReq => "publish_source_req",
            Self::PublishNotesReq => "publish_notes_req",
            Self::FirewalledReq => "firewalled_req",
            Self::FindBuddyReq => "find_buddy_req",
            Self::CallbackReq => "callback_req",
            Self::PingReq => "ping_req",
            Self::Default => "default",
            Self::SearchRes => "search_res",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PacketTrackerLimit {
    max_packets: u32,
    window: Duration,
}

impl PacketTrackerLimit {
    fn new(max_packets: u32, window: Duration) -> Self {
        Self {
            max_packets,
            window,
        }
    }
}

/// Result of recording one inbound Kad packet against a tracker bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketTrackerDecision {
    /// Oracle-shaped action for this packet after applying the current bucket budget.
    pub action: PacketTrackerAction,
    /// Whether the packet is still within the bucket's configured budget.
    pub allowed: bool,
    /// Number of packets observed for this bucket within the active window.
    pub observed_packets: u32,
    /// Maximum packets allowed for this bucket within the active window.
    pub max_packets: u32,
    /// Active rate-limit window used for the bucket.
    pub window: Duration,
}

/// Oracle-shaped disposition for one inbound tracked packet.
///
/// eMule uses a three-state return code in `PacketTracking.cpp`:
/// allow, ordinary flood drop, and massive-flood drop with higher punishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketTrackerAction {
    /// The packet stays within the configured per-bucket budget.
    Allow,
    /// The packet exceeded the ordinary bucket budget and should be dropped.
    Drop,
    /// The packet exceeded the oracle's "massive flood" threshold and should
    /// trigger the harsher contact-expiry path.
    MassiveDrop,
    /// No budget slot remains for a new source and packet family.
    CapacityDrop,
}

impl PacketTrackerAction {
    /// Stable machine-friendly label used in logs and JSONL dump output.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
            Self::MassiveDrop => "massive_drop",
            Self::CapacityDrop => "capacity_drop",
        }
    }
}

impl PacketTracker {
    /// Creates a tracker with oracle-shaped budgets for search/publish requests
    /// and configurable flood budgets for general traffic and `SEARCH_RES`.
    pub fn new(
        max_per_window: u32,
        search_res_max_per_window: u32,
        window: Duration,
        request_window: Duration,
    ) -> Self {
        let default_limit = PacketTrackerLimit::new(max_per_window, window);
        let limits = HashMap::from([
            (
                PacketTrackerBucket::BootstrapReq,
                PacketTrackerLimit::new(2, request_window),
            ),
            (
                PacketTrackerBucket::HelloReq,
                PacketTrackerLimit::new(3, request_window),
            ),
            (
                PacketTrackerBucket::FindNodeReq,
                PacketTrackerLimit::new(10, request_window),
            ),
            (
                PacketTrackerBucket::SearchKeyReq,
                PacketTrackerLimit::new(3, request_window),
            ),
            (
                PacketTrackerBucket::SearchSourceReq,
                PacketTrackerLimit::new(3, request_window),
            ),
            (
                PacketTrackerBucket::SearchNotesReq,
                PacketTrackerLimit::new(3, request_window),
            ),
            (
                PacketTrackerBucket::PublishKeyReq,
                PacketTrackerLimit::new(4, request_window),
            ),
            (
                PacketTrackerBucket::PublishSourceReq,
                PacketTrackerLimit::new(3, request_window),
            ),
            (
                PacketTrackerBucket::PublishNotesReq,
                PacketTrackerLimit::new(2, request_window),
            ),
            (
                PacketTrackerBucket::FirewalledReq,
                PacketTrackerLimit::new(2, request_window),
            ),
            (
                PacketTrackerBucket::FindBuddyReq,
                PacketTrackerLimit::new(2, request_window),
            ),
            (
                PacketTrackerBucket::CallbackReq,
                PacketTrackerLimit::new(1, request_window),
            ),
            (
                PacketTrackerBucket::PingReq,
                PacketTrackerLimit::new(2, request_window),
            ),
            (
                PacketTrackerBucket::SearchRes,
                PacketTrackerLimit::new(search_res_max_per_window, window),
            ),
        ]);
        Self {
            buckets: HashMap::new(),
            limits,
            default_limit,
            banned_until: HashMap::new(),
        }
    }

    /// Whether `ip` is currently flood-banned (oracle banned-client check). A
    /// banned IP's packets are dropped before any per-bucket accounting.
    #[must_use]
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.banned_until
            .get(&ip)
            .is_some_and(|&until| Instant::now() < until)
    }

    /// Record an incoming packet from this IP against its token bucket and return
    /// the oracle-shaped decision. Mirrors `InTrackListIsAllowedPacket`: refill by
    /// elapsed time (capped at the bucket cap), spend the per-packet cost, then
    /// drop on a negative balance. Use this path when no receiver proof is available.
    pub fn record_and_check(&mut self, key: PacketTrackerKey) -> PacketTrackerDecision {
        self.record_with_attribution(key, false)
    }

    /// Charge the quota and, when proven by the receiver key, the ban budget.
    pub fn record_with_attribution(
        &mut self,
        key: PacketTrackerKey,
        receiver_key_valid: bool,
    ) -> PacketTrackerDecision {
        self.record_with_attribution_at(key, Instant::now(), receiver_key_valid)
    }

    /// [`record_with_attribution`](Self::record_with_attribution) with an explicit `now`, so
    /// token-refill behavior can be exercised deterministically in tests without
    /// wall-clock sleeps (which flake under CI scheduling jitter).
    fn record_with_attribution_at(
        &mut self,
        key: PacketTrackerKey,
        now: Instant,
        receiver_key_valid: bool,
    ) -> PacketTrackerDecision {
        let limit = self.limit_for_bucket(key.bucket);
        let cap = bucket_cap_ms(limit);
        let cost = per_packet_token_cost_ms(limit);
        let massive_floor = cap.saturating_mul(-3);

        if let Some(&until) = self.banned_until.get(&key.ip) {
            if now < until {
                return PacketTrackerDecision {
                    action: PacketTrackerAction::MassiveDrop,
                    allowed: false,
                    observed_packets: 0,
                    max_packets: limit.max_packets,
                    window: limit.window,
                };
            }
            self.banned_until.remove(&key.ip);
        }
        // WHY: fresh source tuples must not allocate past the shared bound
        // or evict tracked traffic and active bans. Maintenance reclaims slots.
        if self.buckets.len() + self.banned_until.len() >= MAX_TRACKER_ENTRIES
            && !self.buckets.contains_key(&key)
        {
            return PacketTrackerDecision {
                action: PacketTrackerAction::CapacityDrop,
                allowed: false,
                observed_packets: 0,
                max_packets: limit.max_packets,
                window: limit.window,
            };
        }

        let full = TokenBucketState {
            tokens: cap,
            last_tick: now,
        };
        let state = self.buckets.entry(key).or_insert(PacketBucketState {
            quota: full,
            attributed: full,
        });

        // WHY: unverified packets can exhaust the rate limit. They must not
        // prime a ban or routing expiry for the next verified packet.
        let tokens = state.quota.spend(now, cap, cost);
        state.quota.tokens = tokens.max(massive_floor);
        let massive = receiver_key_valid && state.attributed.spend(now, cap, cost) < massive_floor;
        let action = if massive {
            // Replace the triggering bucket with its ban even at capacity.
            self.buckets.remove(&key);
            self.banned_until.insert(key.ip, now + MASSIVE_FLOOD_BAN);
            PacketTrackerAction::MassiveDrop
        } else if tokens < 0 {
            PacketTrackerAction::Drop
        } else {
            PacketTrackerAction::Allow
        };
        PacketTrackerDecision {
            action,
            allowed: matches!(action, PacketTrackerAction::Allow),
            // Surface the token balance as a signed millisecond deficit/credit for
            // diagnostics. `observed_packets`/`max_packets` are retained for the
            // dump schema: report the remaining whole-packet allowance and the
            // per-window budget.
            observed_packets: max_u32(0, cap.saturating_sub(tokens) / cost.max(1)),
            max_packets: limit.max_packets,
            window: limit.window,
        }
    }

    /// Prune idle buckets (call periodically to prevent memory growth). A bucket
    /// that has been idle long enough to fully refill past its cap carries no
    /// deficit and can be dropped.
    pub fn prune(&mut self) {
        self.prune_at(Instant::now());
    }

    fn prune_at(&mut self, now: Instant) {
        let limits = &self.limits;
        let default_limit = self.default_limit;
        self.buckets.retain(|key, state| {
            let limit = limits.get(&key.bucket).copied().unwrap_or(default_limit);
            let cap = bucket_cap_ms(limit);
            // Idle for >= one full refill window since last charge: the bucket
            // would be back at its cap, so it holds no state worth keeping.
            now.duration_since(state.quota.last_tick) < Duration::from_millis(cap.max(0) as u64)
        });
        // Drop expired flood bans.
        self.banned_until.retain(|_, until| now < *until);
    }

    fn limit_for_bucket(&self, bucket: PacketTrackerBucket) -> PacketTrackerLimit {
        self.limits
            .get(&bucket)
            .copied()
            .unwrap_or(self.default_limit)
    }
}

/// The token-bucket cap in milliseconds (oracle `MIN2MS(1)` = one window's worth
/// of tokens). Generalised to the bucket's configured window so non-minute
/// buckets keep the same "one window of credit" semantics.
fn bucket_cap_ms(limit: PacketTrackerLimit) -> i64 {
    i64::try_from(limit.window.as_millis()).unwrap_or(i64::MAX)
}

/// Per-packet token cost (oracle `MIN2MS(1) / N` for an N-per-window budget).
fn per_packet_token_cost_ms(limit: PacketTrackerLimit) -> i64 {
    let cap = bucket_cap_ms(limit);
    let max_packets = i64::from(limit.max_packets.max(1));
    (cap / max_packets).max(1)
}

const fn max_u32(a: u32, b: i64) -> u32 {
    if b < a as i64 { a } else { b as u32 }
}

mod outbound;
pub use outbound::OutboundRequestTracker;

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Existing threshold fixtures exercise traffic whose source is verified.
    impl PacketTracker {
        fn record_and_check_at(
            &mut self,
            key: PacketTrackerKey,
            now: Instant,
        ) -> PacketTrackerDecision {
            self.record_with_attribution_at(key, now, true)
        }
    }

    fn parse_ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn key(ip: &str, bucket: PacketTrackerBucket) -> PacketTrackerKey {
        PacketTrackerKey {
            ip: parse_ip(ip),
            bucket,
        }
    }

    // Diagnostic for #282. Synthetic times drive expiry, while the measurements
    // use the actual clock. No network, test timeout or latency threshold.
    #[test]
    fn measure_tracker_sweep_and_waiting_receive_accounting() {
        use parking_lot::Mutex;
        use std::sync::mpsc;

        fn summary(mut values: Vec<Duration>) -> String {
            values.sort_unstable();
            let quantile = |q: usize| values[(q * values.len()).div_ceil(100) - 1].as_nanos();
            format!(
                "p50={} p95={} max={}",
                quantile(50),
                quantile(95),
                quantile(100)
            )
        }

        fn sample(population: usize, half_expired: bool) -> (Duration, Duration, Duration) {
            let mut tracker =
                PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
            let first = Instant::now();
            let fresh = first + Duration::from_secs(59);
            let prune = first + Duration::from_secs(60);
            let banned = key("192.0.2.1", PacketTrackerBucket::CallbackReq);
            for _ in 0..5 {
                tracker.record_and_check_at(banned, first);
            }
            assert!(tracker.is_banned(banned.ip));
            let source = |index: usize| PacketTrackerKey {
                ip: std::net::Ipv4Addr::from(0x0A00_0000 + u32::try_from(index).unwrap()).into(),
                bucket: PacketTrackerBucket::SearchSourceReq,
            };
            for i in 1..population {
                assert!(tracker.record_and_check_at(source(i), first).allowed);
                if !half_expired || i % 2 == 1 {
                    assert!(tracker.record_and_check_at(source(i), fresh).allowed);
                }
            }
            assert_eq!(
                tracker.buckets.len() + tracker.banned_until.len(),
                population
            );
            if population == MAX_TRACKER_ENTRIES {
                assert_eq!(
                    tracker
                        .record_and_check_at(source(population), fresh)
                        .action,
                    PacketTrackerAction::CapacityDrop
                );
            }
            let lock = Mutex::new(tracker);
            let account = |key: PacketTrackerKey| {
                assert!(!lock.lock().is_banned(key.ip));
                assert!(
                    lock.lock()
                        .record_with_attribution_at(key, prune, true)
                        .allowed
                );
            };
            let (hold, contended) = std::thread::scope(|s| {
                let (tx, rx) = mpsc::channel();
                let mut maintenance = lock.lock();
                let consumer = s.spawn(move || {
                    let begin = Instant::now();
                    tx.send(()).unwrap();
                    account(source(1));
                    begin.elapsed()
                });
                rx.recv().unwrap();
                let begin = Instant::now();
                maintenance.prune_at(prune);
                let hold = begin.elapsed();
                drop(maintenance);
                (hold, consumer.join().unwrap())
            });
            let begin = Instant::now();
            account(source(3));
            let uncontended = begin.elapsed();
            let mut tracker = lock.into_inner();
            assert!(tracker.is_banned(banned.ip));
            let survivors = if half_expired {
                population / 2
            } else {
                population - 1
            };
            assert_eq!(tracker.buckets.len(), survivors);
            for i in 1..population {
                assert_eq!(
                    tracker.buckets.contains_key(&source(i)),
                    !half_expired || i % 2 == 1
                );
            }
            tracker.prune_at(prune + Duration::from_secs(60));
            assert!(tracker.buckets.is_empty());
            assert_eq!(tracker.banned_until.len(), 1);
            tracker.prune_at(first + MASSIVE_FLOOD_BAN);
            assert!(tracker.banned_until.is_empty());
            (hold, contended, uncontended)
        }

        for population in [4096, MAX_TRACKER_ENTRIES] {
            for half_expired in [false, true] {
                for _ in 0..4 {
                    sample(population, half_expired);
                }
                let mut waits = Vec::new();
                let mut sweeps = Vec::new();
                let mut controls = Vec::new();
                for _ in 0..64 {
                    let (hold, wait, control) = sample(population, half_expired);
                    assert!(hold <= wait);
                    sweeps.push(hold);
                    waits.push(wait);
                    controls.push(control);
                }
                println!(
                    "tracker samples=64 entries={population} mixed={half_expired} ns sweep({}) waiting({}) control({})",
                    summary(sweeps),
                    summary(waits),
                    summary(controls)
                );
            }
        }
    }

    #[test]
    fn distinct_source_churn_bounds_tracking_without_discarding_bans() {
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
        let now = Instant::now();
        let flood = key("192.0.2.2", PacketTrackerBucket::CallbackReq);
        assert!(tracker.record_and_check_at(flood, now).allowed);
        for offset in 1..MAX_TRACKER_ENTRIES {
            let ip = std::net::Ipv4Addr::from(0x0A00_0000 + u32::try_from(offset).unwrap());
            assert!(
                tracker
                    .record_and_check_at(
                        PacketTrackerKey {
                            ip: ip.into(),
                            ..flood
                        },
                        now
                    )
                    .allowed
            );
        }
        let newcomer = key("192.0.2.3", PacketTrackerBucket::CallbackReq);
        assert_eq!(
            tracker.record_and_check_at(newcomer, now).action,
            PacketTrackerAction::CapacityDrop
        );
        for _ in 0..3 {
            assert_eq!(
                tracker.record_and_check_at(flood, now).action,
                PacketTrackerAction::Drop
            );
        }
        assert_eq!(
            tracker.record_and_check_at(flood, now).action,
            PacketTrackerAction::MassiveDrop
        );
        assert_eq!(
            tracker.buckets.len() + tracker.banned_until.len(),
            MAX_TRACKER_ENTRIES
        );
        assert_eq!(
            tracker.record_and_check_at(newcomer, now).action,
            PacketTrackerAction::CapacityDrop
        );

        let after_window = now + Duration::from_secs(60);
        tracker.prune_at(after_window);
        assert!(tracker.buckets.is_empty());
        assert_eq!(
            tracker.record_and_check_at(flood, after_window).action,
            PacketTrackerAction::MassiveDrop
        );
        assert!(tracker.record_and_check_at(newcomer, after_window).allowed);
        tracker.prune_at(now + MASSIVE_FLOOD_BAN);
        assert!(tracker.banned_until.is_empty());
        assert!(
            tracker
                .record_and_check_at(flood, now + MASSIVE_FLOOD_BAN)
                .allowed
        );
    }

    #[test]
    fn every_same_tick_packet_spends_its_oracle_bucket_budget() {
        use PacketTrackerBucket::*;

        for (bucket, budget) in [
            (BootstrapReq, 2),
            (HelloReq, 3),
            (FindNodeReq, 10),
            (SearchKeyReq, 3),
            (SearchSourceReq, 3),
            (SearchNotesReq, 3),
            (PublishKeyReq, 4),
            (PublishSourceReq, 3),
            (PublishNotesReq, 2),
            (FirewalledReq, 2),
            (FindBuddyReq, 2),
            (CallbackReq, 1),
            (PingReq, 2),
            (SearchRes, 50),
            (Default, 20),
        ] {
            let mut tracker =
                PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
            let key = key("192.0.2.1", bucket);
            let now = Instant::now();
            for packet in 1..=4 * budget + 1 {
                let decision = tracker.record_and_check_at(key, now);
                let expected = if packet <= budget {
                    PacketTrackerAction::Allow
                } else if packet <= 4 * budget {
                    PacketTrackerAction::Drop
                } else {
                    PacketTrackerAction::MassiveDrop
                };
                assert_eq!(decision.action, expected, "{bucket:?}, packet {packet}");
                assert_eq!(decision.observed_packets, packet, "{bucket:?}");
            }
            assert!(tracker.is_banned(key.ip), "{bucket:?}");
        }
    }

    #[test]
    fn test_normal_traffic_passes() {
        let mut tracker =
            PacketTracker::new(10, 100, Duration::from_secs(1), Duration::from_secs(60));
        let addr = key("1.2.3.4", PacketTrackerBucket::Default);
        for _ in 0..10 {
            assert!(tracker.record_and_check(addr).allowed);
        }
    }

    #[test]
    fn test_flood_over_limit_blocked() {
        let mut tracker =
            PacketTracker::new(5, 100, Duration::from_secs(1), Duration::from_secs(60));
        let addr = key("1.2.3.4", PacketTrackerBucket::Default);
        // First 5 pass
        for _ in 0..5 {
            assert!(tracker.record_and_check(addr).allowed);
        }
        // 6th and beyond are blocked
        assert!(!tracker.record_and_check(addr).allowed);
        assert!(!tracker.record_and_check(addr).allowed);
    }

    #[test]
    fn test_window_reset() {
        // Use a very short window to test expiry
        let mut tracker =
            PacketTracker::new(2, 100, Duration::from_millis(50), Duration::from_secs(60));
        let addr = key("5.6.7.8", PacketTrackerBucket::Default);
        assert!(tracker.record_and_check(addr).allowed);
        assert!(tracker.record_and_check(addr).allowed);
        assert!(!tracker.record_and_check(addr).allowed); // over limit

        // Wait for window to expire
        std::thread::sleep(Duration::from_millis(60));

        // Window should be reset — packets allowed again
        assert!(tracker.record_and_check(addr).allowed);
    }

    #[test]
    fn test_search_res_uses_higher_limit_than_default_bucket() {
        let mut tracker =
            PacketTracker::new(5, 50, Duration::from_secs(1), Duration::from_secs(60));
        let default_key = key("1.2.3.4", PacketTrackerBucket::FindNodeReq);
        let search_res_key = key("1.2.3.4", PacketTrackerBucket::SearchRes);

        for _ in 0..10 {
            assert!(tracker.record_and_check(default_key).allowed);
        }
        assert!(!tracker.record_and_check(default_key).allowed);

        for _ in 0..50 {
            assert!(tracker.record_and_check(search_res_key).allowed);
        }
        assert!(!tracker.record_and_check(search_res_key).allowed);
    }

    #[test]
    fn test_search_requests_use_oracle_minute_budget() {
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(1));
        let search_key = key("1.2.3.4", PacketTrackerBucket::SearchKeyReq);

        for _ in 0..3 {
            assert!(tracker.record_and_check(search_key).allowed);
        }
        let decision = tracker.record_and_check(search_key);
        assert!(!decision.allowed);
        assert_eq!(decision.max_packets, 3);
        assert_eq!(decision.window, Duration::from_secs(1));
    }

    #[test]
    fn test_publish_buckets_have_distinct_limits() {
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
        let publish_key = key("1.2.3.4", PacketTrackerBucket::PublishKeyReq);
        let publish_source = key("1.2.3.4", PacketTrackerBucket::PublishSourceReq);
        let publish_notes = key("1.2.3.4", PacketTrackerBucket::PublishNotesReq);

        for _ in 0..4 {
            assert!(tracker.record_and_check(publish_key).allowed);
        }
        assert!(!tracker.record_and_check(publish_key).allowed);

        for _ in 0..3 {
            assert!(tracker.record_and_check(publish_source).allowed);
        }
        assert!(!tracker.record_and_check(publish_source).allowed);

        for _ in 0..2 {
            assert!(tracker.record_and_check(publish_notes).allowed);
        }
        assert!(!tracker.record_and_check(publish_notes).allowed);
    }

    #[test]
    fn test_massive_flood_uses_oracle_four_x_threshold() {
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
        let publish_key = key("1.2.3.4", PacketTrackerBucket::PublishKeyReq);

        for _ in 0..4 {
            let decision = tracker.record_with_attribution(publish_key, true);
            assert_eq!(decision.action, PacketTrackerAction::Allow);
        }

        let ordinary_drop = tracker.record_with_attribution(publish_key, true);
        assert_eq!(ordinary_drop.action, PacketTrackerAction::Drop);

        for _ in 0..11 {
            let _ = tracker.record_with_attribution(publish_key, true);
        }

        let massive_drop = tracker.record_with_attribution(publish_key, true);
        assert_eq!(massive_drop.action, PacketTrackerAction::MassiveDrop);
    }

    #[test]
    fn test_request_buckets_follow_oracle_minute_limits() {
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));

        for _ in 0..2 {
            assert!(
                tracker
                    .record_and_check(key("1.2.3.4", PacketTrackerBucket::BootstrapReq))
                    .allowed
            );
        }
        assert!(
            !tracker
                .record_and_check(key("1.2.3.4", PacketTrackerBucket::BootstrapReq))
                .allowed
        );

        for _ in 0..2 {
            assert!(
                tracker
                    .record_and_check(key("1.2.3.5", PacketTrackerBucket::PingReq))
                    .allowed
            );
        }
        assert!(
            !tracker
                .record_and_check(key("1.2.3.5", PacketTrackerBucket::PingReq))
                .allowed
        );

        assert!(
            tracker
                .record_and_check(key("1.2.3.6", PacketTrackerBucket::CallbackReq))
                .allowed
        );
        assert!(
            !tracker
                .record_and_check(key("1.2.3.6", PacketTrackerBucket::CallbackReq))
                .allowed
        );
    }

    #[test]
    fn token_bucket_refills_continuously_after_partial_idle() {
        // Short window so the refill is observable: max 2 per 100ms -> cap 100ms,
        // cost 50ms. Deterministic injected instants (no wall-clock sleep) so the
        // refill math is exact and cannot flake under CI scheduling jitter.
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_millis(100));
        let addr = key("9.9.9.9", PacketTrackerBucket::BootstrapReq);
        let t0 = Instant::now();
        // Spend the whole bucket at one instant, with no refill. Fresh call holds 50;
        // then 50 -> 0 (allowed), then 0 -> -50 (dropped).
        assert!(tracker.record_and_check_at(addr, t0).allowed);
        assert!(tracker.record_and_check_at(addr, t0).allowed);
        assert!(!tracker.record_and_check_at(addr, t0).allowed);
        // Idle 130ms: refills 130ms (min-capped at the 100ms cap) over the -50
        // deficit -> tokens = min(-50+130,100)-50 = 30 >= 0, so one packet is
        // allowed again (continuous refill, not a hard window reset).
        let t1 = t0 + Duration::from_millis(130);
        assert!(tracker.record_and_check_at(addr, t1).allowed);
        // A follow-up at the same instant sees tokens 30 -> -20, so it drops (the deficit
        // is continuous, not reset to a full window).
        assert!(!tracker.record_and_check_at(addr, t1).allowed);
    }

    #[test]
    fn prune_drops_idle_buckets_and_expired_bans() {
        // Short request window so an idle BootstrapReq bucket fully refills (and
        // becomes prunable) within a unit-test sleep.
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_millis(50));
        let addr = key("4.3.2.1", PacketTrackerBucket::BootstrapReq);
        let _ = tracker.record_and_check(addr);
        // A flood ban already in the past must be dropped by prune.
        let banned_ip = parse_ip("9.9.9.9");
        tracker
            .banned_until
            .insert(banned_ip, Instant::now() - Duration::from_secs(1));
        // Fresh state survives an immediate prune.
        tracker.prune();
        assert_eq!(tracker.buckets.len(), 1, "fresh bucket must survive prune");
        // Idle past the full-refill window, then prune sheds bucket and ban.
        std::thread::sleep(Duration::from_millis(70));
        tracker.prune();
        assert!(tracker.buckets.is_empty(), "idle bucket must be pruned");
        assert!(
            tracker.banned_until.is_empty(),
            "expired ban must be pruned"
        );
    }

    #[test]
    fn token_bucket_bans_at_massive_flood_threshold() {
        // CallbackReq: 1 per minute -> cap 60000ms, cost 60000ms. The massive
        // threshold is tokens < -3*cap = -180000, reached once the deficit
        // exceeds three full windows.
        let mut tracker =
            PacketTracker::new(20, 50, Duration::from_secs(1), Duration::from_secs(60));
        let addr = key("8.8.8.8", PacketTrackerBucket::CallbackReq);
        // Packet 1: starts at cap-cost = 0 -> Allow.
        assert_eq!(
            tracker.record_with_attribution(addr, true).action,
            PacketTrackerAction::Allow
        );
        // Packets 2..=4: tokens go -60000, -120000, -180000. -180000 is NOT
        // strictly below -180000, so still an ordinary drop.
        for _ in 0..3 {
            assert_eq!(
                tracker.record_with_attribution(addr, true).action,
                PacketTrackerAction::Drop
            );
        }
        // Packet 5: tokens -240000 < -180000 -> massive flood, ban the IP.
        assert_eq!(
            tracker.record_with_attribution(addr, true).action,
            PacketTrackerAction::MassiveDrop
        );
        // The IP is now flood-banned (oracle AddBannedClient), so further
        // inbound packets from it are dropped wholesale by is_banned.
        assert!(tracker.is_banned(addr.ip));
        assert!(!tracker.is_banned(parse_ip("8.8.4.4")));
    }
}
