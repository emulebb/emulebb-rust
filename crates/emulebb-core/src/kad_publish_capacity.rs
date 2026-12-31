//! Publication spends only a bounded share of the configured upload rate.
//! Control runs once per scheduler tick. It never changes wire fanout, the
//! per-IP tracker, interactive class limits, or the lifetime of an entry.
use super::{
    KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP as KEYWORD_BASE, KAD_PUBLISH_MAX_OUTBOUND_PPS as BASE_PPS,
    KAD_SHARED_FILE_PUBLISH_DHT_SEARCH_CAP as BASE_POOL, KAD_SHARED_FILE_PUBLISH_TICK_SECS as TICK,
    KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP as SOURCE_BASE, KadSharedPublishKind as Kind,
    kad_publish_diagnostics::KadPublishCoverage, kad_publish_schedule::PublishDemand,
};
use emulebb_kad_dht::{RpcObservabilitySnapshot, RpcWorkClass};
use emulebb_kad_proto::Ed2kHash;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// Charge work to the current tick. Keep the monotonic cadence through
/// ordinary scheduler jitter, but never replay missed publication bursts.
pub(super) fn next_tick(start: Instant, completed: Instant) -> Instant {
    let period = Duration::from_secs(TICK);
    let deadline = start + period;
    if completed >= deadline {
        completed + period
    } else {
        deadline
    }
}

/// A one-chunk publish traverses at least K contacts even at low fanout.
/// Reserve two extra lookup sends at high fanout. The RPC pacer charges
/// actual attempts, including retries and extra keyword chunks.
pub(super) fn estimated_packets(fanout: usize) -> usize {
    let stores = fanout.clamp(1, 32);
    stores + emulebb_kad_proto::constants::K.max(stores + 2)
}

// The existing class ceilings are interactive 4, source discovery 1 and maintenance 1.
pub(super) const FOREGROUND_PPS: u32 = 6;
const SOURCE_SECONDS: usize =
    super::kad_publish_schedule::KAD_SOURCE_REPUBLISH_INTERVAL.as_secs() as usize;
const KEYWORD_SECONDS: usize =
    super::kad_publish_schedule::KAD_KEYWORD_REPUBLISH_INTERVAL.as_secs() as usize;
const MAX_PPS: u32 = emulebb_kad_dht::PUBLICATION_WINDOW_PPS;
const MAX_SOURCE_STARTS: usize = 24;
const MAX_KEYWORD_STARTS: usize = 10;
const MAX_SOURCES: usize = 96;
const MAX_KEYWORDS: usize = 32;
const MAX_IDENTITIES: usize = 131_072;
const MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub pps: u32,
    source: usize,
    keyword: usize,
}

impl Limits {
    pub(super) fn for_host(resources: Option<(usize, u64)>) -> Self {
        let (cpus, bytes) = resources.unwrap_or_default();
        let (pps, source, keyword) = match (cpus, bytes / MIB) {
            (0..=1, _) | (_, 0..=767) => (BASE_PPS, SOURCE_BASE, KEYWORD_BASE),
            (2, _) | (_, 768..=1535) => (24, 12, 6),
            (3, _) | (_, 1536..=3071) => (96, 36, 12),
            _ => (MAX_PPS, MAX_SOURCES, MAX_KEYWORDS),
        };
        Self {
            pps,
            source,
            keyword,
        }
    }

    pub(super) fn searches(self) -> usize {
        // Notes keep their own slot. Leave more room for foreground work in
        // a larger pool, even when the publisher has filled every lane.
        if self.pps == BASE_PPS {
            BASE_POOL
        } else {
            self.source + self.keyword + 1 + 4
        }
    }

    fn for_pool(pool: usize) -> Self {
        // Only opt into a larger tier when the DHT provides room for it.
        for host in [(4, 4096 * MIB), (3, 2048 * MIB), (2, 1024 * MIB)] {
            let limits = Self::for_host(Some(host));
            if pool >= limits.searches() {
                return limits;
            }
        }
        Self::for_host(None)
    }
}

pub(super) fn reserved(pool: usize) -> usize {
    if pool <= 1 {
        0
    } else if pool > BASE_POOL {
        4
    } else {
        1
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Traffic {
    lookups: u64,
    stores: u64,
    deferrals: u64,
    foreground_packets: u64,
    foreground_wait_ms: u64,
}

impl From<&RpcObservabilitySnapshot> for Traffic {
    fn from(snapshot: &RpcObservabilitySnapshot) -> Self {
        let mut result = Self::default();
        for row in &snapshot.work_classes {
            match row.class {
                RpcWorkClass::Publish => {
                    result.lookups = row.lookup_datagrams;
                    result.stores = row.store_datagrams;
                    result.deferrals = row.destination_deferrals;
                }
                RpcWorkClass::Interactive | RpcWorkClass::Harvest => {
                    result.foreground_packets =
                        result.foreground_packets.saturating_add(row.sent_packets);
                    result.foreground_wait_ms = result
                        .foreground_wait_ms
                        .saturating_add(row.total_wait_millis);
                }
                RpcWorkClass::Maintenance => {}
            }
        }
        result
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Network {
    pub contacts: usize,
    pub operator_pps: u32,
    pub fanout: usize,
    pub pool: usize,
    pub upload_limit: u64,
    pub upload_rate: u64,
    pub traffic: Traffic,
}

#[derive(Debug)]
struct Window {
    start: Instant,
    files: HashMap<[u8; 16], u8>,
    attempted: [usize; 2],
    accepted: [usize; 2],
    truncated: bool,
}

impl Window {
    fn new(start: Instant) -> Self {
        Self {
            start,
            files: HashMap::new(),
            attempted: [0; 2],
            accepted: [0; 2],
            truncated: false,
        }
    }

    fn observe(&mut self, kind: Kind, hash: Ed2kHash, ack: bool) {
        let i = match kind {
            Kind::Source => 0,
            Kind::Keyword => 1,
            Kind::Notes => return,
        };
        if self.files.len() >= MAX_IDENTITIES && !self.files.contains_key(&hash.0) {
            self.truncated = true;
            return;
        }
        let state = self.files.entry(hash.0).or_default();
        let mask = 1 << (i * 2 + usize::from(ack));
        if *state & mask == 0 {
            if ack {
                self.accepted[i] += 1
            } else {
                self.attempted[i] += 1
            }
            *state |= mask;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Service {
    elapsed_ms: usize,
    replies: u32,
    failures: u32,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            elapsed_ms: 4000,
            replies: 0,
            failures: 0,
        }
    }
}

impl Service {
    fn observe(&mut self, elapsed: Duration, success: bool) {
        if success {
            self.replies = self.replies.saturating_add(1);
            // Completion is collected by the two-second loop. Growing the
            // slot count beyond the store timeout cannot improve throughput.
            let sample = elapsed.as_millis().clamp(250, 140_000) as usize;
            self.elapsed_ms = (7 * self.elapsed_ms + sample) / 8;
        } else {
            self.failures = self.failures.saturating_add(1);
        }
    }

    fn slots(&self, starts: usize) -> usize {
        starts
            .saturating_mul(self.elapsed_ms)
            .div_ceil(TICK as usize * 1000)
    }

    fn take_pressure(&mut self) -> bool {
        let bad = self.failures >= 2 && self.failures > self.replies / 3;
        self.replies = 0;
        self.failures = 0;
        bad
    }
}

#[derive(Debug)]
pub(super) struct Capacity {
    pub source_starts: usize,
    pub keyword_starts: usize,
    pub coverage: KadPublishCoverage,
    source: Service,
    keyword: Service,
    traffic: Traffic,
    // Carry fractional estimated work only. Neither remainder creates
    // transport credit, which is owned exclusively by the RPC pacers.
    packet_remainder: usize,
    source_remainder: usize,
    window: Window,
    cooldown: u8,
}

impl Default for Capacity {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl Capacity {
    fn new(now: Instant) -> Self {
        Self {
            source_starts: super::KAD_SOURCE_PUBLISH_BUDGET,
            keyword_starts: super::KAD_KEYWORD_PUBLISH_BUDGET,
            coverage: KadPublishCoverage {
                source_slots: SOURCE_BASE,
                keyword_slots: KEYWORD_BASE,
                publish_packets_per_second: BASE_PPS,
                ..Default::default()
            },
            source: Service::default(),
            keyword: Service::default(),
            traffic: Traffic::default(),
            packet_remainder: 0,
            source_remainder: 0,
            window: Window::new(now),
            cooldown: 0,
        }
    }

    pub(super) fn admitted(&mut self, kind: Kind, hash: Ed2kHash) {
        self.window.observe(kind, hash, false);
    }

    pub(super) fn completed(
        &mut self,
        kind: Kind,
        hashes: &[String],
        started: Instant,
        success: bool,
    ) {
        match kind {
            Kind::Source => self.source.observe(started.elapsed(), success),
            Kind::Keyword => self.keyword.observe(started.elapsed(), success),
            Kind::Notes => return,
        }
        if success && started >= self.window.start {
            for hash in hashes {
                if let Ok(id) = hash.parse() {
                    self.window.observe(kind, id, true);
                }
            }
        }
    }

    pub(super) fn slots(&self, kind: Kind) -> usize {
        match kind {
            Kind::Source => self.coverage.source_slots,
            Kind::Keyword => self.coverage.keyword_slots,
            Kind::Notes => super::KAD_NOTES_PUBLISH_IN_FLIGHT_CAP,
        }
    }

    pub(super) fn budget(&self) -> usize {
        self.coverage.source_slots + self.coverage.keyword_slots + self.slots(Kind::Notes)
    }

    /// Sample deltas before deriving the next allowance. A concentrated
    /// campaign cannot grow just because token waits made its RTT longer.
    fn pressure(&mut self, network: Network) -> bool {
        let previous = std::mem::replace(&mut self.traffic, network.traffic);
        let delta = |next: u64, prior: u64| next.saturating_sub(prior);
        let foreground = delta(self.traffic.foreground_packets, previous.foreground_packets);
        let wait = delta(self.traffic.foreground_wait_ms, previous.foreground_wait_ms);
        let sent = delta(self.traffic.lookups, previous.lookups)
            .saturating_add(delta(self.traffic.stores, previous.stores));
        let deferrals = delta(self.traffic.deferrals, previous.deferrals);
        let service_pressure = self.source.take_pressure() | self.keyword.take_pressure();
        service_pressure
            || (deferrals >= 2 && deferrals > sent / 5)
            || wait > foreground.max(1).saturating_mul(150)
            || (network.upload_limit > 0
                && network.upload_rate >= network.upload_limit - network.upload_limit / 10)
    }

    pub(super) fn adjust(
        &mut self,
        now: Instant,
        demand: PublishDemand,
        network: Network,
        active: bool,
    ) -> u32 {
        self.sample_demand(now, demand);
        let limits = Limits::for_pool(network.pool);
        let pressure = self.pressure(network);
        let source_due = demand.source_first.saturating_add(demand.source_overdue);
        let keyword_due = demand.keyword_first.saturating_add(demand.keyword_overdue);
        // An initial cohort needs some spare attempts to handle losses and
        // the tail of each sweep. A keyword start may serve up to 150 files.
        let wanted = |entries: usize, seconds: usize, weight: usize| {
            entries
                .saturating_mul(TICK as usize)
                .saturating_mul(weight)
                .div_ceil(seconds * 100)
                .max(1)
        };
        let sources = wanted(demand.eligible, SOURCE_SECONDS, 120);
        let keywords = wanted(demand.keyword_eligible, KEYWORD_SECONDS, 120);
        let due_sources = sources.min(source_due);
        let due_keywords = keywords.min(keyword_due);
        let per_start = estimated_packets(network.fanout);
        let packets = |starts: usize| {
            let count = starts.saturating_mul(per_start).div_ceil(TICK as usize);
            u32::try_from(count).unwrap_or(u32::MAX)
        };
        // At most 5% of the operator upload allowance in 1200-byte
        // datagrams, even if every packet is a full keyword chunk. An
        // unknown/unlimited rate has no measurable headroom to borrow.
        let wire = u32::try_from(network.upload_limit / (20 * 1200)).unwrap_or(u32::MAX);
        // Approximate the aggregate of the per-IP rolling budgets before
        // dispatch. Only the actual destination tracker may grant a send.
        let routes = u32::try_from(network.contacts / 12).unwrap_or(u32::MAX);
        let ceiling = network
            .operator_pps
            .min(limits.pps)
            .min(wire)
            .min(routes)
            .max(BASE_PPS);
        let work = demand
            .eligible
            .saturating_mul(per_start)
            .saturating_mul(24)
            .saturating_add(
                demand
                    .keyword_eligible
                    .saturating_mul(per_start)
                    .saturating_mul(5),
            );
        let scale_needed = work > SOURCE_SECONDS * 20 * BASE_PPS as usize;
        let scaled = scale_needed && limits.pps > BASE_PPS;
        let target = if !scaled {
            BASE_PPS
        } else if due_sources.saturating_add(due_keywords) == 0 && active {
            self.coverage.publish_packets_per_second
        } else {
            packets(due_sources.saturating_add(due_keywords)).max(BASE_PPS)
        };
        let last = self.coverage.publish_packets_per_second;
        let requested = if pressure {
            self.cooldown = 3;
            (last / 2).max(BASE_PPS)
        } else if self.cooldown != 0 {
            self.cooldown -= 1;
            last
        } else if target > last {
            last.saturating_add((last / 8).clamp(2, 8)).min(target)
        } else if active {
            last.saturating_sub((last / 8).max(1)).max(target)
        } else {
            target
        };
        let rate = requested.min(ceiling);
        // Allocate this tick's starts by due work. A held lane still gets
        // its baseline opportunity for an entry discovered during selection.
        self.apply_rate(rate, limits, due_sources, due_keywords, per_start);
        let pending = source_due > 0 || keyword_due > 0;
        let needs = packets(sources.saturating_add(keywords));
        let limited = scale_needed
            && (needs > ceiling
                || self.source.slots(sources) > limits.source
                || self.keyword.slots(keywords) > limits.keyword
                || (pending && (pressure || self.cooldown > 0)));
        let coverage = &mut self.coverage;
        coverage.capacity_limited = limited;
        coverage.operator_max_packets_per_second = network.operator_pps;
        coverage.effective_max_packets_per_second = ceiling;
        use super::kad_publish_diagnostics::KadPublishLimit;
        coverage.limiting_factor = if !limited {
            KadPublishLimit::None
        } else if pending && (pressure || self.cooldown > 0) {
            KadPublishLimit::Pressure
        } else if self.source.slots(sources) > limits.source
            || self.keyword.slots(keywords) > limits.keyword
        {
            KadPublishLimit::Slots
        } else if ceiling == MAX_PPS {
            KadPublishLimit::DestinationWindow
        } else if limits.pps == ceiling {
            KadPublishLimit::Host
        } else if network.operator_pps == ceiling {
            KadPublishLimit::Operator
        } else if wire.max(BASE_PPS) == ceiling {
            KadPublishLimit::Upload
        } else {
            KadPublishLimit::Contacts
        };
        coverage.lookup_datagrams = self.traffic.lookups;
        coverage.store_datagrams = self.traffic.stores;
        coverage.destination_deferrals = self.traffic.deferrals;
        rate
    }

    fn sample_demand(&mut self, now: Instant, demand: PublishDemand) {
        if now.saturating_duration_since(self.window.start).as_secs() >= SOURCE_SECONDS as u64 {
            self.window = Window::new(now);
        }
        let coverage = &mut self.coverage;
        coverage.eligible_files = demand.eligible;
        coverage.first_source_due = demand.source_first;
        coverage.overdue_sources = demand.source_overdue;
        coverage.first_keyword_due = demand.keyword_first;
        coverage.overdue_keywords = demand.keyword_overdue;
        coverage.max_source_overdue_millis = millis(demand.max_source_overdue);
        coverage.max_keyword_overdue_millis = millis(demand.max_keyword_overdue);
        coverage.index_complete = demand.complete;
        coverage.window_seconds = now.saturating_duration_since(self.window.start).as_secs();
    }

    /// An idle publisher keeps historical ACK counts until the end of the
    /// window, but no longer claims active demand or borrowed throughput.
    pub(super) fn pause(&mut self, now: Instant, operator_pps: u32, demand: PublishDemand) {
        self.sample_demand(now, demand);
        self.apply_rate(BASE_PPS, Limits::for_host(None), 0, 0, 1);
        self.coverage.operator_max_packets_per_second = operator_pps;
        self.coverage.effective_max_packets_per_second = BASE_PPS;
        self.coverage.capacity_limited = false;
        self.coverage.limiting_factor = Default::default();
    }

    fn apply_rate(
        &mut self,
        rate: u32,
        limits: Limits,
        sources: usize,
        keywords: usize,
        cost: usize,
    ) {
        if rate <= BASE_PPS {
            self.packet_remainder = 0;
            self.source_remainder = 0;
            self.source_starts = 1;
            self.keyword_starts = 1;
            self.coverage.source_slots = SOURCE_BASE;
            self.coverage.keyword_slots = KEYWORD_BASE;
            self.coverage.publish_packets_per_second = rate;
            return;
        }
        // Truncating 256/22 on every two-second tick would lose 5,727
        // opportunities in a five-hour window. Round across ticks instead.
        let per_tick = rate as usize * TICK as usize;
        let packets = per_tick + self.packet_remainder.min(cost - 1);
        let starts = packets / cost;
        self.packet_remainder = packets % cost;
        let total = sources.saturating_add(keywords).max(1);
        let share = starts
            .saturating_mul(sources)
            .saturating_add(self.source_remainder.min(total - 1));
        self.source_remainder = share % total;
        let assigned = (share / total).max(1).min(sources).min(MAX_SOURCE_STARTS);
        self.source_starts = assigned.max(1);
        self.keyword_starts = starts
            .saturating_sub(assigned)
            .min(keywords)
            .clamp(1, MAX_KEYWORD_STARTS);

        // WHY: A smaller rounded turn still overlaps earlier, larger turns.
        // Size slots for the high side of both packet and lane rounding so
        // those searches cannot crowd out starts already paid for this tick.
        // The start budgets above still govern admission.
        let peak = |due: usize, cap: usize| {
            per_tick
                .div_ceil(cost)
                .saturating_mul(due)
                .div_ceil(total)
                .min(due)
                .clamp(1, cap)
        };
        self.coverage.source_slots = self
            .source
            .slots(peak(sources, MAX_SOURCE_STARTS))
            .max(self.source_starts)
            .clamp(SOURCE_BASE, limits.source);
        self.coverage.keyword_slots = self
            .keyword
            .slots(peak(keywords, MAX_KEYWORD_STARTS))
            .max(self.keyword_starts)
            .clamp(KEYWORD_BASE, limits.keyword);
        self.coverage.publish_packets_per_second = rate;
    }

    pub(super) fn snapshot(&self) -> KadPublishCoverage {
        KadPublishCoverage {
            attempted_files: self.window.attempted[0],
            acknowledged_files: self.window.accepted[0],
            attempted_keyword_files: self.window.attempted[1],
            acknowledged_keyword_files: self.window.accepted[1],
            counts_truncated: self.window.truncated,
            ..self.coverage.clone()
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
