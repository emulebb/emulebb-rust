//! A gateway's epoch covers all transports on one admitted route.

use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail};

use crate::ProtocolVersion;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug)]
pub(super) struct Clock {
    pub instant: Instant,
    pub wall: SystemTime,
}

impl Clock {
    pub fn now() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn elapsed_since(self, earlier: Self) -> Option<Duration> {
        // Instant can pause during suspend. A clock regression makes the
        // elapsed interval unknowable and invalidates the earlier evidence.
        Some(
            self.instant
                .checked_duration_since(earlier.instant)?
                .max(self.wall.duration_since(earlier.wall).ok()?),
        )
    }

    pub fn remaining(self, budget: Duration) -> Duration {
        Self::now()
            .elapsed_since(self)
            .map_or(Duration::ZERO, |elapsed| budget.saturating_sub(elapsed))
    }

    pub fn deadline(self, granted: u32, now: Self) -> Result<Self> {
        let lifetime = Duration::from_secs(granted.into());
        if now
            .elapsed_since(self)
            .context("clock moved backwards during PCP/NAT-PMP request")?
            >= lifetime
        {
            bail!("PCP/NAT-PMP lease expired before confirmation");
        }
        Ok(Self {
            instant: self
                .instant
                .checked_add(lifetime)
                .context("lease exceeds monotonic clock range")?,
            wall: self
                .wall
                .checked_add(lifetime)
                .context("lease exceeds wall clock range")?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    version: ProtocolVersion,
    epoch: u32,
    at: Clock,
}

impl Sample {
    fn deltas(self, next: Self) -> Option<(i128, i128)> {
        let client = next.at.elapsed_since(self.at)?.as_secs();
        let server = i128::from(next.epoch) - i128::from(self.epoch);
        Some((client.into(), server))
    }

    fn reset(self, next: Self) -> bool {
        let Some((client, server)) = self.deltas(next) else {
            return true;
        };
        if next.version != self.version {
            return true;
        }
        match self.version {
            // RFC 6886 §3.6 is one-sided. Keep the fraction when comparing.
            ProtocolVersion::NatPmpV0 => (server + 2) * 8 < client * 7,
            // RFC 6887 §8.5 permits one second of packet reordering.
            ProtocolVersion::PcpV1 | ProtocolVersion::PcpV2 => {
                server < -1
                    || client + 2 < server - server / 16
                    || server + 2 < client - client / 16
            }
        }
    }

    fn too_fast(self, next: Self) -> bool {
        self.deltas(next)
            .is_some_and(|(client, server)| client + 2 < server - server / 16)
    }
}

#[derive(Debug)]
struct Gateway {
    ip: Ipv4Addr,
    current: Sample,
    retired: Option<Sample>,
    generation: u64,
}

// Limit address churn during route discovery. Eviction changes the token
// for absent gateways so old grants cannot match a forgotten baseline.
const MAX_GATEWAYS: usize = 8;

/// Keep one tracker for the route shared by the TCP and UDP clients.
/// Compare the owning gateway's generation after every tracked operation,
/// including errors. A reply can prove a restart even when mapping fails.
#[derive(Debug, Default)]
pub struct GatewayEpochs {
    recent: VecDeque<Gateway>,
    revision: u64,
    absent_generation: u64,
}

impl GatewayEpochs {
    /// The current generation of a gateway on this route, initially zero.
    #[must_use]
    pub fn generation(&self, server_ip: Ipv4Addr) -> u64 {
        self.recent
            .iter()
            .find(|g| g.ip == server_ip)
            .map_or(self.absent_generation, |g| g.generation)
    }

    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn observe(
        &mut self,
        ip: Ipv4Addr,
        version: ProtocolVersion,
        epoch: u32,
        at: Clock,
    ) -> Result<bool> {
        let sample = Sample { version, epoch, at };
        let Some(mut gateway) = self
            .recent
            .iter()
            .position(|g| g.ip == ip)
            .and_then(|pos| self.recent.remove(pos))
        else {
            if self.recent.len() == MAX_GATEWAYS {
                self.recent.pop_front();
                self.revision = self.revision.wrapping_add(1);
                self.absent_generation = self.revision;
            }
            self.recent.push_back(Gateway {
                ip,
                current: sample,
                retired: None,
                generation: self.absent_generation,
            });
            return Ok(false);
        };

        // A late reply from before a reset can look like a large forward
        // jump. Never let it overwrite a newly established baseline.
        let reset = gateway.current.reset(sample);
        if gateway.current.version == sample.version
            && (reset || gateway.current.too_fast(sample))
            && gateway
                .retired
                .is_some_and(|old| !old.reset(sample) && !old.too_fast(sample))
        {
            self.recent.push_back(gateway);
            bail!("delayed reply from superseded gateway epoch");
        }
        if reset {
            self.revision = self.revision.wrapping_add(1);
            gateway.generation = self.revision;
            gateway.retired = Some(gateway.current);
        }
        gateway.current = sample;
        self.recent.push_back(gateway);
        Ok(reset)
    }
}
