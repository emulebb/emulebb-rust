//! Bound native gateway work independently of the application's Tokio runtime.
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Mutex,
};

use anyhow::{Context, Result, anyhow};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::NatConfig;

// A gateway may trickle a response indefinitely. The native read timeout
// covers one read, not the entire exchange. Do not queue more calls behind it.
// One call per gateway, with a process limit across route changes and hosts.
const MAX_WORKERS: usize = 4;
static ACTIVE: Mutex<Vec<Gateway>> = Mutex::new(Vec::new());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Gateway {
    Discovery(Option<Ipv4Addr>),
    Direct(Ipv4Addr),
    Endpoint(SocketAddrV4),
}

impl Gateway {
    fn conflicts(self, other: Self) -> bool {
        match (self, other) {
            (Self::Discovery(a), Self::Discovery(b)) => a.is_none() || b.is_none() || a == b,
            // Automatic discovery could select the same direct gateway.
            (Self::Discovery(_), Self::Direct(_)) | (Self::Direct(_), Self::Discovery(_)) => true,
            (Self::Direct(ip), Self::Endpoint(addr)) | (Self::Endpoint(addr), Self::Direct(ip)) => {
                ip == *addr.ip()
            }
            _ => self == other,
        }
    }

    pub(super) fn for_config(config: &NatConfig) -> Result<Self> {
        let Some(value) = &config.igd_ip else {
            return Ok(Self::Discovery(
                config.bind_ip.as_ref().and_then(|ip| ip.parse().ok()),
            ));
        };
        if let Ok(ip) = value.parse() {
            return Ok(Self::Direct(ip));
        }
        // The saved igdIp setting stays IPv4-only. An in-process loopback
        // adapter can supply its OS-assigned port without reserving TCP 1900.
        if let Ok(addr) = value.parse::<SocketAddrV4>()
            && addr.ip().is_loopback()
            && addr.port() != 0
        {
            return Ok(Self::Endpoint(addr));
        }
        Err(anyhow!("nat.igdIp must be an IPv4 address"))
    }
}

#[derive(Debug)]
pub(crate) struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UPnP gateway worker busy")
    }
}
impl std::error::Error for Busy {}

struct Claim(Gateway);

impl Claim {
    fn acquire(key: Gateway) -> Result<Self> {
        let mut active = ACTIVE
            .lock()
            .map_err(|_| anyhow!("UPnP worker registry poisoned"))?;
        if active.len() >= MAX_WORKERS || active.iter().any(|other| key.conflicts(*other)) {
            return Err(Busy.into());
        }
        active.push(key);
        Ok(Self(key))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        ACTIVE
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .retain(|key| *key != self.0);
    }
}

pub(super) async fn call<T: Send + 'static>(
    config: &NatConfig,
    lost: &CancellationToken,
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    super::route_available(lost)?;
    let claim = Claim::acquire(Gateway::for_config(config)?)?;
    let (tx, rx) = oneshot::channel();
    // Only the native request, route fence and ownership ledger cross this
    // boundary. Never transfer profile handles, database work or runtime tasks.
    let _worker = std::thread::Builder::new()
        .name("emulebb-upnp".into())
        .spawn(move || {
            let result = operation();
            // A synchronous release may follow immediately upon receiving the result.
            drop(claim);
            let _ = tx.send(result);
        })
        .context("start native UPnP worker")?;
    // On runtime cancellation no further native add or delete may be issued.
    // A retired route releases async waiters immediately. The worker retains
    // its claim until the native call has really returned.
    let revoke = lost.clone().drop_guard();
    let result = tokio::select! {
        biased;
        () = lost.cancelled() => Err(anyhow!("UPnP route retired")),
        received = rx => received.context("native UPnP worker exited without a result")?,
    };
    let _ = revoke.disarm();
    result
}
