//! Read a local assignment without enabling a second mapping manager.
//! The data is an instruction to bind. It is never reachability evidence.

use std::{
    io::{self, Read},
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use emulebb_core::AssignmentStatus;
use emulebb_settings::product::ForwardedPortSource;
use reqwest::{Client, StatusCode, header::HeaderValue};
use serde::Deserialize;
use tokio::{sync::Semaphore, time::Instant};

const CONTROL_PORT: u16 = 8000;
const INPUT_LIMIT: usize = 1024;
const READ_BUDGET: Duration = Duration::from_secs(3);
const CONTROL_VALIDITY: Duration = Duration::from_secs(30);
const MAX_FILE_VALIDITY_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Assignment {
    pub port: NonZeroU16,
    validity: Option<Validity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FileAssignment {
    port: NonZeroU16,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Validity {
    issued: u64,
    expires: u64,
}

#[derive(Deserialize)]
struct ControlResponse {
    #[serde(default, deserialize_with = "declared_port")]
    port: Option<u16>,
    #[serde(default, deserialize_with = "declared_ports")]
    ports: Option<Vec<u16>>,
}

// An omitted legacy field is acceptable. An explicit null list is
// equivalent to an empty list, never corroboration of a nonzero port.
fn declared_port<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    u16::deserialize(d).map(Some)
}

fn declared_ports<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<u16>>, D::Error> {
    Option::<Vec<u16>>::deserialize(d).map(|ports| Some(ports.unwrap_or_default()))
}

fn parse_control(body: &[u8]) -> Result<Assignment, AssignmentStatus> {
    use AssignmentStatus::{Invalid, Missing};
    // v3 mirrors the first port for older readers. Reject ambiguous
    // lists and disagreeing declarations instead of guessing a port.
    let data: ControlResponse = serde_json::from_slice(body).map_err(|_| Invalid)?;
    let port = match (data.port, data.ports.as_deref()) {
        (Some(first), Some([only])) if first == *only => first,
        (None, Some([only])) => *only,
        (Some(first), None) => first,
        (None, None) | (None | Some(0), Some([])) => return Err(Missing),
        _ => return Err(Invalid),
    };
    Ok(Assignment {
        port: NonZeroU16::new(port).ok_or(Missing)?,
        validity: None,
    })
}

fn parse_file(body: &[u8]) -> Result<Assignment, AssignmentStatus> {
    let value: FileAssignment =
        serde_json::from_slice(body).map_err(|_| AssignmentStatus::Invalid)?;
    let issued = value.issued_at_unix_ms;
    let expires = value.expires_at_unix_ms;
    if expires <= issued || expires - issued > MAX_FILE_VALIDITY_MS {
        return Err(AssignmentStatus::Invalid);
    }
    Ok(Assignment {
        port: value.port,
        validity: Some(Validity { issued, expires }),
    })
}

fn file_error(error: io::Error) -> AssignmentStatus {
    match error.kind() {
        io::ErrorKind::NotFound => AssignmentStatus::Missing,
        io::ErrorKind::PermissionDenied => AssignmentStatus::Unauthorized,
        _ => AssignmentStatus::Invalid,
    }
}

fn read_input(dir: &Path, secret: bool) -> Result<Vec<u8>, AssignmentStatus> {
    use AssignmentStatus::Invalid;
    if !std::fs::symlink_metadata(dir).map_err(file_error)?.is_dir() {
        return Err(Invalid);
    }
    let path = dir.join(if secret {
        "gluetun-api-key"
    } else {
        "lease.json"
    });
    if !std::fs::symlink_metadata(&path)
        .map_err(file_error)?
        .is_file()
    {
        return Err(Invalid);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(file_error)?;
    let meta = file.metadata().map_err(file_error)?;
    if !meta.is_file() || meta.len() > INPUT_LIMIT as u64 {
        return Err(Invalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & (if secret { 0o077 } else { 0o022 }) != 0 {
            return Err(AssignmentStatus::Unauthorized);
        }
    }
    let mut bytes = Vec::new();
    file.take(INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(file_error)?;
    if bytes.is_empty() || bytes.len() > INPUT_LIMIT {
        return Err(Invalid);
    }
    Ok(bytes)
}

pub(super) struct Reader {
    source: ForwardedPortSource,
    directory: PathBuf,
    rest_port: u16,
    control: Option<Client>,
    control_address: SocketAddrV4,
    // A slow filesystem must not accumulate detached blocking reads.
    file_gate: Arc<Semaphore>,
}

impl Reader {
    pub fn new(source: ForwardedPortSource, profile: &Path, rest_port: u16) -> Self {
        let control = if source == ForwardedPortSource::Gluetun {
            Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(0)
                .http1_only()
                .timeout(READ_BUDGET)
                .build()
                .ok()
        } else {
            None
        };
        Self {
            source,
            rest_port,
            directory: profile.join("forwarding"),
            control,
            control_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, CONTROL_PORT),
            file_gate: Arc::new(Semaphore::new(1)),
        }
    }

    pub async fn read(&self) -> Observation {
        let started = unix_ms();
        let value = tokio::time::timeout(READ_BUDGET, self.poll())
            .await
            .unwrap_or(Err(AssignmentStatus::RefreshDelayed));
        let observed = unix_ms();
        Observation {
            value: checked_read(value, started, observed),
            observed,
            at: Instant::now(),
        }
    }

    async fn poll(&self) -> Result<Assignment, AssignmentStatus> {
        use AssignmentStatus::{Invalid, ManagementConflict, RefreshDelayed};
        let secret = self.source == ForwardedPortSource::Gluetun;
        if self.source == ForwardedPortSource::Configured {
            return Err(Invalid);
        }
        if secret && self.control_address.port() == self.rest_port {
            return Err(ManagementConflict);
        }
        let permit = Arc::clone(&self.file_gate)
            .try_acquire_owned()
            .map_err(|_| RefreshDelayed)?;
        let directory = self.directory.clone();
        let input = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            read_input(&directory, secret)
        })
        .await
        .map_err(|_| Invalid)??;
        let assignment = if secret {
            self.query_control(&input).await?
        } else {
            parse_file(&input)?
        };
        let port = assignment.port.get();
        if port == self.rest_port || (secret && port == self.control_address.port()) {
            return Err(ManagementConflict);
        }
        Ok(assignment)
    }

    async fn query_control(&self, input: &[u8]) -> Result<Assignment, AssignmentStatus> {
        use AssignmentStatus::{Invalid, RefreshDelayed, Unauthorized};
        let client = self.control.as_ref().ok_or(Invalid)?;
        let value = input.strip_suffix(b"\n").unwrap_or(input);
        let value = value.strip_suffix(b"\r").unwrap_or(value);
        if !(1..=256).contains(&value.len()) || !value.iter().all(u8::is_ascii_graphic) {
            return Err(Invalid);
        }
        let mut key = HeaderValue::from_bytes(value).map_err(|_| Invalid)?;
        key.set_sensitive(true);
        // The origin and route are fixed. Never follow a redirect with a secret.
        let mut response = client
            .get(format!("http://{}/v1/portforward", self.control_address))
            .header("X-API-Key", key)
            .send()
            .await
            .map_err(|_| RefreshDelayed)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(Unauthorized),
            code if code.is_server_error() => return Err(RefreshDelayed),
            _ => return Err(Invalid),
        }
        if response
            .content_length()
            .is_some_and(|size| size > INPUT_LIMIT as u64)
        {
            return Err(Invalid);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Invalid)? {
            if chunk.len() > INPUT_LIMIT - body.len() {
                return Err(Invalid);
            }
            body.extend_from_slice(&chunk);
        }
        parse_control(&body)
    }
}

// A monotonic timer can pause across host suspend. A response which
// predates a long sleep cannot be the first grant on the resumed route.
fn checked_read(
    value: Result<Assignment, AssignmentStatus>,
    started: u64,
    ended: u64,
) -> Result<Assignment, AssignmentStatus> {
    if value.is_ok()
        && (started == 0 || ended < started || ended - started >= READ_BUDGET.as_millis() as u64)
    {
        return Err(AssignmentStatus::Expired);
    }
    value
}

/// Keep just the current lease and one replay barrier. The wall clock covers
/// suspend and the monotonic deadline prevents a backward clock adjustment
/// from extending a previously accepted lease.
#[derive(Default)]
pub(super) struct Lease {
    active: Option<Active>,
    retired_through_ms: Option<u64>,
}

/// An inventory refresh can itself block or straddle host suspend.
#[derive(Clone, Copy)]
pub(super) struct Observation {
    value: Result<Assignment, AssignmentStatus>,
    observed: u64,
    at: Instant,
}

struct Active {
    value: Assignment,
    observed_ms: u64,
    expires_ms: u64,
    deadline: Instant,
}

pub(super) type Decision = (AssignmentStatus, Option<NonZeroU16>);

pub(super) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Lease {
    pub fn reset(&mut self, through_ms: u64) {
        self.retire();
        self.retired_through_ms = Some(self.retired_through_ms.unwrap_or_default().max(through_ms));
    }

    fn retire(&mut self) {
        if let Some(old) = self.active.take()
            && let Some(file) = old.value.validity
        {
            self.retired_through_ms = Some(file.issued);
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.active.as_ref().map(|v| v.deadline)
    }

    /// Enforce the assigned port's own deadline even if the host is still
    /// enumerating interfaces. Recheck wall time at the usual route cadence
    /// because the monotonic clock may have paused during host suspend.
    pub async fn wait_for_expiry(&mut self, interval: Duration) {
        loop {
            let Some(deadline) = self.deadline() else {
                return std::future::pending().await;
            };
            let now = Instant::now();
            if self.expire(unix_ms(), now) {
                return;
            }
            tokio::time::sleep_until(deadline.min(now + interval)).await;
        }
    }

    pub fn expire(&mut self, now_ms: u64, now: Instant) -> bool {
        if self.active.as_ref().is_some_and(|active| {
            now >= active.deadline || now_ms >= active.expires_ms || now_ms < active.observed_ms
        }) {
            self.retire();
            true
        } else {
            false
        }
    }

    pub fn admit(&mut self, sample: Observation, now_ms: u64, now: Instant) -> Decision {
        let value = checked_read(sample.value, sample.observed, now_ms);
        if value.is_ok() && now.saturating_duration_since(sample.at) >= READ_BUDGET {
            self.retire();
            return (AssignmentStatus::Expired, None);
        }
        // Grant lifetime starts at observation, never at publication.
        let decision = self.decide(value, sample.observed, sample.at);
        if self.expire(now_ms, now) {
            return (AssignmentStatus::Expired, None);
        }
        decision
    }

    pub fn decide(
        &mut self,
        result: Result<Assignment, AssignmentStatus>,
        now_ms: u64,
        now: Instant,
    ) -> Decision {
        use AssignmentStatus::{Assigned, Expired, Invalid, RefreshDelayed};
        let expired = self.expire(now_ms, now);
        let value = match result {
            Ok(value) => value,
            Err(RefreshDelayed) if expired => return (Expired, None),
            Err(RefreshDelayed) => {
                return (RefreshDelayed, self.active.as_ref().map(|v| v.value.port));
            }
            Err(reason) => {
                self.retire();
                return (reason, None);
            }
        };
        let expires_ms = if let Some(file) = value.validity {
            if file.expires <= now_ms {
                // A missed short renewal still superseded all older grants.
                // Do not advance beyond its issue time: a separate fresh
                // replacement may already be waiting behind this sample.
                self.reset(file.issued);
                return (Expired, None);
            }
            if file.issued > now_ms
                || self
                    .retired_through_ms
                    .is_some_and(|cut| file.issued <= cut)
            {
                self.retire();
                return (Expired, None);
            }
            if let Some(old) = &self.active
                && let Some(previous) = old.value.validity
            {
                if old.value == value {
                    // Re-reading the same file cannot extend either deadline.
                    return (Assigned, Some(value.port));
                }
                if file.issued <= previous.issued {
                    self.retire();
                    return (Invalid, None);
                }
            }
            file.expires
        } else {
            now_ms.saturating_add(CONTROL_VALIDITY.as_millis() as u64)
        };
        self.retire();
        self.active = Some(Active {
            value,
            observed_ms: now_ms,
            expires_ms,
            deadline: now + Duration::from_millis(expires_ms - now_ms),
        });
        (Assigned, Some(value.port))
    }
}

#[cfg(test)]
mod tests;
