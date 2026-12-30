//! Keep local resource pressure on the existing socket. Rebinding here would
//! lose the selected interface, queued connects and child session ownership.
use std::{future::Future, io, time::Duration};

use tokio::time::{Instant, sleep_until};
use tracing::warn;

const FIRST_RETRY: Duration = Duration::from_millis(100);
const MAX_RETRY: Duration = Duration::from_secs(2);
const LOG_INTERVAL: Duration = Duration::from_secs(60);

fn resource_pressure(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAEMFILE, WSAENOBUFS};
        matches!(error.raw_os_error(), Some(WSAEMFILE | WSAENOBUFS))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

#[derive(Default)]
pub(super) struct Retry {
    deadline: Option<Instant>,
    delay: Duration,
    next_warning: Option<Instant>,
}

impl Retry {
    fn defer(&mut self, now: Instant) -> bool {
        self.delay = (self.delay * 2).clamp(FIRST_RETRY, MAX_RETRY);
        self.deadline = Some(now + self.delay);
        if self.next_warning.is_some_and(|until| now < until) {
            return false;
        }
        self.next_warning = Some(now + LOG_INTERVAL);
        true
    }

    /// Child completion may drop this future at any await. Keep the deadline
    /// on the listener, including when cancellation races the next attempt.
    pub(super) async fn accept<F, T>(&mut self, mut operation: impl FnMut() -> F) -> io::Result<T>
    where
        F: Future<Output = io::Result<T>>,
    {
        loop {
            if let Some(deadline) = self.deadline {
                sleep_until(deadline).await;
                self.deadline = None;
            }
            match operation().await {
                Err(error) if resource_pressure(&error) => {
                    if self.defer(Instant::now()) {
                        warn!(
                            retry_ms = self.delay.as_millis() as u64,
                            "local resource pressure on eD2K listener, retrying accept: {error}"
                        );
                    }
                }
                result => {
                    self.delay = Duration::ZERO;
                    return result;
                }
            }
        }
    }
}

#[cfg(unix)]
fn descriptor_limit() -> Option<usize> {
    let mut limits = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: the output points to space for one rlimit on this platform.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limits.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrlimit initialized both fields on success.
    let limit = unsafe { limits.assume_init() }.rlim_cur;
    if limit == libc::RLIM_INFINITY {
        return None;
    }
    usize::try_from(limit).ok()
}

#[cfg(not(unix))]
fn descriptor_limit() -> Option<usize> {
    // Winsock has no POSIX per-process descriptor ceiling.
    None
}

// Leave room for stdio, runtime and listeners (8), REST and metadata
// readers including WAL and SHM (8), and payload and profile I/O (8).
// This caps only inbound occupancy. Other owners can still exhaust the
// process or system, so the accept retry remains necessary.
const NON_PEER_DESCRIPTORS: usize = 8 + 8 + 8;

fn inbound_limit(limit: Option<usize>) -> Option<usize> {
    limit.map(|count| count.saturating_sub(NON_PEER_DESCRIPTORS))
}

pub(super) fn inbound_ceiling() -> Option<usize> {
    inbound_limit(descriptor_limit())
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use std::future::ready;
    use tokio_util::sync::CancellationToken;

    #[cfg(unix)]
    const PRESSURE: i32 = libc::EMFILE;
    #[cfg(windows)]
    const PRESSURE: i32 = windows_sys::Win32::Networking::WinSock::WSAEMFILE;

    #[test]
    fn local_limits_are_distinct_from_unlimited_or_unknown() {
        assert_eq!(inbound_limit(None), None);
        assert_eq!(inbound_limit(Some(0)), Some(0));
        assert_eq!(inbound_limit(Some(16)), Some(0));
        assert_eq!(inbound_limit(Some(64)), Some(40));
        assert!(!resource_pressure(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        #[cfg(unix)]
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(resource_pressure(&io::Error::from_raw_os_error(code)));
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{WSAENOBUFS, WSAENOTSOCK};
            assert!(resource_pressure(&io::Error::from_raw_os_error(WSAENOBUFS)));
            assert!(!resource_pressure(&io::Error::from_raw_os_error(
                WSAENOTSOCK
            )));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn two_local_failures_recover_then_terminal_errors_escape() {
        let mut retry = Retry::default();
        let start = Instant::now();
        let mut calls = 0;
        let value = retry
            .accept(|| {
                calls += 1;
                ready(if calls <= 2 {
                    Err(io::Error::from_raw_os_error(PRESSURE))
                } else {
                    Ok(42)
                })
            })
            .await
            .unwrap();
        assert_eq!(value, 42);
        assert_eq!(calls, 3);
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        assert_eq!(retry.delay, Duration::ZERO);
        let error = retry
            .accept(|| ready(Err::<(), _>(io::Error::from(io::ErrorKind::InvalidInput))))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(start.elapsed(), Duration::from_millis(300));
    }

    #[tokio::test(start_paused = true)]
    async fn child_reaping_cannot_skip_backoff_and_stop_is_prompt() {
        let mut retry = Retry::default();
        let start = Instant::now();
        let mut calls = 0;
        let mut fail = || {
            calls += 1;
            ready(Err::<(), _>(io::Error::from_raw_os_error(PRESSURE)))
        };
        for _ in 0..4 {
            tokio::select! {
                _ = retry.accept(&mut fail) => panic!("unexpected accept"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        let cancel = CancellationToken::new();
        cancel.cancel();
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            _ = retry.accept(&mut fail) => panic!("cancelled accept")
        }
        assert_eq!(calls, 1);
        assert_eq!(start.elapsed(), Duration::from_millis(40));
        assert_eq!(retry.deadline, Some(start + FIRST_RETRY));
    }

    #[test]
    fn pressure_retry_and_warnings_are_bounded() {
        let mut retry = Retry::default();
        let start = Instant::now();
        assert!(retry.defer(start));
        for second in 1..60 {
            assert!(!retry.defer(start + Duration::from_secs(second)));
        }
        assert!(retry.defer(start + LOG_INTERVAL));
        assert_eq!(retry.delay, MAX_RETRY);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod descriptor_pressure;
