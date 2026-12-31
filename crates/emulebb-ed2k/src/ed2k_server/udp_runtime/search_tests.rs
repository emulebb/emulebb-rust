use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use super::{ResolvedServerEntry, SearchDatagrams, receive_search_datagram};
use crate::ed2k_server::ConfiguredServerEntry;
use tokio::time::Instant;

/// Two queried servers sharing an address. An exact reply from the second
/// server follows an asynchronous destination failure on the shared socket.
pub(in crate::ed2k_server) fn servers() -> [ResolvedServerEntry; 2] {
    [4661, 5000].map(|port| ResolvedServerEntry {
        entry: ConfiguredServerEntry::from_endpoint_text(&format!("127.0.0.1:{port}")).unwrap(),
        ip: Ipv4Addr::LOCALHOST,
        udp_obfuscation_enabled: false,
    })
}

pub(in crate::ed2k_server) struct Notifications {
    attempts: AtomicUsize,
    error: io::ErrorKind,
    reply: Option<Vec<u8>>,
}

impl Notifications {
    pub(in crate::ed2k_server) fn then_reply(reply: Vec<u8>) -> Self {
        Self {
            attempts: AtomicUsize::new(0),
            error: io::ErrorKind::ConnectionReset,
            reply: Some(reply),
        }
    }

    pub(in crate::ed2k_server) fn failing(error: io::ErrorKind) -> Self {
        Self {
            attempts: AtomicUsize::new(0),
            error,
            reply: None,
        }
    }
}

impl SearchDatagrams for Notifications {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
        if attempt != 0
            && let Some(reply) = &self.reply
        {
            if attempt > 1 {
                return std::future::pending().await;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            buffer[..reply.len()].copy_from_slice(reply);
            return Ok((reply.len(), (Ipv4Addr::LOCALHOST, 5004).into()));
        }
        #[cfg(windows)]
        if self.error == io::ErrorKind::ConnectionReset {
            return Err(io::Error::from_raw_os_error(10054));
        }
        Err(self.error.into())
    }
}

#[tokio::test(start_paused = true)]
async fn persistent_notifications_back_off_and_fatal_errors_do_not_retry() {
    for error in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::PermissionDenied,
    ] {
        let socket = Notifications::failing(error);
        let start = Instant::now();
        let result = receive_search_datagram(&socket, &mut [0; 1]).await;
        assert_eq!(result.unwrap_err().kind(), error);
        let attempts = socket.attempts.load(Ordering::Relaxed);
        if error == io::ErrorKind::PermissionDenied {
            assert_eq!(attempts, 1);
            assert_eq!(start.elapsed(), Duration::ZERO);
        } else {
            assert_eq!(attempts, 9);
            assert!(start.elapsed() >= Duration::from_millis(255));
            assert!(start.elapsed() < Duration::from_millis(750));
        }
    }
}
