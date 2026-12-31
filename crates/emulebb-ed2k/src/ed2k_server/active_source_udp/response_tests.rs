//! A shared UDP walk can retain useful replies even after a socket error.
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::super::udp_runtime::{
    SearchDatagrams,
    search_tests::{Notifications, servers},
};
use super::*;
use tracing::{Event, Level, Metadata, Subscriber, span};

struct ReplyThen {
    packet: Vec<u8>,
    delivered: AtomicBool,
    error: Option<io::ErrorKind>,
}

impl SearchDatagrams for ReplyThen {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if !self.delivered.swap(true, Ordering::Relaxed) {
            buffer[..self.packet.len()].copy_from_slice(&self.packet);
            return Ok((self.packet.len(), (Ipv4Addr::LOCALHOST, 5004).into()));
        }
        match self.error {
            Some(kind) => Err(kind.into()),
            None => std::future::pending().await,
        }
    }
}

// Capture only the synchronous walk settlement without changing global tracing.
struct Warnings(Arc<AtomicUsize>);

impl Subscriber for Warnings {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::WARN
    }
    fn event(&self, event: &Event<'_>) {
        if self.enabled(event.metadata()) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

const HASH: Ed2kHash = Ed2kHash([0x44; 16]);

fn reply() -> Vec<u8> {
    let mut packet = vec![super::super::OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES];
    packet.extend(HASH.0);
    packet.extend([1, 10, 20, 30, 40]);
    packet.extend(4662_u16.to_le_bytes());
    packet
}

#[tokio::test(start_paused = true)]
async fn udp_source_walk_reports_interruption_after_success_without_losing_rows() {
    for stream in [false, true] {
        for error in [None, Some(io::ErrorKind::PermissionDenied)] {
            let socket = ReplyThen {
                packet: reply(),
                delivered: AtomicBool::new(false),
                error,
            };
            check_walk(&socket, stream, error.is_some()).await;
        }
        // On Windows the shared fixture injects WSAECONNRESET (10054).
        check_walk(&Notifications::then_reply(reply()), stream, false).await;
    }
}

async fn check_walk(socket: &impl SearchDatagrams, stream: bool, interrupted: bool) {
    let queried = servers();
    let server = queried[1].base_endpoint();
    let sent = HashMap::from([((server, HASH), super::super::OP_GLOBGETSOURCES)]);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut replies = SourceReplies {
        stream: stream.then_some(tx),
        ..Default::default()
    };
    let deadline = TokioInstant::now() + UDP_SOURCE_SERVER_WALK_INTERVAL;
    let error = drain_source_udp_responses(
        socket,
        &queried,
        &sent,
        deadline,
        &mut replies,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(error.is_some(), interrupted);
    assert_eq!(
        replies.receive_error,
        interrupted.then_some(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(TokioInstant::now() < deadline, interrupted);
    let count = Arc::new(AtomicUsize::new(0));
    let collected =
        tracing::subscriber::with_default(Warnings(Arc::clone(&count)), || replies.finish(error))
            .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), usize::from(interrupted));
    assert_eq!(collected.is_empty(), stream);
    let reply = if stream {
        let (hash, reply) = rx.try_recv().unwrap();
        assert_eq!(hash, HASH);
        reply
    } else {
        let [reply] = collected[&HASH].as_slice() else {
            panic!("expected exactly one collected reply");
        };
        reply.clone()
    };
    assert_eq!(reply.server_endpoint, server);
    assert_eq!(reply.sources.len(), 1);
    assert!(rx.try_recv().is_err());
}

#[test]
fn udp_source_walk_preserves_the_socket_error_without_replies() {
    let kind = io::ErrorKind::PermissionDenied;
    let error = SourceReplies::default()
        .finish(Some(io::Error::from(kind).into()))
        .unwrap_err();
    assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), kind);
}
