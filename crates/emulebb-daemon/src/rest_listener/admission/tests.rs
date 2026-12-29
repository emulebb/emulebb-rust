use super::*;
use axum::{body::Body, response::IntoResponse};
use futures_util::FutureExt;
use std::future::{pending, ready};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

fn peer() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 2], 20017))
}

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 20017))
}

fn remote_pair() -> (ControlIo<DuplexStream>, DuplexStream) {
    let (a, b) = duplex(32);
    (
        ControlIo::admit(a, peer(), &Arc::new(Semaphore::new(1))).unwrap(),
        b,
    )
}

fn activity(socket: &ControlIo<DuplexStream>) -> std::sync::MutexGuard<'_, Activity> {
    socket.remote.as_ref().unwrap().activity.lock().unwrap()
}

fn expire(socket: &ControlIo<DuplexStream>) {
    activity(socket)
        .idle
        .as_mut()
        .reset(Instant::now() - Duration::from_secs(1));
}

#[tokio::test]
async fn remote_slots_are_per_listener_and_loopback_stays_available() {
    let slots = Arc::new(Semaphore::new(REMOTE_CONNECTIONS));
    let mut open: Vec<_> = (0..REMOTE_CONNECTIONS)
        .map(|_| ControlIo::admit((), peer(), &slots).unwrap())
        .collect();
    assert_eq!(slots.available_permits(), 0);
    assert!(ControlIo::admit((), peer(), &slots).is_none());
    let local_socket = ControlIo::admit((), local(), &slots).unwrap();
    assert!(local_socket.remote.is_none());
    assert!(ControlIo::admit((), peer(), &Arc::new(Semaphore::new(1))).is_some());
    drop(open.pop());
    assert_eq!(slots.available_permits(), 1);
    open.push(ControlIo::admit((), peer(), &slots).unwrap());
    drop(open);
    assert_eq!(slots.available_permits(), REMOTE_CONNECTIONS);
}

#[tokio::test]
async fn incomplete_headers_do_not_extend_the_initial_deadline() {
    let (mut socket, mut other) = remote_pair();
    let initial = activity(&socket).idle.deadline();
    other.write_u8(b'G').await.unwrap();
    assert_eq!(socket.read_u8().await.unwrap(), b'G');
    assert_eq!(activity(&socket).idle.deadline(), initial);
    expire(&socket);
    let error = tokio::time::timeout(Duration::from_secs(2), socket.read_u8())
        .await
        .expect("idle read did not expire")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn sse_progress_renews_idle_time_but_a_stalled_socket_expires() {
    let (mut socket, mut other) = remote_pair();
    let shortened = Instant::now() + Duration::from_secs(10);
    activity(&socket).idle.as_mut().reset(shortened);
    socket.write_all(b":\n\n").await.unwrap();
    assert!(activity(&socket).idle.deadline() > shortened);
    let mut keepalive = [0; 3];
    other.read_exact(&mut keepalive).await.unwrap();
    assert_eq!(&keepalive, b":\n\n");
    activity(&socket).idle.as_mut().reset(shortened);
    let written = socket
        .write_vectored(&[IoSlice::new(b":\n\n")])
        .await
        .unwrap();
    assert_eq!(written, 3);
    assert!(activity(&socket).idle.deadline() > shortened);
    socket.write_all(&[0; 29]).await.unwrap();
    expire(&socket);
    let error = tokio::time::timeout(Duration::from_secs(2), socket.write_u8(1))
        .await
        .expect("stalled writer did not expire")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn pending_handler_suspends_idle_timeout_and_cancellation_rearms_it() {
    let (mut socket, _other) = remote_pair();
    let mut work = Box::pin(socket.connection().dispatch(pending()));
    assert!(futures_util::poll!(&mut work).is_pending());
    assert_eq!(activity(&socket).requests, 1);
    expire(&socket);
    assert!(socket.read_u8().now_or_never().is_none());
    drop(work);
    assert_eq!(activity(&socket).requests, 0);
    assert!(activity(&socket).idle.deadline() > Instant::now());
}

#[tokio::test]
async fn only_remote_auth_refusals_wait_and_keep_their_existing_response() {
    let (socket, _other) = remote_pair();
    let accepted = socket
        .connection()
        .dispatch(ready(Response::new(Body::empty())));
    assert_eq!(accepted.now_or_never().unwrap().status(), StatusCode::OK);
    let refusal = || ready(StatusCode::UNAUTHORIZED.into_response());
    let local_socket = ControlIo::admit((), local(), &Arc::new(Semaphore::new(0))).unwrap();
    let local_result = local_socket.connection().dispatch(refusal()).now_or_never();
    assert_eq!(local_result.unwrap().status(), StatusCode::UNAUTHORIZED);

    let mut delayed = Box::pin(socket.connection().dispatch(refusal()));
    assert!(futures_util::poll!(&mut delayed).is_pending());
    assert_eq!(activity(&socket).requests, 1);
    assert_eq!(delayed.await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(activity(&socket).requests, 0);
}
