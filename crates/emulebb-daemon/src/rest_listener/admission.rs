//! Socket ownership and remote request pacing for the control listener.
//! The local WebUI and embedded host use a separate loopback path.

use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, Request, connect_info::Connected},
    http::StatusCode,
    middleware::Next,
    response::Response,
    serve::IncomingStream,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep},
};

use super::ControlListener;

// One remote browser can maintain several HTTP/1 connections plus an SSE stream.
// Limit a listener independently of the number of distinct addresses observed.
pub(super) const REMOTE_CONNECTIONS: usize = 64;
const IDLE_WINDOW: Duration = Duration::from_secs(60);
const FAILED_KEY_DELAY: Duration = Duration::from_millis(250);

pub(crate) struct ControlIo<S> {
    transport: S,
    remote: Option<Remote>,
}

struct Remote {
    _permit: OwnedSemaphorePermit,
    activity: Arc<Mutex<Activity>>,
}

struct Activity {
    idle: Pin<Box<Sleep>>,
    requests: usize,
}

impl Activity {
    fn renew(&mut self) {
        self.idle.as_mut().reset(Instant::now() + IDLE_WINDOW);
    }
}

impl<S> ControlIo<S> {
    pub(super) fn admit(transport: S, peer: SocketAddr, slots: &Arc<Semaphore>) -> Option<Self> {
        // WHY: waiting here for a remote permit would also block the local shutdown
        // request. Refuse excess sockets before Axum allocates a connection task.
        let remote = if peer.ip().to_canonical().is_loopback() {
            None
        } else {
            Some(Remote {
                _permit: Arc::clone(slots).try_acquire_owned().ok()?,
                activity: Arc::new(Mutex::new(Activity {
                    idle: Box::pin(sleep(IDLE_WINDOW)),
                    requests: 0,
                })),
            })
        };
        Some(Self { transport, remote })
    }

    fn connection(&self) -> ControlConnection {
        ControlConnection(
            self.remote
                .as_ref()
                .map(|remote| Arc::clone(&remote.activity)),
        )
    }

    fn check_idle(&self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(remote) = &self.remote {
            let mut state = remote.activity.lock().expect("control activity poisoned");
            if state.requests == 0 && state.idle.as_mut().poll(cx).is_ready() {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        Ok(())
    }

    fn note_write(&self, result: &Poll<io::Result<usize>>) {
        if let Some(remote) = &self.remote
            && matches!(result, Poll::Ready(Ok(n)) if *n > 0)
        {
            // Only actual socket progress extends a streaming response. The SSE
            // keepalive is sent every 15 seconds even without download changes.
            remote
                .activity
                .lock()
                .expect("control activity poisoned")
                .renew();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ControlIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Partial headers cannot restart the admission clock.
        self.check_idle(cx)?;
        Pin::new(&mut self.transport).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ControlIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_idle(cx)?;
        let result = Pin::new(&mut self.transport).poll_write(cx, bytes);
        self.note_write(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check_idle(cx)?;
        let result = Pin::new(&mut self.transport).poll_write_vectored(cx, bufs);
        self.note_write(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.transport.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_idle(cx)?;
        Pin::new(&mut self.transport).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.transport).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub(crate) struct ControlConnection(Option<Arc<Mutex<Activity>>>);

impl Connected<IncomingStream<'_, ControlListener>> for ControlConnection {
    fn connect_info(stream: IncomingStream<'_, ControlListener>) -> Self {
        stream.io().connection()
    }
}

struct Dispatch(Arc<Mutex<Activity>>);

impl Drop for Dispatch {
    fn drop(&mut self) {
        let mut state = self.0.lock().expect("control activity poisoned");
        state.requests -= 1;
        state.renew();
    }
}

impl ControlConnection {
    async fn dispatch(self, work: impl Future<Output = Response>) -> Response {
        let Some(activity) = self.0 else {
            return work.await;
        };
        // Pause the idle clock while a handler runs. Keep its connection permit,
        // then restart the transport timer even if the request is cancelled.
        activity.lock().expect("control activity poisoned").requests += 1;
        let _dispatch = Dispatch(activity);
        let response = work.await;
        if response.status() == StatusCode::UNAUTHORIZED {
            // No key material, forwarded headers or unbounded per-IP state here.
            // Delay only the existing refusal on its already bounded HTTP/1 slot.
            sleep(FAILED_KEY_DELAY).await;
        }
        response
    }
}

pub(crate) async fn pace_remote_requests(
    ConnectInfo(connection): ConnectInfo<ControlConnection>,
    mut request: Request,
    next: Next,
) -> Response {
    if connection.0.is_some() {
        // Only buffering the request body needs this deadline. A slow or
        // committed operation must never be cancelled by a transport timer.
        request
            .extensions_mut()
            .insert(emulebb_rest::RemoteBodyDeadline(
                Instant::now() + IDLE_WINDOW,
            ));
    }
    connection.dispatch(next.run(request)).await
}

#[cfg(test)]
mod tests;
