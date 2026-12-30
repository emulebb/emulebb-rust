//! Shutdown ownership for a process or an embedded application host.

use std::{future::Future, io};

use tokio::sync::watch;
use tracing::{info, warn};

mod drain;
pub(crate) use drain::{join_workers, phase, serve_and_drain};

#[cfg(unix)]
use tokio::signal::unix::{Signal as SignalStream, SignalKind, signal};
#[cfg(unix)]
type TerminateStream = SignalStream;
#[cfg(windows)]
use tokio::signal::windows::{
    CtrlBreak as TerminateStream, CtrlC as SignalStream, ctrl_break, ctrl_c,
};

#[cfg(unix)]
const TERMINATE: &str = "SIGTERM";
#[cfg(windows)]
const TERMINATE: &str = "Ctrl-Break";

/// A monotonic shutdown request. Dropping every request handle also stops its observers.
#[derive(Debug, Clone)]
pub struct ShutdownRequest(watch::Sender<bool>);

/// Read-only shutdown observation for one embedded runtime.
#[derive(Debug)]
pub struct ShutdownSignal(watch::Receiver<bool>);

impl Default for ShutdownRequest {
    fn default() -> Self {
        let (sender, _) = watch::channel(false);
        Self(sender)
    }
}

impl ShutdownRequest {
    /// Retain Stop even when the host has not started its worker yet.
    pub fn request(&self) {
        // WHY: send() discards an update without receivers. An Android Stop
        // can arrive before the queued JNI worker subscribes to this request.
        self.0.send_replace(true);
    }

    /// Observe this request, including Stop retained before subscription.
    pub fn subscribe(&self) -> ShutdownSignal {
        ShutdownSignal(self.0.subscribe())
    }
}

impl ShutdownSignal {
    /// A lost host is a shutdown request, never permission to keep running.
    pub fn is_requested(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }
}

/// Standalone daemon signal registrations, retained across profile startup.
pub struct ProcessSignals {
    interrupt: io::Result<SignalStream>,
    terminate: io::Result<TerminateStream>,
}

impl ProcessSignals {
    /// Register process signals in the current Tokio runtime before loading the profile.
    /// A registration failure disables only that signal and is logged when waiting starts.
    pub fn register() -> Self {
        #[cfg(unix)]
        let interrupt = signal(SignalKind::interrupt());
        #[cfg(windows)]
        let interrupt = ctrl_c();
        Self {
            interrupt,
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate()),
            #[cfg(windows)]
            terminate: ctrl_break(),
        }
    }

    #[cfg(test)]
    pub(crate) fn unavailable_for_test() -> Self {
        Self {
            interrupt: Err(io::Error::other(
                "injected process signal registration failure",
            )),
            terminate: Err(io::Error::other(
                "injected process signal registration failure",
            )),
        }
    }

    // WHY: keep both subscriptions alive when the first request wins.
    // A repeated console event during drain must not restore the host's
    // default termination action or start another shutdown owner.
    pub(crate) async fn wait(&mut self) {
        let interrupt = available_signal("Ctrl-C", self.interrupt.as_mut());
        let terminate = available_signal(TERMINATE, self.terminate.as_mut());
        wait_for_process_signal(
            interrupt.map(SignalStream::recv),
            terminate.map(TerminateStream::recv),
        )
        .await;
    }
}

async fn wait_for_process_signal(
    interrupt: Option<impl Future<Output = Option<()>>>,
    terminate: Option<impl Future<Output = Option<()>>>,
) {
    tokio::select! {
        () = wait_for_signal("Ctrl-C", interrupt) => {}
        () = wait_for_signal(TERMINATE, terminate) => {}
    }
}

fn available_signal<T>(
    name: &'static str,
    registration: Result<T, impl std::fmt::Display>,
) -> Option<T> {
    match registration {
        Ok(stream) => Some(stream),
        Err(error) => {
            warn!(signal = name, %error, "failed to register process shutdown signal");
            None
        }
    }
}

async fn wait_for_signal(name: &'static str, receive: Option<impl Future<Output = Option<()>>>) {
    // WHY: failed registration or stream closure is not an operator request.
    if let Some(receive) = receive {
        if receive.await.is_some() {
            info!(signal = name, "shutdown requested via process signal");
            return;
        }
        warn!(signal = name, "process shutdown signal stream closed");
    }
    std::future::pending().await
}

async fn wait_for_request(mut receiver: watch::Receiver<bool>) -> bool {
    // WHY: changed() alone misses Stop already present before startup or the
    // first poll. Inspect the retained value before waiting for another update.
    loop {
        let requested = *receiver.borrow_and_update();
        if requested {
            return true;
        }
        if receiver.changed().await.is_err() {
            return false;
        }
    }
}

pub(crate) async fn wait_for_shutdown(
    receiver: watch::Receiver<bool>,
    host: Option<ShutdownSignal>,
    process: impl Future<Output = ()>,
) {
    let rest_shutdown = async {
        if !wait_for_request(receiver).await {
            std::future::pending().await
        }
    };
    if let Some(host) = host {
        // Embedded hosts own process signals. In particular, never replace an
        // Android VM's process handlers with the command-line daemon's handlers.
        tokio::select! {
            _ = rest_shutdown => info!("shutdown requested via REST"),
            _ = wait_for_request(host.0) => info!("shutdown requested by host"),
        }
    } else {
        tokio::select! {
            _ = rest_shutdown => info!("shutdown requested via REST"),
            () = process => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::future::{pending, ready};
    use std::time::Duration;

    #[tokio::test]
    async fn stop_before_subscribe_is_retained() {
        let request = ShutdownRequest::default();
        request.request();
        let signal = request.subscribe();
        assert!(signal.is_requested());
        tokio::time::timeout(Duration::from_secs(1), wait_for_request(signal.0))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn losing_the_last_host_handle_stops_the_observer() {
        let request = ShutdownRequest::default();
        let signal = request.subscribe();
        assert!(!signal.is_requested());
        drop(request);
        assert!(signal.is_requested());
        tokio::time::timeout(Duration::from_secs(1), wait_for_request(signal.0))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn hosted_shutdown_honors_an_already_requested_rest_stop() {
        let request = ShutdownRequest::default();
        let (rest, receiver) = watch::channel(true);
        tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_shutdown(receiver, Some(request.subscribe()), pending()),
        )
        .await
        .unwrap();
        drop(rest);
    }

    #[tokio::test]
    async fn unavailable_or_closed_signal_leaves_rest_shutdown_available() {
        for receive in [
            available_signal("test signal", Err(io::Error::other("registration failed"))),
            Some(ready(None)),
        ] {
            let (rest, receiver) = watch::channel(false);
            let mut stopping = std::pin::pin!(wait_for_shutdown(
                receiver,
                None,
                wait_for_signal("test signal", receive),
            ));
            assert!(stopping.as_mut().now_or_never().is_none());
            rest.send_replace(true);
            assert!(stopping.now_or_never().is_some());
        }
    }

    #[tokio::test]
    async fn failed_signal_registration_leaves_another_signal_available() {
        let (send, mut receive) = tokio::sync::mpsc::channel(1);
        let unavailable = available_signal::<std::future::Ready<Option<()>>>(
            "test signal",
            Err(io::Error::other("registration failed")),
        );
        let mut stopping =
            std::pin::pin!(wait_for_process_signal(unavailable, Some(receive.recv())));
        assert!(stopping.as_mut().now_or_never().is_none());
        send.try_send(()).unwrap();
        assert!(stopping.now_or_never().is_some());
    }

    #[tokio::test]
    async fn either_process_event_stops_once_and_leaves_both_subscriptions_alive() {
        for first_is_interrupt in [false, true] {
            let (interrupt, mut interrupts) = tokio::sync::mpsc::channel(1);
            let (terminate, mut terminations) = tokio::sync::mpsc::channel(1);
            let first = if first_is_interrupt {
                &interrupt
            } else {
                &terminate
            };
            first.try_send(()).unwrap();
            tokio::time::timeout(
                Duration::from_secs(1),
                wait_for_process_signal(Some(interrupts.recv()), Some(terminations.recv())),
            )
            .await
            .unwrap();
            interrupt.try_send(()).unwrap();
            terminate.try_send(()).unwrap();
        }
    }

    #[tokio::test]
    async fn closed_rest_channel_waits_for_a_process_signal() {
        let (rest, receiver) = watch::channel(false);
        drop(rest);
        let (signal, mut received) = tokio::sync::mpsc::channel(1);
        let mut stopping = std::pin::pin!(wait_for_shutdown(
            receiver,
            None,
            wait_for_signal("test signal", Some(received.recv())),
        ));
        assert!(stopping.as_mut().now_or_never().is_none());
        signal.try_send(()).unwrap();
        assert!(stopping.now_or_never().is_some());
    }
}
