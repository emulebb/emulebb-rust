//! Stop accepting HTTP work before waiting for the network or storage.

use crate::rest_listener::{ControlConnection, ControlListener, pace_remote_requests};
use anyhow::{Context, Result};
use std::future::Future;
use std::time::Instant;
use tokio::{sync::oneshot, task::JoinSet};

pub(crate) async fn phase<T>(
    name: &'static str,
    task: impl Future<Output = Result<T>>,
) -> Result<T> {
    let start = Instant::now();
    let result = task.await;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match &result {
        Ok(_) => tracing::info!(
            phase = name,
            elapsed_ms,
            outcome = "complete",
            "shutdown phase"
        ),
        Err(error) => {
            let outcome = if error.is::<tokio::time::error::Elapsed>() {
                "deadline_exceeded"
            } else {
                "failed"
            };
            tracing::error!(phase = name, elapsed_ms, outcome, error = %error, "shutdown phase");
        }
    }
    result
}

pub(crate) async fn join_workers(mut workers: JoinSet<()>) -> Result<()> {
    let mut result = Ok(());
    while let Some(exit) = workers.join_next().await {
        result = result.and(exit.context("daemon background worker failed"));
    }
    result
}

pub(crate) async fn serve_and_drain(
    listener: ControlListener,
    app: axum::Router,
    stop: impl Future<Output = ()>,
    close_admission: impl FnOnce(),
    teardown: impl Future<Output = Result<()>>,
) -> (Result<()>, Result<()>) {
    let (close, signal) = oneshot::channel();
    let service = app
        .layer(axum::middleware::from_fn(pace_remote_requests))
        .into_make_service_with_connect_info::<ControlConnection>();
    let serving = axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            let _ = signal.await;
        })
        .into_future();
    tokio::pin!(serving);

    // WHY: Axum continues accepting until its shutdown future resolves.
    // Keep ownership here, including an early listener exit. Neither a slow
    // HTTP response nor a slow final snapshot can delay the other drain.
    let early = tokio::select! {
        biased;
        () = stop => None,
        result = &mut serving => Some(result),
    };
    close_admission();
    let _ = close.send(());
    let http = phase("http_drain", async {
        match early {
            Some(result) => result,
            None => serving.await,
        }
        .context("REST listener failed")
    });
    tokio::join!(http, teardown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::post};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[tokio::test]
    async fn shutdown_response_and_listener_close_while_cleanup_is_held() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, mut requested) = tokio::sync::watch::channel(false);
        let app = Router::new().route(
            "/shutdown",
            post(move || async move {
                stop.send_replace(true);
                "accepted"
            }),
        );
        let (entered, started) = oneshot::channel();
        let (finish, held) = oneshot::channel();
        let closing = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&closing);
        let daemon = tokio::spawn(serve_and_drain(
            ControlListener::new(listener, None),
            app,
            async move {
                requested.wait_for(|x| *x).await.unwrap();
            },
            move || closing.store(true, Ordering::SeqCst),
            async move {
                entered.send(()).unwrap();
                held.await.unwrap();
                Ok(())
            },
        ));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client
            .post(format!("http://{addr}/shutdown"))
            .send()
            .await
            .unwrap();
        started.await.unwrap();
        assert!(observed.load(Ordering::SeqCst));
        assert_eq!(response.text().await.unwrap(), "accepted");
        // Axum wakes its accept loop on a separate task. Give that task a
        // turn to drop the socket without relying on a fixed wall-clock sleep.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tokio::net::TcpStream::connect(addr).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("control listener still accepts while teardown is held");
        assert!(!daemon.is_finished());
        finish.send(()).unwrap();
        let (http, cleanup) = daemon.await.unwrap();
        http.unwrap();
        cleanup.unwrap();
    }
}
