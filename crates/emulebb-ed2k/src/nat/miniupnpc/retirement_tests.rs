//! Hold an actual MiniUPnPc SOAP call while the manager's startup waiter leaves.
use std::sync::Arc;

use super::{Igd, NatConfig, SERVICE, TransportProtocol, mpsc, with_igd};
use crate::nat::{
    MappingExposure, MappingSpec, MiniupnpcPortMappingProvider, NatBackend, NatManagerBuilder,
    NatRetryHistory,
};
use TransportProtocol::{Tcp, Udp};
use tokio::time::{Duration, Instant, timeout};

const GET: &str = "GetSpecificPortMappingEntry";
const ADD: &str = "AddPortMapping";
const DELETE: &str = "DeletePortMapping";
const PORT: u16 = 4662;
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Stop,
    StrictTimeout,
    WaiterOnly,
}

fn exercise(
    hold: (&'static str, TransportProtocol),
    exit: Exit,
    expected: &[(&str, TransportProtocol)],
) {
    let (entered, observed) = tokio::sync::oneshot::channel();
    let mut entered = Some(entered);
    let (resume, paused) = mpsc::channel();
    let provider = Arc::new(MiniupnpcPortMappingProvider::default());
    let marker = provider.marker.clone();
    let mut grants = Vec::new();
    let igd = Igd {
        service: SERVICE,
        external_ip: "198.51.100.10",
        respond: Some(Box::new(move |action, body, port, protocol| {
            assert_eq!(port, PORT);
            if (action, protocol) == hold
                && let Some(signal) = entered.take()
            {
                signal.send(()).unwrap();
                paused.recv_timeout(LIMIT).unwrap();
            }
            match action {
                GET if !grants.contains(&protocol) => Err(714),
                GET => Ok(format!(
                    "<NewInternalPort>{PORT}</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{marker}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>"
                )),
                ADD => {
                    assert!(body.contains(&marker));
                    grants.push(protocol);
                    Ok(String::new())
                }
                DELETE => {
                    assert!(grants.contains(&protocol));
                    grants.retain(|p| *p != protocol);
                    Ok(String::new())
                }
                _ => panic!("unexpected action {action}"),
            }
        })),
    };
    let ((), requests) = with_igd(igd, |origin| {
        let config = NatConfig {
            enabled: true,
            require_initial_mapping: exit != Exit::WaiterOnly,
            backend_order: vec![NatBackend::Upnp],
            igd_ip: Some(origin.strip_prefix("http://").unwrap().into()),
            bind_ip: Some("127.0.0.1".into()),
            ..Default::default()
        };
        let history = NatRetryHistory::default();
        let mappings = [
            (Tcp, MappingExposure::Required),
            (Udp, MappingExposure::Preferred),
        ]
        .into_iter()
        .map(|(protocol, exposure)| MappingSpec {
            name: protocol.as_upnp_token().into(),
            local_addr: ([127, 0, 0, 1], PORT).into(),
            protocol,
            exposure,
            preferred_external_port: None,
        })
        .collect();
        let manager = NatManagerBuilder::new(config.clone())
            .with_provider(provider)
            .with_retry_history(history.clone())
            .with_mappings(mappings)
            .build();
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                // Dropping start alone must leave the non-strict manager operational.
                tokio::select! {
                    result = manager.start() => panic!("startup returned early {result:?}"),
                    result = timeout(LIMIT, observed) => result.unwrap().unwrap(),
                }
                match exit {
                    Exit::Stop => manager.request_stop(),
                    Exit::StrictTimeout => manager.request_initial_timeout(),
                    Exit::WaiterOnly => {}
                }
                resume.send(()).unwrap();
                if exit == Exit::WaiterOnly {
                    timeout(LIMIT, async {
                        while manager.status().await.mappings.len() != 2 {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                }
                timeout(LIMIT, manager.stop()).await.unwrap().unwrap();
                assert!(manager.status().await.mappings.is_empty());
                let next = history.automatic_start_at(&config).unwrap();
                assert_eq!(next > Instant::now(), exit == Exit::StrictTimeout);
            });
    });
    let actual = requests
        .iter()
        .map(|(action, _, protocol)| (action.as_str(), *protocol))
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn stop_during_lookup_fences_new_writes_and_releases_confirmed_grants() {
    exercise((GET, Tcp), Exit::Stop, &[(GET, Tcp)]);
    exercise(
        (GET, Udp),
        Exit::Stop,
        &[
            (GET, Tcp),
            (ADD, Tcp),
            (GET, Tcp),
            (GET, Udp),
            (GET, Tcp),
            (DELETE, Tcp),
        ],
    );
}

#[test]
fn strict_timeout_drains_late_add_without_starting_udp_and_cools_the_provider() {
    exercise(
        (ADD, Tcp),
        Exit::StrictTimeout,
        &[
            (GET, Tcp),
            (ADD, Tcp),
            (GET, Tcp),
            (GET, Tcp),
            (DELETE, Tcp),
        ],
    );
}

#[test]
fn non_strict_waiter_timeout_allows_both_grants_to_publish() {
    exercise(
        (GET, Tcp),
        Exit::WaiterOnly,
        &[
            (GET, Tcp),
            (ADD, Tcp),
            (GET, Tcp),
            (GET, Udp),
            (ADD, Udp),
            (GET, Udp),
            (GET, Tcp),
            (DELETE, Tcp),
            (GET, Udp),
            (DELETE, Udp),
        ],
    );
}
