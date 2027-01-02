//! Exercise both UPnP service versions through the real MiniUPnPc SOAP client.
use super::super::{
    CancellationToken, Gateway, MappingLease, ReconcileOutcome, reconcile_blocking,
};
use super::*;
use crate::nat::{
    MappingExposure, MappingSpec, MappingStop,
    retry::{InvalidatedMapping, permanent_refusal},
};
use TransportProtocol::{Tcp, Udp};

const V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const GET: &str = "GetSpecificPortMappingEntry";
const ADD: &str = "AddPortMapping";
const ANY: &str = "AddAnyPortMapping";
const DELETE: &str = "DeletePortMapping";
const LOCAL: u16 = 4662;
const ASSIGNED: u16 = 54001;
const OTHER: &str = "other-client";
const WAN: &str = "10.23.4.5";

type Step = (&'static str, Result<String, u16>);

fn lookup(owner: &str, duration: u32) -> Step {
    (
        GET,
        Ok(format!(
            "<NewInternalPort>{LOCAL}</NewInternalPort><NewInternalClient>192.0.2.10</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{owner}</NewPortMappingDescription><NewLeaseDuration>{duration}</NewLeaseDuration>"
        )),
    )
}

fn reserve(port: impl std::fmt::Display) -> Step {
    (
        ANY,
        Ok(format!("<NewReservedPort>{port}</NewReservedPort>")),
    )
}

fn automatic(protocol: TransportProtocol) -> MappingSpec {
    MappingSpec {
        name: protocol.as_upnp_token().into(),
        local_addr: ([192, 0, 2, 10], LOCAL).into(),
        protocol,
        exposure: MappingExposure::Required,
        preferred_external_port: None,
    }
}

struct Session {
    gateway: Gateway,
    owned: Vec<MappingReceipt>,
    marker: &'static str,
    lost: CancellationToken,
}

impl Session {
    fn open(origin: &str) -> Self {
        Self {
            gateway: gateway_from_url(&format!("{origin}/root.xml"))
                .unwrap()
                .unwrap(),
            owned: Vec::new(),
            marker: MARKER,
            lost: CancellationToken::new(),
        }
    }

    fn map(&mut self, specs: &[MappingSpec]) -> anyhow::Result<ReconcileOutcome> {
        reconcile_blocking(
            &MappingStop::default(),
            &NatConfig {
                bind_ip: Some("192.0.2.10".into()),
                external_ip_override: Some("203.0.113.99".into()),
                lease_duration_secs: 120,
                ..NatConfig::default()
            },
            specs,
            (&self.gateway).into(),
            &mut self.owned,
            self.marker,
            &self.lost,
        )
    }

    fn release(&mut self) {
        release_gateway(
            OwnedGateway {
                identity: GatewayIdentity::from(&self.gateway),
                receipts: std::mem::take(&mut self.owned),
            },
            self.marker,
            &self.lost,
        )
        .unwrap();
    }
}

fn scripted(
    service: &'static str,
    external_ip: &'static str,
    steps: Vec<Step>,
    exercise: impl FnOnce(&mut Session),
) -> Vec<SoapRequest> {
    let count = steps.len();
    let mut steps = steps.into_iter();
    let igd = Igd {
        service,
        external_ip,
        respond: Some(Box::new(move |action, body, port, _| {
            let (expected, reply) = steps.next().expect("unexpected extra SOAP request");
            assert_eq!(action, expected);
            if matches!(action, ANY | ADD) {
                assert!(body.contains("<NewInternalPort>4662</NewInternalPort>"));
                assert!(body.contains("<NewInternalClient>192.0.2.10</NewInternalClient>"));
                assert!(body.contains("<NewPortMappingDescription>emulebb-"));
            }
            if action == ANY {
                assert_eq!(service, V2);
                assert_eq!(port, 0);
                assert!(body.contains("<NewLeaseDuration>120</NewLeaseDuration>"));
            }
            reply
        })),
    };
    let ((), requests) = with_igd(igd, |origin| exercise(&mut Session::open(origin)));
    assert_eq!(requests.len(), count, "{requests:?}");
    requests
}

#[test]
fn upnp_igd2_renews_and_releases_the_verified_port_with_its_reported_wan_ip() {
    let requests = scripted(
        V2,
        WAN,
        vec![
            lookup(OTHER, 0),
            reserve(ASSIGNED),
            lookup(MARKER, 12),
            lookup(MARKER, 9),
            (ADD, Ok(String::new())),
            lookup(MARKER, 12),
            lookup(MARKER, 10),
            (DELETE, Ok(String::new())),
        ],
        |session| {
            for _ in 0..2 {
                let outcome = session.map(&[automatic(Tcp)]).unwrap();
                assert_eq!(outcome.gateway.external_ip.as_deref(), Some(WAN));
                assert_eq!(outcome.observed_external_addresses, [WAN]);
                let [grant] = outcome.mappings.as_slice() else {
                    panic!()
                };
                assert_eq!(grant.local_addr.port(), LOCAL);
                assert_eq!(
                    grant.external_addr,
                    format!("{WAN}:{ASSIGNED}")
                        .parse::<std::net::SocketAddr>()
                        .unwrap()
                );
                assert!(matches!(grant.lease, MappingLease::Finite(_)));
                assert!(
                    grant.lease.valid_until().unwrap()
                        <= tokio::time::Instant::now() + Duration::from_secs(12)
                );
                assert_eq!(session.owned.len(), 1);
            }
            session.release();
        },
    );
    assert_eq!(requests[0].1, LOCAL);
    assert!(
        requests[2..]
            .iter()
            .all(|(_, port, protocol)| (*port, *protocol) == (ASSIGNED, Tcp))
    );
}

#[test]
fn upnp_igd2_recovers_a_raced_add_and_preserves_a_replacement_across_provider_restart() {
    use crate::nat::{MiniupnpcPortMappingProvider, NatStatus, PortMappingProvider};
    use std::sync::Arc;
    use tokio::sync::RwLock;

    let mut marker = String::new();
    let mut step = 0;
    let igd = Igd {
        service: V2,
        external_ip: WAN,
        respond: Some(Box::new(move |action, body, port, protocol| {
            step += 1;
            assert_eq!(protocol, Tcp);
            match (step, action, port) {
                (1, GET, LOCAL) => Err(714),
                (2, ADD, LOCAL) => Err(718),
                (3 | 7, GET, LOCAL) | (6, GET, ASSIGNED) => lookup(OTHER, 0).1,
                (4 | 8, ANY, 0) => {
                    let next = body
                        .split_once("<NewPortMappingDescription>")
                        .unwrap()
                        .1
                        .split_once('<')
                        .unwrap()
                        .0;
                    assert!(next.starts_with("emulebb-"));
                    assert_ne!(marker, next);
                    marker = next.to_string();
                    reserve(if step == 4 { ASSIGNED } else { ASSIGNED + 1 }).1
                }
                (5, GET, ASSIGNED) => lookup(&marker, 0).1,
                (9 | 10, GET, _) if port == ASSIGNED + 1 => lookup(&marker, 20).1,
                (11, DELETE, _) if port == ASSIGNED + 1 => Ok(String::new()),
                _ => panic!("unexpected UPnP operation {step}: {action} {port}"),
            }
        })),
    };
    let ((), requests) = with_igd(igd, |origin| {
        let config = NatConfig {
            igd_ip: Some(origin.strip_prefix("http://").unwrap().into()),
            bind_ip: Some("192.0.2.10".into()),
            external_ip_override: Some("203.0.113.99".into()),
            ..NatConfig::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            for port in [ASSIGNED, ASSIGNED + 1] {
                let provider = MiniupnpcPortMappingProvider::default();
                let status = Arc::new(RwLock::new(NatStatus::default()));
                provider
                    .reconcile(&config, &[automatic(Tcp)], status.clone())
                    .await
                    .unwrap();
                let current = status.read().await;
                assert_eq!(current.external_ip_override, config.external_ip_override);
                assert_eq!(current.observed_external_addresses, [WAN]);
                assert_eq!(current.mappings[0].external_addr.port(), port);
                assert_eq!(
                    current.mappings[0].lease == MappingLease::Permanent,
                    port == ASSIGNED
                );
                drop(current);
                provider.release(&config).await.unwrap();
            }
        });
    });
    assert_eq!(requests.len(), 11);
}

#[test]
fn upnp_replaced_reservations_move_once_and_revoke_the_grant_on_denial() {
    let spec = automatic(Tcp);
    let requests = scripted(
        V2,
        WAN,
        vec![
            lookup(OTHER, 0),
            reserve(ASSIGNED),
            lookup(MARKER, 30),
            lookup(OTHER, 0),
            reserve(ASSIGNED + 1),
            lookup(MARKER, 20),
            lookup(OTHER, 0),
            (ANY, Err(606)),
        ],
        |session| {
            for port in [ASSIGNED, ASSIGNED + 1] {
                let outcome = session.map(std::slice::from_ref(&spec)).unwrap();
                assert_eq!(outcome.mappings[0].external_addr.port(), port);
                assert_eq!(session.owned.len(), 1);
                assert_eq!(session.owned[0].external_port, port);
            }
            let error = session.map(std::slice::from_ref(&spec)).unwrap_err();
            assert!(permanent_refusal(&error));
            assert_eq!(error.downcast_ref::<InvalidatedMapping>().unwrap().0, spec);
            assert!(session.owned.is_empty());
            session.release();
        },
    );
    assert_eq!(requests[3], (GET.into(), ASSIGNED, Tcp));
    assert_eq!(requests[6], (GET.into(), ASSIGNED + 1, Tcp));
}

#[test]
fn upnp_cleanup_never_reuses_a_control_url_with_a_changed_service_version() {
    scripted(V2, WAN, vec![], |session| {
        let mut identity = GatewayIdentity::from(&session.gateway);
        identity.service_type = SERVICE.into();
        let error = release_gateway(
            OwnedGateway {
                identity,
                receipts: vec![MappingReceipt {
                    protocol: Tcp,
                    internal_addr: "192.0.2.10:4662".parse().unwrap(),
                    external_port: ASSIGNED,
                }],
            },
            MARKER,
            &session.lost,
        )
        .unwrap_err();
        assert!(error.to_string().contains("service has changed"));
    });
}

#[test]
fn upnp_legacy_and_unsupported_add_any_probe_each_candidate_before_writing() {
    for (service, unsupported) in [(SERVICE, None), (V2, Some(401)), (V2, Some(602))] {
        let mut steps = vec![lookup(OTHER, 0)];
        if let Some(code) = unsupported {
            steps.push((ANY, Err(code)));
        }
        let start = steps.len();
        steps.extend([
            lookup(OTHER, 0),
            (GET, Err(714)),
            (ADD, Err(501)),
            (GET, Err(714)),
            (ADD, Ok(String::new())),
            lookup(MARKER, 23),
            lookup(MARKER, 18),
            (DELETE, Ok(String::new())),
        ]);
        let mut assigned = 0;
        let requests = scripted(service, "", steps, |session| {
            let outcome = session.map(&[automatic(Udp)]).unwrap();
            assert_eq!(outcome.gateway.external_ip, None);
            assert!(outcome.observed_external_addresses.is_empty());
            let grant = &outcome.mappings[0];
            assert!(grant.external_addr.ip().is_unspecified());
            assigned = grant.external_addr.port();
            assert!(assigned >= 49_152);
            session.release();
        });
        assert_ne!(requests[start].1, assigned);
        assert!(
            requests[start + 1..]
                .iter()
                .all(|(_, port, protocol)| (*port, *protocol) == (assigned, Udp))
        );
    }
}

#[test]
fn upnp_repeated_legacy_conflicts_have_a_small_paced_budget_and_no_deletes() {
    let mut steps = vec![lookup(OTHER, 0)];
    for _ in 0..3 {
        steps.extend([(GET, Err(714)), (ADD, Err(718)), lookup(OTHER, 0)]);
    }
    let start = Instant::now();
    let requests = scripted(SERVICE, WAN, steps, |session| {
        let error = session.map(&[automatic(Tcp)]).unwrap_err();
        assert!(error.is::<InvalidatedMapping>());
        assert!(session.owned.is_empty());
        session.release();
    });
    let mut tried = std::collections::BTreeSet::new();
    let (probes, trailing) = requests[1..].as_chunks::<3>();
    assert_eq!(probes.len(), 3);
    assert!(trailing.is_empty());
    for probe in probes {
        let port = probe[0].1;
        assert!(port >= 49_152 && tried.insert(port));
        assert!(
            probe
                .iter()
                .all(|(_, p, protocol)| (*p, *protocol) == (port, Tcp))
        );
    }
    assert!(start.elapsed() >= super::super::ALTERNATIVE_PAUSE * 3);
}

#[test]
fn upnp_explicit_ports_never_migrate_even_on_a_race_or_same_target_foreign_entry() {
    for steps in [
        vec![lookup(OTHER, 0)],
        vec![(GET, Err(714)), (ADD, Err(718)), lookup(OTHER, 0)],
    ] {
        let requests = scripted(V2, WAN, steps, |session| {
            let mut spec = automatic(Tcp);
            spec.preferred_external_port = Some(OWNED_PORT);
            let error = session.map(&[spec]).unwrap_err();
            assert!(error.is::<InvalidatedMapping>());
            assert!(format!("{error:#}").contains("already assigned"));
            assert!(session.owned.is_empty());
        });
        assert!(requests.iter().all(|(_, port, _)| *port == OWNED_PORT));
    }
}

#[test]
fn upnp_generic_failure_or_denial_never_triggers_automatic_port_selection() {
    for code in [401, 606, 724, 725, 728, 729, 501] {
        let mut steps = vec![(GET, Err(714)), (ADD, Err(code))];
        if code == 501 {
            steps.extend([(GET, Err(714)), (ADD, Err(501))]);
        }
        steps.push((GET, Err(714)));
        scripted(V2, WAN, steps, |session| {
            let error = session.map(&[automatic(Tcp)]).unwrap_err();
            assert_eq!(permanent_refusal(&error), matches!(code, 401 | 606));
            assert!(format!("{error:#}").contains(&code.to_string()));
            assert!(session.owned.is_empty());
        });
    }
    for code in [401, 606] {
        scripted(V2, WAN, vec![(GET, Err(code))], |session| {
            assert!(permanent_refusal(
                &session.map(&[automatic(Udp)]).unwrap_err()
            ));
        });
    }
    for code in [501, 606, 716, 718, 728, 729] {
        scripted(
            V2,
            WAN,
            vec![lookup(OTHER, 0), (ANY, Err(code))],
            |session| {
                let error = session.map(&[automatic(Tcp)]).unwrap_err();
                assert_eq!(permanent_refusal(&error), code == 606);
                assert!(format!("{error:#}").contains("AddAnyPortMapping"));
                assert!(session.owned.is_empty());
            },
        );
    }
}

#[test]
fn upnp_igd2_rejects_invalid_reservations_and_unverified_readback() {
    for invalid in ["0", "4662", "65536", "bogus", ""] {
        scripted(
            V2,
            WAN,
            vec![lookup(OTHER, 0), reserve(invalid)],
            |session| {
                assert!(session.map(&[automatic(Tcp)]).is_err());
                assert!(session.owned.is_empty());
            },
        );
    }
    let entry = lookup(MARKER, 12).1.unwrap();
    for read in [
        (GET, Err(714)),
        lookup(OTHER, 12),
        (GET, Ok(entry.replace("192.0.2.10", "192.0.2.11"))),
        (GET, Ok(entry.replace("4662", "4663"))),
        (GET, Ok(entry.replace(">1<", ">0<"))),
    ] {
        scripted(
            V2,
            WAN,
            vec![lookup(OTHER, 0), reserve(ASSIGNED), read],
            |session| {
                assert!(session.map(&[automatic(Tcp)]).is_err());
                assert!(session.owned.is_empty());
            },
        );
    }
    for code in [501, 606] {
        // A fresh ownership check is required even for rollback after the
        // readback failed. A replacement must survive that check.
        scripted(
            V2,
            WAN,
            vec![
                lookup(OTHER, 0),
                reserve(ASSIGNED),
                (GET, Err(code)),
                lookup(OTHER, 0),
            ],
            |session| {
                let error = session.map(&[automatic(Tcp)]).unwrap_err();
                assert_eq!(permanent_refusal(&error), code == 606);
                assert!(session.owned.is_empty());
            },
        );
    }
}

#[test]
fn upnp_partial_and_required_failures_keep_the_two_protocols_independent() {
    for exposure in [MappingExposure::Preferred, MappingExposure::Required] {
        let requests = scripted(
            V2,
            WAN,
            vec![
                lookup(OTHER, 0),
                reserve(ASSIGNED),
                lookup(MARKER, 30),
                lookup(OTHER, 0),
                (ANY, Err(606)),
                lookup(MARKER, 25),
                (DELETE, Ok(String::new())),
            ],
            |session| {
                let mut udp = automatic(Udp);
                udp.exposure = exposure;
                let result = session.map(&[automatic(Tcp), udp.clone()]);
                if exposure == MappingExposure::Preferred {
                    let outcome = result.unwrap();
                    assert_eq!(outcome.mappings.len(), 1);
                    assert_eq!(outcome.mappings[0].protocol, Tcp);
                    assert_eq!(outcome.refused_mappings, [udp.clone()]);
                    assert_eq!(outcome.invalidated_mappings, [udp]);
                    assert_eq!(session.owned.len(), 1);
                    session.release();
                } else {
                    assert!(permanent_refusal(&result.unwrap_err()));
                    assert!(session.owned.is_empty());
                }
            },
        );
        assert_eq!(requests[3], (GET.into(), LOCAL, Udp));
        assert_eq!(requests[4], (ANY.into(), 0, Udp));
        assert_eq!(requests[6], (DELETE.into(), ASSIGNED, Tcp));
    }
}

#[test]
fn upnp_retired_route_stops_after_native_reservation_without_late_lookup_or_delete() {
    let lost = CancellationToken::new();
    let cancel = lost.clone();
    let igd = Igd {
        service: V2,
        external_ip: WAN,
        respond: Some(Box::new(move |action, _, _, _| match action {
            GET => lookup(OTHER, 0).1,
            ANY => {
                cancel.cancel();
                reserve(ASSIGNED).1
            }
            _ => panic!("unexpected action on retired route"),
        })),
    };
    let ((), requests) = with_igd(igd, |origin| {
        let mut session = Session::open(origin);
        session.lost = lost;
        let error = session.map(&[automatic(Tcp)]).unwrap_err();
        assert!(format!("{error:#}").contains("route retired"));
        session.release();
    });
    assert_eq!(requests, [(GET.into(), LOCAL, Tcp), (ANY.into(), 0, Tcp)]);
}

fn fresh_attempt(session: &mut Session, automatic: bool) -> anyhow::Result<u16> {
    let mut check = MappingCheck {
        receipt: MappingReceipt {
            protocol: Tcp,
            external_port: LOCAL,
            internal_addr: "192.0.2.10:4662".parse().unwrap(),
        },
        invalidated: false,
    };
    GatewayMappings {
        gateway: &session.gateway,
        marker: session.marker,
        stop: &MappingStop::default(),
        route_lost: &session.lost,
        owned: &mut session.owned,
        lease_secs: 120,
        added: Vec::new(),
    }
    .acquire(&mut check, automatic, Some(41327))?;
    Ok(check.receipt.external_port)
}

#[test]
fn upnp_previous_port_is_a_fresh_checked_suggestion_and_never_an_explicit_assignment() {
    for (automatic, expected) in [(true, 41327), (false, LOCAL)] {
        let requests = scripted(
            V2,
            WAN,
            vec![
                (GET, Err(714)),
                (ADD, Ok(String::new())),
                lookup(MARKER, 120),
                lookup(MARKER, 119),
                (DELETE, Ok(String::new())),
            ],
            |session| {
                assert!(session.owned.is_empty());
                assert_eq!(fresh_attempt(session, automatic).unwrap(), expected);
                assert_eq!(session.owned.len(), 1);
                session.release();
            },
        );
        assert!(
            requests
                .iter()
                .all(|(_, port, protocol)| *port == expected && *protocol == Tcp)
        );
    }
}

#[test]
fn upnp_occupied_or_refused_previous_port_falls_back_without_deleting_it() {
    for mut trial in [
        vec![lookup(OTHER, 0)],
        vec![(GET, Err(714)), (ADD, Err(718)), lookup(OTHER, 0)],
        vec![(GET, Err(714)), (ADD, Err(724)), (GET, Err(714))],
    ] {
        let attempted = trial.len();
        trial.extend([
            (GET, Err(714)),
            (ADD, Ok(String::new())),
            lookup(MARKER, 120),
            lookup(MARKER, 119),
            (DELETE, Ok(String::new())),
        ]);
        let requests = scripted(V2, WAN, trial, |session| {
            assert_eq!(fresh_attempt(session, true).unwrap(), LOCAL);
            assert_eq!(session.owned.len(), 1);
            assert_eq!(session.owned[0].external_port, LOCAL);
            session.release();
        });
        assert!(
            requests[..attempted]
                .iter()
                .all(|(action, port, _)| action != DELETE && *port == 41327)
        );
        assert!(
            requests[attempted..]
                .iter()
                .all(|(_, port, _)| *port == LOCAL)
        );
    }
    scripted(V2, WAN, vec![(GET, Err(606))], |session| {
        assert!(permanent_refusal(
            &fresh_attempt(session, true).unwrap_err()
        ));
        assert!(session.owned.is_empty());
    });
}
