//! Typed local listeners, route status, and current reachability evidence.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::Ordering},
};

use emulebb_ed2k::{
    MappingLeaseKind, NatBackend, NatStatusSnapshot, TransportProtocol,
    kad_firewall::UdpPeerVerification, reachability::ReachabilitySnapshot,
};
use serde::Serialize;
use time::OffsetDateTime;

use crate::EmulebbCore;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkReadiness {
    #[default]
    Disabled,
    WaitingForBinding,
    BlockedByVpnGuard,
    Starting,
    Stopped,
    Ready,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ed2kServerVerdict {
    #[default]
    Unknown,
    HighId,
    LowId,
}

/// One Kad transport's own evidence. A listener, lease or server ID
/// cannot supply an independent Kad verdict.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KadFirewallVerdict {
    #[default]
    Unknown,
    Open,
    Firewalled,
}

impl KadFirewallVerdict {
    #[must_use]
    pub fn from_firewalled(firewalled: Option<bool>) -> Self {
        match firewalled {
            Some(true) => Self::Firewalled,
            Some(false) => Self::Open,
            None => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicIpObservationSource {
    Ed2kServer,
    Stun,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIpObservation {
    pub source: PublicIpObservationSource,
    pub public_ip: Ipv4Addr,
    pub observed_at_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEgressDiagnostics {
    pub ed2k_server: Option<PublicIpObservation>,
    pub stun: Option<PublicIpObservation>,
}

impl NetworkEgressDiagnostics {
    fn from_reachability(reachability: ReachabilitySnapshot) -> Self {
        Self {
            ed2k_server: reachability
                .server_public_ip_observation()
                .map(|observation| PublicIpObservation {
                    source: PublicIpObservationSource::Ed2kServer,
                    public_ip: observation.address,
                    observed_at_unix_secs: observation.observed_at_unix_secs,
                }),
            stun: reachability
                .stun_public_ip_observation()
                .map(|observation| PublicIpObservation {
                    source: PublicIpObservationSource::Stun,
                    public_ip: observation.address,
                    observed_at_unix_secs: observation.observed_at_unix_secs,
                }),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRole {
    Ed2kPeerTcp,
    KadUdp,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayGrantDiagnostics {
    pub backend: NatBackend,
    pub external_address: SocketAddr,
    pub lease_kind: MappingLeaseKind,
    pub lease_expires_in_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum InboundDiagnostics {
    #[default]
    Unknown,
    PeerVerified {
        external_address: SocketAddr,
        observed_at_unix_secs: u64,
    },
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointDiagnostics {
    pub role: EndpointRole,
    pub local_address: SocketAddr,
    pub advertised_port: u16,
    pub gateway_grant: Option<GatewayGrantDiagnostics>,
    pub inbound: InboundDiagnostics,
}

/// Forwarding ownership is independent of inbound reachability evidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentStatus {
    #[default]
    Configured,
    Waiting,
    Assigned,
    RefreshDelayed,
    Missing,
    Expired,
    Invalid,
    Unauthorized,
    ManagementConflict,
    RouteUnavailable,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardedPortDiagnostics {
    pub source: emulebb_settings::product::ForwardedPortSource,
    pub status: AssignmentStatus,
    pub port: Option<std::num::NonZeroU16>,
    pub last_confirmed_at_unix_secs: Option<u64>,
    pub last_changed_at_unix_secs: Option<u64>,
    pub bind_conflict: bool,
}

/// Read-only aggregate evidence. No contact, file, or endpoint identifiers.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KadRecoveryDiagnostics {
    pub probe_grading_paused: bool,
    pub held_contacts: usize,
    pub aging_pauses: u64,
    pub probes_while_paused: u64,
    pub buddy_candidates: usize,
    pub unanswered_buddy_candidates: usize,
    pub buddy_reasks_accepted: u64,
    pub buddy_reasks_full: u64,
    pub buddy_reasks_closed: u64,
}

#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnostics {
    pub readiness: NetworkReadiness,
    pub forwarded_port: ForwardedPortDiagnostics,
    pub buddy_serving: emulebb_ed2k::buddy_socket::BuddyServingStatus,
    pub kad_recovery: KadRecoveryDiagnostics,
    pub egress: NetworkEgressDiagnostics,
    pub ed2k_server_verdict: Ed2kServerVerdict,
    pub ed2k_callback_refresh_pending: bool,
    pub kad_tcp_verdict: KadFirewallVerdict,
    pub kad_udp_verdict: KadFirewallVerdict,
    pub endpoints: Vec<EndpointDiagnostics>,
}

/// Actual local socket addresses sampled once at runtime installation.
#[derive(Clone, Copy)]
pub(crate) struct NetworkLocalEndpoints {
    pub ed2k_peer_tcp: SocketAddr,
    pub kad_udp: SocketAddr,
}

impl EmulebbCore {
    // Do not retain a watch read lock while computing readiness.
    fn forwarded_port_diagnostics(&self) -> ForwardedPortDiagnostics {
        self.vpn_guard_egress.borrow().forwarded_port
    }

    /// Return current network diagnostics without waiting on router I/O.
    pub async fn network_diagnostics(&self) -> NetworkDiagnostics {
        if self.ed2k_network.is_none() || !self.p2p_enabled_at_startup {
            return NetworkDiagnostics::default();
        }
        let inactive = self.inactive_network_readiness();
        if matches!(
            inactive,
            NetworkReadiness::WaitingForBinding | NetworkReadiness::BlockedByVpnGuard
        ) {
            return NetworkDiagnostics {
                forwarded_port: self.forwarded_port_diagnostics(),
                readiness: inactive,
                ..Default::default()
            };
        }

        let (local, dht, firewall, nat, server, server_control, shutdown, buddies) = {
            let runtime = self.ed2k_runtime.lock().await;
            let Some(runtime) = runtime.as_ref() else {
                return NetworkDiagnostics {
                    forwarded_port: self.forwarded_port_diagnostics(),
                    readiness: self.inactive_network_readiness(),
                    ..Default::default()
                };
            };
            (
                runtime.local_endpoints,
                runtime.dht.clone(),
                Arc::clone(&runtime.kad_firewall),
                Arc::clone(&runtime.nat),
                Arc::clone(&runtime.server_state),
                runtime.server_control.clone(),
                Arc::clone(&runtime.shutdown),
                runtime.buddy_registry.clone(),
            )
        };

        let nat = nat.status().await.snapshot();
        let (server_connected, server_verdict, login) = {
            let state = server.read().await;
            let connected = server_control.is_enabled() && state.connected;
            let verdict = match connected.then(|| state.assigned_low_id()).flatten() {
                Some(false) => Ed2kServerVerdict::HighId,
                Some(true) => Ed2kServerVerdict::LowId,
                None => Ed2kServerVerdict::Unknown,
            };
            (connected, verdict, state.login_callback.clone())
        };
        let state = firewall.lock().await;
        // Resolve a port change after the last await without nesting the
        // server and Kad locks or treating the server's IP as a new port.
        let (reachability, current_login) = self
            .ed2k_reachability
            .snapshot_for_server_login(login.as_ref());
        let ed2k_callback_refresh_pending =
            server_verdict != Ed2kServerVerdict::Unknown && !current_login;
        let binding = dht.udp_probe_binding();
        let (kad_tcp_verdict, kad_udp_verdict, peer_verification) =
            if dht.is_running() && binding.0 == reachability.public_ip() {
                let now = OffsetDateTime::now_utc();
                let (udp, proof) = kad_udp_evidence(
                    reachability,
                    state.current_udp_verdict(binding, now),
                    state.current_udp_peer_verification(binding, now),
                );
                (
                    KadFirewallVerdict::from_firewalled(state.tcp_firewalled()),
                    udp,
                    proof,
                )
            } else {
                (
                    KadFirewallVerdict::Unknown,
                    KadFirewallVerdict::Unknown,
                    None,
                )
            };
        drop(state);
        // Use the same current, independent reachability gates as admission.
        // Snapshot only the serving role, never our own acquired Buddy.
        let eligible =
            crate::outgoing_buddy_binding(&dht, &self.ed2k_reachability).is_some_and(|binding| {
                crate::buddy_eligibility(&dht, &self.ed2k_reachability, &server, &firewall, binding)
                    == crate::BuddyEligibility::Current
            });
        let buddy_serving = if self
            .admitted_ed2k_network()
            .is_some_and(|n| n.kad_buddy_enabled)
        {
            buddies.serving_status(&self.ed2k_transfers, eligible)
        } else {
            Default::default()
        };
        let probe = dht.routing_probe_health();
        let reasks = self
            .ed2k_reask_handle
            .lock()
            .unwrap()
            .as_ref()
            .map(|handle| handle.buddy_reask_admissions())
            .unwrap_or_default();
        let (buddy_candidates, unanswered_buddy_candidates) = self
            .kad_buddy_candidates
            .lock()
            .counts(OffsetDateTime::now_utc().unix_timestamp());
        let kad_recovery = KadRecoveryDiagnostics {
            probe_grading_paused: probe.paused,
            held_contacts: probe.held_contacts,
            aging_pauses: probe.pauses,
            probes_while_paused: probe.probes_while_paused,
            buddy_candidates,
            unanswered_buddy_candidates,
            buddy_reasks_accepted: reasks.accepted,
            buddy_reasks_full: reasks.full,
            buddy_reasks_closed: reasks.closed,
        };
        // The assignment and the running listeners must come from one
        // owner. A concurrent replacement retires the previous owner
        // under the same watch lock before publishing the new assignment.
        let forwarded_port = self.forwarded_port_diagnostics();
        let inactive = self.inactive_network_readiness();
        if shutdown.load(Ordering::Acquire)
            || matches!(
                inactive,
                NetworkReadiness::WaitingForBinding | NetworkReadiness::BlockedByVpnGuard
            )
        {
            return NetworkDiagnostics {
                forwarded_port: self.forwarded_port_diagnostics(),
                readiness: inactive,
                ..Default::default()
            };
        }

        let endpoints = local.map_or_else(Vec::new, |local| {
            let peer_verification = peer_verification
                .filter(|proof| dht.is_running() && proof.matches_binding(dht.udp_probe_binding()));
            vec![
                endpoint_diagnostics(
                    EndpointRole::Ed2kPeerTcp,
                    local.ed2k_peer_tcp,
                    reachability,
                    &nat,
                    None,
                ),
                endpoint_diagnostics(
                    EndpointRole::KadUdp,
                    local.kad_udp,
                    reachability,
                    &nat,
                    peer_verification,
                ),
            ]
        });
        let mut egress = NetworkEgressDiagnostics::from_reachability(reachability);
        if !server_connected {
            egress.ed2k_server = None;
        }
        NetworkDiagnostics {
            forwarded_port,
            buddy_serving,
            kad_recovery,
            readiness: NetworkReadiness::Ready,
            egress,
            ed2k_server_verdict: server_verdict,
            ed2k_callback_refresh_pending,
            kad_tcp_verdict,
            kad_udp_verdict,
            endpoints,
        }
    }

    fn inactive_network_readiness(&self) -> NetworkReadiness {
        let guard = self.vpn_guard_status();
        if self.admitted_ed2k_network().is_none() {
            NetworkReadiness::WaitingForBinding
        } else if guard.mode.is_blocking() && guard.startup_blocked {
            NetworkReadiness::BlockedByVpnGuard
        } else if self.p2p_start_is_pending() {
            NetworkReadiness::Starting
        } else {
            NetworkReadiness::Stopped
        }
    }
}

fn kad_udp_evidence(
    reachability: ReachabilitySnapshot,
    open: Option<bool>,
    proof: Option<UdpPeerVerification>,
) -> (KadFirewallVerdict, Option<UdpPeerVerification>) {
    // A rapid address round trip can leave the old Kad epoch visible
    // briefly while the address watcher waits for the firewall lock.
    if proof.is_some_and(|proof| !reachability.peer_confirms_udp_endpoint(proof.external_address)) {
        return (KadFirewallVerdict::Unknown, None);
    }
    (
        KadFirewallVerdict::from_firewalled(open.map(|open| !open)),
        proof,
    )
}

fn endpoint_diagnostics(
    role: EndpointRole,
    local_address: SocketAddr,
    reachability: ReachabilitySnapshot,
    nat: &NatStatusSnapshot,
    peer_verification: Option<UdpPeerVerification>,
) -> EndpointDiagnostics {
    let (protocol, advertised_port) = match role {
        EndpointRole::Ed2kPeerTcp => (
            TransportProtocol::Tcp,
            reachability.advertised_tcp_port(local_address.port()),
        ),
        EndpointRole::KadUdp => (
            TransportProtocol::Udp,
            reachability.advertised_udp_port(local_address.port()),
        ),
    };
    let gateway_grant = nat
        .mappings
        .iter()
        .find(|mapping| {
            mapping.protocol == protocol
                && mapping.local_addr == local_address
                && mapping.external_addr.port() != 0
        })
        .map(|mapping| GatewayGrantDiagnostics {
            backend: mapping.backend,
            external_address: mapping.external_addr,
            lease_kind: mapping.lease_kind,
            lease_expires_in_secs: mapping.lease_expires_in_secs,
        });

    let mut inbound = InboundDiagnostics::Unknown;
    if role == EndpointRole::KadUdp
        && let Some(proof) = peer_verification
        && reachability.peer_confirms_udp_endpoint(proof.external_address)
        && let Ok(observed_at_unix_secs) = u64::try_from(proof.observed_at.unix_timestamp())
    {
        inbound = InboundDiagnostics::PeerVerified {
            external_address: SocketAddr::V4(proof.external_address),
            observed_at_unix_secs,
        };
    }
    EndpointDiagnostics {
        role,
        local_address,
        advertised_port,
        gateway_grant,
        inbound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_ed2k::{
        MappedEndpoint, MappingLease, NatStatus, ReachabilityRuntimeAuthority,
        kad_firewall::{FirewallUdpPacketOutcome, KadFirewallState},
    };

    #[test]
    fn default_diagnostics_do_not_invent_endpoint_or_egress_evidence() {
        let json = serde_json::to_value(NetworkDiagnostics::default()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "readiness": "disabled",
                "forwardedPort": {
                    "source": "configured",
                    "status": "configured",
                    "port": null,
                    "lastConfirmedAtUnixSecs": null,
                    "lastChangedAtUnixSecs": null,
                    "bindConflict": false,
                },
                "kadRecovery": {
                    "probeGradingPaused": false,
                    "heldContacts": 0,
                    "agingPauses": 0,
                    "probesWhilePaused": 0,
                    "buddyCandidates": 0,
                    "unansweredBuddyCandidates": 0,
                    "buddyReasksAccepted": 0,
                    "buddyReasksFull": 0,
                    "buddyReasksClosed": 0,
                },
                "buddyServing": {
                    "eligible": false,
                    "capacity": 0,
                    "limitingFactor": "disabled",
                    "active": 0,
                    "pending": 0,
                    "available": 0,
                    "oldestSecs": 0,
                    "admitted": 0,
                    "refused": 0,
                    "expired": 0,
                    "callbacks": 0,
                    "reasks": 0,
                    "written": 0,
                    "forwardedBytes": 0,
                    "dropped": 0,
                    "limited": 0,
                    "rendezvous": {
                        "received": 0,
                        "queued": 0,
                        "written": 0,
                        "hints": 0,
                        "punches": 0,
                        "failures": 0,
                        "incompatible": 0,
                        "refused": 0,
                        "unknown": 0,
                        "limited": 0,
                        "malformed": 0,
                        "expired": 0,
                    },
                },
                "egress": {"ed2kServer": null, "stun": null},
                "ed2kServerVerdict": "unknown",
                "ed2kCallbackRefreshPending": false,
                "kadTcpVerdict": "unknown",
                "kadUdpVerdict": "unknown",
                "endpoints": [],
            })
        );
    }

    #[test]
    fn gateway_grants_and_peer_proof_are_matched_to_the_advertised_endpoint() {
        let public_ip = Ipv4Addr::new(198, 51, 100, 10);
        let helper = "203.0.113.21".parse().unwrap();
        let local_address = "192.0.2.2:4672".parse().unwrap();
        let external_address = SocketAddr::from((public_ip, 4987));
        let authority = ReachabilityRuntimeAuthority::new();
        let runtime = authority.begin_runtime();
        let writer = runtime.writer();
        writer.set_fallback_public_ip(public_ip);
        writer.set_peer_confirmed_udp_port(4987);
        let reachability = authority.reader();
        let now = OffsetDateTime::now_utc();
        let mut firewall = KadFirewallState::default();
        assert!(firewall.begin_udp_check_for_binding(
            [helper],
            [4672, 4987],
            now,
            (Some(public_ip), 3),
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        ));
        assert!(matches!(
            firewall.record_firewall_udp_packet(helper, 0, 4987, now),
            FirewallUdpPacketOutcome::Open(_)
        ));
        let proof = firewall.current_udp_peer_verification((Some(public_ip), 3), now);
        assert!(proof.is_some());
        let open = firewall.current_udp_verdict((Some(public_ip), 3), now);
        let (verdict, observed) = kad_udp_evidence(reachability.snapshot(), open, proof);
        assert_eq!(verdict, KadFirewallVerdict::Open);
        assert!(observed.is_some());
        assert!(
            firewall
                .current_udp_peer_verification((Some(public_ip), 4), now)
                .is_none()
        );
        assert!(
            firewall
                .current_udp_peer_verification((Some(Ipv4Addr::LOCALHOST), 3), now)
                .is_none()
        );

        let mut nat = NatStatus {
            mappings: vec![MappedEndpoint {
                name: "kad_udp".into(),
                protocol: TransportProtocol::Udp,
                local_addr: "192.0.2.99:4672".parse().unwrap(),
                external_addr: external_address,
                lease: MappingLease::Permanent,
                backend: NatBackend::Upnp,
            }],
            ..Default::default()
        };
        let endpoint = endpoint_diagnostics(
            EndpointRole::KadUdp,
            local_address,
            reachability.snapshot(),
            &nat.snapshot(),
            proof,
        );
        assert!(endpoint.gateway_grant.is_none());
        assert_eq!(endpoint.advertised_port, 4987);
        let inbound = serde_json::to_value(endpoint.inbound).unwrap();
        assert_eq!(inbound["status"], "peer_verified");
        assert_eq!(inbound["externalAddress"], "198.51.100.10:4987");
        assert_eq!(inbound["observedAtUnixSecs"], now.unix_timestamp());

        nat.mappings[0].local_addr = local_address;
        // A fallback round trip invalidates peer proof synchronously. Even a
        // live gateway mapping of the very same port cannot revive that proof.
        writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(4987, None),
        );
        assert!(reachability.udp_port_is_peer_confirmed());
        writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 11));
        writer.set_fallback_public_ip(public_ip);
        assert!(!reachability.udp_port_is_peer_confirmed());
        let (verdict, observed) = kad_udp_evidence(reachability.snapshot(), open, proof);
        assert_eq!(verdict, KadFirewallVerdict::Unknown);
        assert!(observed.is_none());
        let endpoint = endpoint_diagnostics(
            EndpointRole::KadUdp,
            local_address,
            reachability.snapshot(),
            &nat.snapshot(),
            proof,
        );
        assert!(endpoint.gateway_grant.is_some());
        assert_eq!(endpoint.advertised_port, 4987);
        assert_eq!(endpoint.inbound, InboundDiagnostics::Unknown);
    }
}
