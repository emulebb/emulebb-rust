use super::{
    Client, MockProtocol, ServerSelection, TransportProtocol, mapping_request, observe_replies,
};
use crate::{GatewayEpochs, MappingRefusal};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

const SERVER: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TIMEOUT: Duration = Duration::from_secs(2);

fn open(endpoint: SocketAddrV4) -> Client {
    Client::new(SERVER, ServerSelection::Explicit(endpoint)).unwrap()
}

#[test]
fn native_pcp_epoch_zero_crosses_contexts_and_preserves_granted_duration() {
    let epoch = Arc::new(AtomicU32::new(800));
    let server_epoch = Arc::clone(&epoch);
    observe_replies(
        MockProtocol::PcpV2,
        move |_, response| {
            response[8..12].copy_from_slice(&server_epoch.load(Ordering::SeqCst).to_be_bytes());
            response[4..8].copy_from_slice(&37_u32.to_be_bytes());
        },
        |endpoint, _| {
            let mut epochs = GatewayEpochs::default();
            let mut udp = open(endpoint);
            let mut tcp = open(endpoint);
            let grant = udp
                .map_tracked(mapping_request(), TIMEOUT, &mut epochs)
                .unwrap();
            assert_eq!(
                grant
                    .expires_wall
                    .duration_since(grant.observed_wall)
                    .unwrap(),
                Duration::from_secs(37)
            );
            let previous = epochs.generation(SERVER);
            epoch.store(0, Ordering::SeqCst);
            let mut request = mapping_request();
            request.protocol = TransportProtocol::Tcp;
            let replacement = tcp.map_tracked(request, TIMEOUT, &mut epochs).unwrap();
            assert_eq!(replacement.external_addr, grant.external_addr);
            assert_ne!(epochs.generation(SERVER), previous);
            udp.retire_replaced();
            tcp.retire_replaced();
        },
    );
}

#[test]
fn native_pcp_refusal_carries_the_epoch_change_through_an_error() {
    let deny = Arc::new(AtomicBool::new(false));
    let server_deny = Arc::clone(&deny);
    observe_replies(
        MockProtocol::PcpV2,
        move |_, response| {
            let refused = server_deny.load(Ordering::SeqCst);
            response[3] = if refused { 2 } else { 0 };
            response[8..12].copy_from_slice(&(if refused { 0_u32 } else { 900 }).to_be_bytes());
        },
        |endpoint, _| {
            let mut client = open(endpoint);
            let mut epochs = GatewayEpochs::default();
            client
                .map_tracked(mapping_request(), TIMEOUT, &mut epochs)
                .unwrap();
            let previous = epochs.generation(SERVER);
            deny.store(true, Ordering::SeqCst);
            let error = client
                .renew_tracked(0, 120, TIMEOUT, &mut epochs)
                .unwrap_err();
            assert!(error.is::<MappingRefusal>(), "{error:#}");
            assert_ne!(epochs.generation(SERVER), previous);
            client.retire_replaced();
        },
    );
}

#[test]
fn unmatched_pcp_nonce_cannot_advance_a_gateway_generation() {
    let mismatch = Arc::new(AtomicBool::new(false));
    let server_mismatch = Arc::clone(&mismatch);
    observe_replies(
        MockProtocol::PcpV2,
        move |_, response| {
            if server_mismatch.load(Ordering::SeqCst) {
                response[24] ^= 1;
                response[8..12].fill(0);
            } else {
                response[8..12].copy_from_slice(&900_u32.to_be_bytes());
            }
        },
        |endpoint, _| {
            let mut client = open(endpoint);
            let mut epochs = GatewayEpochs::default();
            client
                .map_tracked(mapping_request(), TIMEOUT, &mut epochs)
                .unwrap();
            let previous = epochs.generation(SERVER);
            mismatch.store(true, Ordering::SeqCst);
            assert!(
                client
                    .renew_tracked(0, 120, Duration::from_millis(150), &mut epochs)
                    .is_err()
            );
            assert_eq!(epochs.generation(SERVER), previous);
            client.retire_replaced();
        },
    );
}

#[test]
fn native_and_direct_nat_pmp_reject_a_reset_between_address_and_map() {
    for protocol in [MockProtocol::NatPmpV0, MockProtocol::NatPmpV0DirectOnly] {
        let observed = observe_replies(
            protocol,
            |_, response| match response.len() {
                12 => response[4..8].copy_from_slice(&900_u32.to_be_bytes()),
                16 => response[4..8].fill(0),
                _ => {}
            },
            |endpoint, _| {
                let mut client = open(endpoint);
                let mut epochs = GatewayEpochs::default();
                let error = client
                    .map_tracked(mapping_request(), Duration::from_millis(500), &mut epochs)
                    .unwrap_err();
                assert!(
                    format!("{error:#}").contains("same gateway epoch"),
                    "{error:#}"
                );
                assert_ne!(epochs.generation(SERVER), 0);
                client.retire_replaced();
            },
        );
        assert!(observed.deletes.is_empty());
    }
}

#[test]
fn address_query_reset_precedes_renewal_even_on_a_denial() {
    check_address_query_reset(true);
}

#[test]
fn successful_address_query_reset_stops_before_map_and_allows_recreation() {
    check_address_query_reset(false);
}

fn check_address_query_reset(denied: bool) {
    for protocol in [MockProtocol::NatPmpV0, MockProtocol::NatPmpV0DirectOnly] {
        let reset = Arc::new(AtomicBool::new(false));
        let server_reset = Arc::clone(&reset);
        let maps = Arc::new(AtomicU32::new(0));
        let server_maps = Arc::clone(&maps);
        let observed = observe_replies(
            protocol,
            move |_, response| {
                if response.len() == 16 {
                    server_maps.fetch_add(1, Ordering::SeqCst);
                }
                if response.len() >= 12 {
                    response[4..8].copy_from_slice(&900_u32.to_be_bytes());
                    if server_reset.load(Ordering::SeqCst) {
                        response[4..8].fill(0);
                        if denied {
                            response[3] = 2;
                        }
                    }
                }
            },
            |endpoint, _| {
                let mut client = open(endpoint);
                let mut epochs = GatewayEpochs::default();
                let original = client
                    .map_tracked(mapping_request(), Duration::from_millis(500), &mut epochs)
                    .unwrap();
                assert_eq!(
                    client.nat_pmp_fallback.is_some(),
                    matches!(protocol, MockProtocol::NatPmpV0DirectOnly)
                );
                let previous = epochs.generation(SERVER);
                reset.store(true, Ordering::SeqCst);
                let error = client
                    .renew_tracked(0, 120, TIMEOUT, &mut epochs)
                    .unwrap_err();
                assert_eq!(error.is::<MappingRefusal>(), denied, "{error:#}");
                assert_ne!(epochs.generation(SERVER), previous);
                assert_eq!(maps.load(Ordering::SeqCst), 1);
                client.retire_replaced();
                if !denied {
                    let generation = epochs.generation(SERVER);
                    let mut replacement = open(endpoint);
                    let fresh = replacement
                        .map_tracked(mapping_request(), Duration::from_millis(500), &mut epochs)
                        .unwrap();
                    assert_eq!(fresh.external_addr, original.external_addr);
                    assert_eq!(epochs.generation(SERVER), generation);
                    assert_eq!(maps.load(Ordering::SeqCst), 2);
                    replacement.retire_replaced();
                }
            },
        );
        assert!(observed.deletes.is_empty());
    }
}
