use super::*;
use crate::obfuscation::ObfuscationLayer;
use crate::transport::MockTransport;
use std::sync::Arc;

mod admission;
mod flood_observability;
mod foreign_datagram;
mod lookup_pacing;
mod obfuscation;
mod request_response;
mod search_response_correlation;
mod tracker_latency;
mod unsolicited;

fn make_local_addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn make_peer_addr() -> SocketAddr {
    "127.0.0.1:9999".parse().unwrap()
}

fn make_rpc(config: RpcConfig) -> RpcManager {
    let transport = MockTransport::new(make_local_addr());
    let obfuscation = ObfuscationLayer::new(emulebb_kad_proto::NodeId::ZERO, 0, false);
    RpcManager::new(transport, obfuscation, config)
}

fn make_rpc_with_transport(transport: MockTransport) -> RpcManager {
    let obfuscation = ObfuscationLayer::new(emulebb_kad_proto::NodeId::ZERO, 0, false);
    RpcManager::new(transport, obfuscation, RpcConfig::default())
}

fn make_rpc_with_shared_transport(
    transport: Arc<MockTransport>,
    obfuscation: ObfuscationLayer,
) -> RpcManager {
    RpcManager::new(transport, obfuscation, RpcConfig::default())
}

fn publication_rates(global: u32, publish: u32) -> RpcManager {
    make_rpc(RpcConfig {
        max_outbound_pps: global,
        class_budgets: RpcClassBudgetConfig {
            publish_max_outbound_pps: publish,
            ..Default::default()
        },
        ..Default::default()
    })
}

fn assert_publication_rates(rpc: &RpcManager, global: u32, publish: u32) {
    let snapshot = rpc.observability();
    assert_eq!(snapshot.global_max_outbound_pps, global);
    let expected = RpcClassBudgetConfig {
        publish_max_outbound_pps: publish,
        ..Default::default()
    };
    assert_eq!(snapshot.work_classes.len(), 4);
    for row in snapshot.work_classes {
        assert_eq!(
            row.max_outbound_pps,
            expected.max_outbound_pps_for(row.class)
        );
    }
}

#[test]
fn publication_rates_follow_demand_without_raising_other_class_limits() {
    let rpc = publication_rates(32, 30);
    let observer = rpc.clone();
    assert_publication_rates(&observer, 32, 30);
    for (request, global, publish) in [(2, 8, 2), (20, 26, 20), (u32::MAX, 32, 30), (0, 7, 1)] {
        assert_eq!(rpc.set_publish_rate(request), publish);
        assert_publication_rates(&observer, global, publish);
    }
    let rpc = publication_rates(8, 40);
    assert_eq!(rpc.set_publish_rate(40), 8);
    assert_publication_rates(&rpc, 8, 8);
    let rpc = publication_rates(u32::MAX, u32::MAX);
    assert_eq!(rpc.set_publish_rate(u32::MAX), u32::MAX);
    assert_publication_rates(&rpc, u32::MAX, u32::MAX);
}

#[test]
fn an_unlimited_class_or_global_configuration_opts_out_of_dynamic_pacing() {
    for (global, publish) in [(0, 0), (0, 16), (22, 0)] {
        let rpc = publication_rates(global, publish);
        assert_eq!(rpc.set_publish_rate(2), publish);
        assert_publication_rates(&rpc, global, publish);
    }
}

#[test]
fn kad_contact_liveness_expires_and_is_cleared_when_stopped() {
    let rpc = make_rpc(RpcConfig::default());
    *rpc.inner.last_contact_at.lock() =
        Some(std::time::Instant::now() - KAD_CONTACT_LIVENESS + Duration::from_secs(1));
    assert!(rpc.has_had_contact());

    *rpc.inner.last_contact_at.lock() = Some(std::time::Instant::now() - KAD_CONTACT_LIVENESS);
    assert!(!rpc.has_had_contact());

    *rpc.inner.last_contact_at.lock() = Some(std::time::Instant::now());
    rpc.set_kad_enabled(false);
    assert!(!rpc.has_had_contact());
    assert!(rpc.inner.last_contact_at.lock().is_none());
}
