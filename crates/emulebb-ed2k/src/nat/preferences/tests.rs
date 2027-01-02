use super::*;
use TransportProtocol::{Tcp, Udp};

fn confirmed(transport: TransportProtocol, external_port: u16) -> NatPortHint {
    NatPortHint {
        transport: transport.into(),
        external_port,
        scope: [7; 32],
        verified_at_s: 1000,
    }
}

#[test]
fn suggestions_are_scoped_to_one_listener_transport_and_day() {
    let hints = AutomaticPortHints::restored(&[confirmed(Tcp, 41327)]);
    assert_eq!(hints.preference(Tcp, [7; 32], 1000), Some(41327));
    assert_eq!(hints.preference(Udp, [7; 32], 1000), None);
    assert_eq!(hints.preference(Tcp, [8; 32], 1000), None);
    assert_eq!(hints.preference(Tcp, [7; 32], 999), None);
    assert_eq!(
        hints.preference(Tcp, [7; 32], 1001 + NatPortHint::MAX_AGE_S),
        None
    );
    assert!(hints.pending().is_none());
}

#[tokio::test]
async fn confirmations_coalesce_and_a_late_commit_cannot_hide_a_replacement() {
    let hints = AutomaticPortHints::default();
    let tcp = confirmed(Tcp, 41327);
    let udp = confirmed(Udp, 41328);
    hints.verified(tcp);
    hints.changed().await;
    let first = hints.pending().unwrap();
    assert_eq!(first, [tcp]);
    hints.verified(udp);
    hints.acknowledge(&first);
    assert_eq!(hints.pending().unwrap(), [tcp, udp]);
    hints.acknowledge(&[tcp, udp]);
    hints.verified(NatPortHint {
        verified_at_s: 4599,
        ..tcp
    });
    assert!(hints.pending().is_none());
    let mut scopes = PortScopes::default();
    scopes.set(Udp, udp.scope);
    hints.retain_current(scopes, [None, Some(udp.external_port)]);
    assert_eq!(hints.pending().unwrap(), [udp]);
    hints.retain_current(scopes, [None, Some(41329)]);
    assert_eq!(hints.pending().unwrap(), []);
}
