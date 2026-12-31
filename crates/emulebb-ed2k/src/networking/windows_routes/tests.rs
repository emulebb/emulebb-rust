use super::{default_routes, routes_from_rows};
use std::{collections::HashSet, net::Ipv4Addr};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2},
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_INET},
};

fn indices_from_rows(rows: &[MIB_IPFORWARD_ROW2]) -> HashSet<u32> {
    routes_from_rows(rows).into_keys().collect()
}

#[test]
fn gateway_replacement_on_the_same_adapter_changes_the_route_snapshot() {
    let mut row = route(8, 0);
    let before = routes_from_rows(&[row]);
    let mut next = SOCKADDR_IN {
        sin_family: AF_INET,
        ..Default::default()
    };
    next.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
    row.NextHop = SOCKADDR_INET { Ipv4: next };
    let after = routes_from_rows(&[row]);
    assert_eq!(before[&8], [Ipv4Addr::UNSPECIFIED].into());
    assert_eq!(after[&8], [Ipv4Addr::new(192, 0, 2, 1)].into());
}

fn route(index: u32, prefix_length: u8) -> MIB_IPFORWARD_ROW2 {
    MIB_IPFORWARD_ROW2 {
        InterfaceIndex: index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    ..Default::default()
                },
            },
            PrefixLength: prefix_length,
        },
        ValidLifetime: u32::MAX,
        ..Default::default()
    }
}

#[test]
fn on_link_tunnel_default_is_owned_by_its_index_without_a_gateway_or_name() {
    // The zeroed NextHop models a tunnel's on-link default route. Adapter
    // gateways, friendly names, and GUID strings are not needed for ownership.
    assert_eq!(indices_from_rows(&[route(37, 0)]), [37].into());
}

#[test]
fn distinct_defaults_remain_ambiguous_and_duplicates_collapse() {
    assert_eq!(
        indices_from_rows(&[route(37, 0), route(8, 0), route(37, 0)]),
        [37, 8].into()
    );
}

#[test]
fn specific_expired_loopback_and_non_ipv4_routes_are_not_defaults() {
    let mut expired = route(1, 0);
    expired.ValidLifetime = 0;
    let mut loopback = route(2, 0);
    loopback.Loopback = u8::MAX;
    let mut ipv6 = route(3, 0);
    ipv6.DestinationPrefix.Prefix = SOCKADDR_INET {
        si_family: AF_INET6,
    };
    assert!(indices_from_rows(&[route(4, 24), expired, loopback, ipv6, route(0, 0)]).is_empty());
    assert!(indices_from_rows(&[]).is_empty());
}

#[test]
fn native_route_snapshot_is_readable_without_requiring_a_default_route() {
    default_routes().expect("read native IPv4 route snapshot, including on offline hosts");
}
