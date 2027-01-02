use super::*;
use crate::nat::{MappingExposure, TransportProtocol};

const ROOT: &str = "http://192.168.1.1:1910/root.xml";
const IGD: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
const UUID: &str = "132abb73-6519-4c79-bda6-1fe94b9b2437";

fn record(uuid: &str, target: &str) -> DiscoveredDevice {
    DiscoveredDevice {
        description_url: ROOT.into(),
        search_target: Some(target.into()),
        usn: Some(format!("uuid:{uuid}::{target}")),
        scope_id: 0,
    }
}

#[test]
fn upnp_preferences_require_one_unambiguous_device_for_the_selected_description() {
    let id = Uuid::parse_str(UUID).unwrap();
    let root = record(UUID, "upnp:rootdevice");
    let device = record(&UUID.to_ascii_uppercase(), IGD);
    let service = record("other", "urn:schemas-upnp-org:service:WANIPConnection:2");
    assert_eq!(device_id(&[service], ROOT), None);
    assert_eq!(device_id(&[root.clone(), device.clone()], ROOT), Some(id));
    assert_eq!(
        device_id(
            std::slice::from_ref(&device),
            "http://192.168.1.1/another.xml"
        ),
        None
    );
    let mut mismatch = device.clone();
    mismatch.search_target = Some("upnp:rootdevice".into());
    for invalid in [
        mismatch,
        record("malformed", IGD),
        record(&Uuid::nil().to_string(), IGD),
        record("ab79b9c7-20d0-410c-bb3f-aa903ea97136", IGD),
        DiscoveredDevice {
            usn: None,
            ..device
        },
    ] {
        assert_eq!(device_id(&[root.clone(), invalid], ROOT), None);
    }
}

#[test]
fn upnp_preferences_separate_routers_wans_services_and_listeners() {
    let gateway = GatewaySummary {
        status: GatewayStatus::Connected,
        root_description_url: ROOT.into(),
        control_url: "http://192.168.1.1/control".into(),
        service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".into(),
        local_ip: Some("192.168.1.50".into()),
        gateway_ip: Some("192.168.1.1".into()),
        external_ip: Some("93.184.216.34".into()),
    };
    let config = NatConfig {
        enabled: true,
        bind_ip: gateway.local_ip.clone(),
        ..NatConfig::default()
    };
    let wan = Ipv4Addr::new(93, 184, 216, 34);
    let id = Uuid::parse_str(UUID).unwrap();
    let tcp = MappingSpec {
        name: "ed2k_tcp".into(),
        local_addr: ([192, 168, 1, 50], 4662).into(),
        protocol: TransportProtocol::Tcp,
        exposure: MappingExposure::Required,
        preferred_external_port: None,
    };
    let scope = GatewayScope::from_discovery(&gateway, id, &config, wan).unwrap();
    let key = scope.for_listener(&tcp).unwrap();
    let other = Uuid::from_u128(id.as_u128() ^ 1);
    let mut moved = gateway.clone();
    moved.control_url.push('2');
    for new in [
        GatewayScope::from_discovery(&gateway, other, &config, wan),
        GatewayScope::from_discovery(&gateway, id, &config, Ipv4Addr::new(93, 184, 216, 35)),
        GatewayScope::from_discovery(&moved, id, &config, wan),
    ] {
        let current = new.unwrap();
        assert_ne!(current.generation(), scope.generation());
        assert_ne!(current.for_listener(&tcp).unwrap(), key);
    }
    let mut changed = tcp.clone();
    changed.local_addr.set_port(4663);
    assert_ne!(scope.for_listener(&changed).unwrap(), key);
    changed = tcp.clone();
    changed.protocol = TransportProtocol::Udp;
    assert_ne!(scope.for_listener(&changed).unwrap(), key);
    changed.preferred_external_port = Some(4662);
    assert!(scope.for_listener(&changed).is_none());
    changed = tcp.clone();
    changed.local_addr = ([192, 168, 1, 51], 4662).into();
    assert!(scope.for_listener(&changed).is_none());
    for public in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(100, 64, 1, 1),
    ] {
        assert!(GatewayScope::from_discovery(&gateway, id, &config, public).is_none());
    }
    moved.control_url = "http://192.168.1.2/control".into();
    assert!(GatewayScope::from_discovery(&moved, id, &config, wan).is_none());
    for changed in [
        NatConfig {
            bind_ip: None,
            ..config.clone()
        },
        NatConfig {
            external_ip_override: Some(wan.to_string()),
            ..config.clone()
        },
        NatConfig {
            igd_ip: gateway.gateway_ip.clone(),
            ..config
        },
    ] {
        assert!(GatewayScope::from_discovery(&gateway, id, &changed, wan).is_none());
    }
}
