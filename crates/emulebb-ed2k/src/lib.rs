pub mod ban_store;
pub mod buddy_socket;
mod client_udp_version;
pub mod config;
pub mod diag_event;
pub mod disk_space;
mod ed2k_client_udp;
mod ed2k_client_udp_obfuscation;
mod ed2k_string;
mod file_link_source;
mod file_name;
mod file_type;
pub use client_udp_version::{
    CURRENT_CLIENT_UDP_VERSION, configure_local_client_udp_version, local_client_udp_version,
};
#[cfg(feature = "packet-diagnostics")]
pub use ed2k_client_udp::DiagnosticQueuedSourceReask;
pub use ed2k_client_udp::{
    DirectCallbackArgs, DirectCallbackDispatchOutcome, DirectCallbackSender, ReaskCommand,
    ReaskCommandReceiver, ReaskDetachArgs, ReaskEvent, ReaskEventReceiver, ReaskEventSender,
    ReaskSourceHandle, reask_command_channel, reask_event_channel, run_ed2k_udp_reask_loop,
};
pub mod bound_dns;
#[expect(
    dead_code,
    reason = "public parity module retains staged and test-only server protocol seams"
)]
pub mod ed2k_server;
#[expect(
    dead_code,
    reason = "public parity module retains staged and test-only peer protocol seams"
)]
pub mod ed2k_tcp;
#[expect(
    dead_code,
    reason = "public parity module retains staged and cross-crate test transfer seams"
)]
pub mod ed2k_transfer;
mod ed2k_wire;
pub mod ipfilter;
pub mod kad_firewall;
pub mod long_path;
pub mod nat;
pub mod networking;
mod port_test;
pub use port_test::PortTestRegistry;
pub mod public_ip_probe;
pub mod reachability;
pub mod shared_publish_rank;
pub mod stun;
pub mod tcp_error_flood;

#[cfg(feature = "fuzzing")]
pub mod fuzzing;

pub use file_link_source::{
    Ed2kFileLinkSourceHint, Ed2kFileLinkSourceHost, parse_ed2k_file_link_source_hint,
};
pub use file_name::{ed2k_file_extension, ed2k_file_matches_extension, normalize_ed2k_file_name};
pub use file_type::Ed2kFileType;
pub use nat::{
    MappedEndpoint, MappedEndpointSnapshot, MappingExposure, MappingLease, MappingLeaseKind,
    MappingSpec, MiniupnpcPortMappingProvider, NatBackend, NatCapableAgent, NatConfig, NatManager,
    NatManagerBuilder, NatStatus, NatStatusSnapshot, NoopReachabilityStrategy,
    PcpNatPmpPortMappingProvider, PortMappingProvider, ReachabilityStrategy, SelectedGateway,
    TransportProtocol, built_in_port_mapping_providers, default_nat_backend_order,
};
pub use networking::{
    InterfaceAddressFamily, InterfaceBindingReport, InterfaceBindingSelection,
    InterfaceSelectionState, NetworkInterface, NetworkInterfaceAddress, NetworkReport,
    ResolvedInterfaceBindingReport, build_interface_binding_report, detect_interfaces,
    recommend_interface, resolve_bind_ip,
};
pub use reachability::{
    ReachabilityRuntimeAuthority, ReachabilityRuntimeLease, ReachabilityUpdate,
    RuntimeReachabilityWriter, ServerReachabilityLease, ServerReachabilityWriter,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashType {
    Ed2k(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopularHash {
    pub hash: HashType,
    pub display_name: String,
    pub size: u64,
    pub source_count: u32,
}

/// Same-machine bind IP for tests that open a real socket.
#[cfg(test)]
pub(crate) fn test_bind_ip() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::LOCALHOST
}

#[cfg(test)]
pub(crate) mod paths {
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn unique_test_dir(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let path = rust_test_tmp_root().join(format!(
            "emulebb-rust-{name}-{}-{stamp}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test directory");
        path
    }

    fn rust_test_tmp_root() -> PathBuf {
        if let Some(root) = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH") {
            return PathBuf::from(root);
        }
        std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
            .map(PathBuf::from)
            .map(|root| root.join("tmp").join("emulebb-rust-tests"))
            .unwrap_or_else(|| std::env::temp_dir().join("emulebb-rust-tests"))
    }
}
