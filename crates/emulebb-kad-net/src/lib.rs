//! Kad UDP transport, obfuscation, request tracking, and wire-dump support.
//!
//! This crate owns the state machines that sit between raw UDP datagrams and
//! typed Kad packets. The exported API is intentionally small because the
//! observable behavior is mostly in transport mode selection, pending-request
//! tracking, and flood handling.

pub mod diag_event;
pub mod error;
pub mod obfuscation;
pub mod rate_limit;
pub mod rpc;
pub mod socket_opts;
pub mod tracker;
pub mod transport;
mod wire_dump;

pub use error::NetError;
pub use obfuscation::ObfuscationLayer;
pub use rate_limit::RateLimiter;
pub use rpc::{
    DESTINATION_WINDOW, ForeignDatagramHandler, KadIpFilter, KadReplyTarget,
    KadUdpProbeReservation, PUBLICATION_WINDOW_PPS, ReceivedKadPacket, RpcClassBudgetConfig,
    RpcConfig, RpcManager, RpcObservabilitySnapshot, RpcResponseOpcodeSnapshot,
    RpcTrackerBucketSnapshot, RpcWorkClass, RpcWorkClassSnapshot, SearchResponseRegistration,
};
pub use tracker::PacketTracker;
pub use transport::{MockTransport, Transport, UdpTransport};
