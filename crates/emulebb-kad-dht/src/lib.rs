#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod error;
pub mod node;
pub mod publish;
pub mod search;
pub mod traversal;
pub mod types;

pub use emulebb_kad_net::{
    DESTINATION_WINDOW, ForeignDatagramHandler, KadReplyTarget, PUBLICATION_WINDOW_PPS,
    ReceivedKadPacket, RpcClassBudgetConfig, RpcObservabilitySnapshot, RpcWorkClass,
    RpcWorkClassSnapshot, socket_opts,
};
pub use error::DhtError;
pub use node::{
    DhtConfig, DhtInstance, DhtNode, HelloRoutingMutation, HelloRoutingOutcome,
    HelloRoutingUnchangedReason, KadRoutingContactSnapshot, KadRoutingSummaryCounts,
    RoutingKeyProjection, RoutingProbeHealth, RoutingProjection, RoutingProjectionToken,
    RoutingRestoreOutcome, RoutingSnapshotContact,
};
pub use publish::{KeywordPublishEntry, PublishAttemptStats};
pub use search::{KadSearchCompletion, KadSearchStream};
pub use types::{
    FirewallCheckHelper, KadAichCandidate, KadCallbackSearchDispatchOutcome,
    KadCallbackSearchNotDispatchedReason, KadSearchStartError, KadSearchTerminalReason, NoteResult,
    SearchResult, SourceResult,
};

/// Same-machine bind IP for tests that open a real socket.
#[cfg(test)]
pub(crate) fn test_bind_ip() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::LOCALHOST
}
