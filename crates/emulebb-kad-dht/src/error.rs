#[derive(Debug, thiserror::Error)]
pub enum DhtError {
    #[error("Kad bind address is required")]
    MissingBindAddr,
    #[error("network error: {0}")]
    Net(#[from] emulebb_kad_net::NetError),
    #[error("no bootstrap nodes available")]
    NoBootstrapNodes,
    #[error("bootstrap failed - no node responded")]
    BootstrapFailed,
    #[error("configured Kad bootstrap seed sweep exhausted")]
    BootstrapSweepExhausted,
    #[error("search timed out")]
    SearchTimeout,
    #[error("publish failed - no node accepted")]
    PublishFailed,
    #[error("publish failed - no closest contacts")]
    PublishNoClosestContacts,
    #[error("publish lookup failed - some requests were locally paced and the rest timed out")]
    PublishLookupPartiallyPaced,
    #[error(
        "publish failed - no contact within tolerance (closest contacts considered: {closest_contacts_considered})"
    )]
    PublishNoAcceptedContacts { closest_contacts_considered: u32 },
    #[error("search capacity is busy")]
    SearchBusy,
    #[error("routing error: {0}")]
    Routing(#[from] emulebb_kad_routing::RoutingError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("nodes.dat parse error")]
    NodesDatParse,
    #[error("invalid Kad routing snapshot")]
    InvalidRoutingSnapshot,
    #[error("Kad routing snapshot exceeds the contact limit")]
    RoutingSnapshotTooLarge,
    #[error("Kad routing persistence generation exhausted")]
    RoutingGenerationExhausted,
    #[error("search semaphore closed")]
    SemaphoreClosed,
    #[error("unexpected packet type")]
    UnexpectedPacket,
}

impl DhtError {
    /// No packet was admitted for the rate-limited operation. A timeout,
    /// partial fanout or an unreported result is not proof of local refusal.
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::Net(emulebb_kad_net::NetError::RateLimited))
    }
}

#[cfg(test)]
mod tests {
    use super::DhtError;

    #[test]
    fn runtime_error_messages_are_ascii_only() {
        assert!(DhtError::MissingBindAddr.to_string().is_ascii());
        assert!(DhtError::BootstrapFailed.to_string().is_ascii());
        assert!(DhtError::PublishFailed.to_string().is_ascii());
        assert!(DhtError::PublishNoClosestContacts.to_string().is_ascii());
        assert!(DhtError::PublishLookupPartiallyPaced.to_string().is_ascii());
        assert!(
            DhtError::PublishNoAcceptedContacts {
                closest_contacts_considered: 3
            }
            .to_string()
            .is_ascii()
        );
        assert!(DhtError::SearchBusy.to_string().is_ascii());
    }
}
