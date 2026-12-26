use std::net::SocketAddr;

/// Kad transport-layer failures surfaced by `emulebb-kad-net`.
///
/// These errors sit at the UDP/RPC boundary: socket I/O, packet decode,
/// timeout handling, and the oracle-shaped flood tracker.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// Binding the shared UDP port failed before interface pinning.
    #[error("UDP bind failed: {0}")]
    Bind(#[source] std::io::Error),
    /// Raw socket I/O failed while reading or writing a datagram.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The datagram decoded to an invalid Kad wire shape.
    #[error("protocol error: {0}")]
    Proto(#[from] emulebb_kad_proto::ProtoError),
    /// An outbound request expired before the expected response arrived.
    #[error("request timed out after {secs}s to {addr}")]
    Timeout { addr: SocketAddr, secs: u64 },
    /// An internal response or control channel closed unexpectedly.
    #[error("channel closed")]
    ChannelClosed,
    /// Kad packet handling is paused while the shared UDP socket remains open
    /// for eD2K client-UDP traffic.
    #[error("Kad is stopped")]
    KadStopped,
    /// A typed Kad datagram was addressed to its own UDP socket.
    #[error("Kad target is the local UDP endpoint")]
    LocalEndpoint,
    /// The local outbound rate limiter rejected the send attempt.
    #[error("rate limited")]
    RateLimited,
    /// The owner withdrew the operation before UDP dispatch.
    #[error("request cancelled before UDP dispatch")]
    RequestCancelled,
    /// UDP to this destination would invalidate an unsolicited firewall test.
    #[error("peer {0} is reserved for an unsolicited firewall test")]
    FirewallTesterReserved(std::net::IpAddr),
    /// The datagram was too short to be a valid Kad UDP frame.
    #[error("packet too short ({len} bytes)")]
    PacketTooShort { len: usize },
    /// The oracle-style packet tracker rejected this peer as currently flooded.
    #[error("peer {0} is flood-blocked")]
    FloodBlocked(std::net::IpAddr),
}

impl NetError {
    /// Distinguish an unavailable listener from socket option failures.
    pub fn bind_error_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Bind(error) => Some(error.kind()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NetError;
    use std::io::ErrorKind;

    #[test]
    fn a_denied_bind_is_distinct_from_a_denied_interface_pin() {
        let kind = ErrorKind::PermissionDenied;
        assert_eq!(NetError::Bind(kind.into()).bind_error_kind(), Some(kind));
        assert_eq!(NetError::Io(kind.into()).bind_error_kind(), None);
    }
}
