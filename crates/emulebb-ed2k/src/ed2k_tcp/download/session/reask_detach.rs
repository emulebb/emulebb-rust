use std::net::SocketAddr;
use std::time::Duration;

use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_tcp::obfuscation::should_obfuscate_client_udp;

use super::{DownloadSessionState, Ed2kPeerDownloadOutcome};

#[cfg(feature = "packet-diagnostics")]
const DIAGNOSTIC_INITIAL_REASK_DELAY_ENV: &str = "EMULEBB_RUST_DIAGNOSTIC_INITIAL_REASK_DELAY_SECS";
#[cfg(any(feature = "packet-diagnostics", test))]
const MAX_DIAGNOSTIC_INITIAL_REASK_DELAY_SECS: u64 = 60;

/// Returns the stock first-reask delay, except for the tightly bounded
/// diagnostics-only live-proof override.
fn queued_initial_reask_delay() -> Duration {
    #[cfg(feature = "packet-diagnostics")]
    if let Ok(raw) = std::env::var(DIAGNOSTIC_INITIAL_REASK_DELAY_ENV) {
        if let Some(delay) = parse_diagnostic_initial_reask_delay(&raw) {
            tracing::warn!(
                delay_secs = delay.as_secs(),
                "using diagnostics-only accelerated initial UDP reask delay"
            );
            return delay;
        }
        tracing::warn!(
            value = raw,
            "ignoring invalid diagnostics-only initial UDP reask delay"
        );
    }
    crate::ed2k_client_udp::FILE_REASK_TIME
}

#[cfg(any(feature = "packet-diagnostics", test))]
fn parse_diagnostic_initial_reask_delay(raw: &str) -> Option<Duration> {
    raw.parse::<u64>()
        .ok()
        .filter(|seconds| *seconds <= MAX_DIAGNOSTIC_INITIAL_REASK_DELAY_SECS)
        .map(Duration::from_secs)
}

/// Return the incomplete outcome for a queued peer, detaching it to UDP reask
/// only after the live TCP queue session is gone or timed out.
pub(super) fn incomplete_or_detached_queued_source(
    reask_register: &Option<crate::ed2k_client_udp::ReaskSourceHandle>,
    peer_addr: SocketAddr,
    job_token: emulebb_metadata::JobToken,
    file_hash: Ed2kHash,
    session_state: &DownloadSessionState,
    local_connect_options: u8,
) -> Ed2kPeerDownloadOutcome {
    // WHY: MFC keeps the TCP queue session usable while it is connected; UDP
    // reask is only used when the socket is gone. Detach queued sources only on
    // incomplete exits, not on the queue-rank packet itself, so late accepts can
    // still start a transfer.
    if session_state.queued_until.is_some()
        && try_detach_queued_source_for_reask(
            reask_register,
            peer_addr,
            job_token,
            file_hash,
            session_state,
            local_connect_options,
        )
    {
        Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask
    } else {
        Ed2kPeerDownloadOutcome::AcceptedButIncomplete
    }
}

/// Detach a queued source onto UDP reask when reask is enabled and the peer is
/// UDP-eligible (eMuleBB `QueuedDetached`).
fn try_detach_queued_source_for_reask(
    reask_register: &Option<crate::ed2k_client_udp::ReaskSourceHandle>,
    peer_addr: SocketAddr,
    job_token: emulebb_metadata::JobToken,
    file_hash: Ed2kHash,
    session_state: &DownloadSessionState,
    local_connect_options: u8,
) -> bool {
    let Some(handle) = reask_register else {
        return false;
    };
    let SocketAddr::V4(v4) = peer_addr else {
        return false;
    };
    let eligible = crate::ed2k_client_udp::udp_reask_eligible(
        session_state.peer_udp_port,
        session_state.peer_udp_version,
        true,
        false,
        false,
        false,
    );
    // A HighID is the actual peer IPv4 in wire byte order. An address
    // ending in .0 then falls below the numeric LowID cutoff.
    let observed_wire_id = u32::from_le_bytes(v4.ip().octets());
    let matches_observed_high_id =
        observed_wire_id != 0 && session_state.peer_identity.client_id() == Some(observed_wire_id);
    let low_id = session_state.peer_identity.is_low_id() && !matches_observed_high_id;
    tracing::debug!(
        "reask detach check for {peer_addr}: peer_udp_port={} peer_udp_version={} low_id={low_id} eligible={eligible}",
        session_state.peer_udp_port,
        session_state.peer_udp_version,
    );
    if !eligible {
        return false;
    }
    if low_id {
        // WHY: A TCP hello can advertise a LowID peer's buddy endpoint but not
        // its buddy id. MFC only emits LowID UDP reasks when the buddy id is
        // known from Kad source discovery, so TCP-discovered LowID queue sources
        // must stay on the normal reconnect/callback path instead of being
        // stranded in the UDP reask loop.
        tracing::debug!(
            "not detaching LowID queued source {peer_addr} for UDP reask: missing buddy id"
        );
        return false;
    }
    // Stock chooses UDP encryption from HELLO capabilities. The UDP worker
    // checks the current public IP and nonzero peer hash when it sends.
    let peer_connect_options = session_state.peer_connect_options.unwrap_or_default();
    let should_crypt = should_obfuscate_client_udp(local_connect_options, peer_connect_options);
    handle.detach(crate::ed2k_client_udp::ReaskDetachArgs {
        job_token,
        file_hash,
        endpoint: (*v4.ip(), session_state.peer_udp_port),
        // The connected session's remote TCP port — the key core leased this
        // source under (source_endpoint_key), carried so the loop's release
        // events address the lease core actually holds.
        tcp_port: v4.port(),
        udp_version: session_state.peer_udp_version,
        source_exchange: session_state
            .remote_supports_source_exchange2
            .then_some(session_state.source_exchange_plan),
        last_tcp_file_request: session_state.last_tcp_file_request,
        lease_id: None,
        initial_reask_delay: queued_initial_reask_delay(),
        user_hash: session_state.peer_user_hash,
        should_crypt,
        low_id,
        buddy_endpoint: session_state.peer_buddy_endpoint,
        buddy_id: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_client_udp::{ReaskCommand, reask_command_channel};
    use crate::ed2k_tcp::download::session::DownloadSessionState;
    use crate::ed2k_tcp::established_peer::EstablishedPeerIdentity;
    use crate::ed2k_tcp::{EMULE_CRYPT_REQUESTS, EMULE_CRYPT_SUPPORTS};
    use std::net::Ipv4Addr;
    use tokio::time::Instant;

    fn session_state(low_id: bool) -> DownloadSessionState {
        let mut state =
            DownloadSessionState::new(false, false, false, Some([0x42; 16]), None, None);
        state.queued_until = Some(Instant::now());
        state.peer_udp_port = 4672;
        state.peer_udp_version = 4;
        state.peer_connect_options = Some(EMULE_CRYPT_SUPPORTS | EMULE_CRYPT_REQUESTS);
        state.peer_identity = EstablishedPeerIdentity {
            client_id: Some(if low_id { 1 } else { 0x0100_0000 }),
            server_endpoint: None,
        };
        state.peer_buddy_endpoint = Some((Ipv4Addr::new(198, 51, 100, 10), 5000));
        state
    }

    #[test]
    fn high_id_queued_source_detaches_for_udp_reask() {
        let file_hash = Ed2kHash::from_bytes([0x5a; 16]);
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(file_hash);
        let peer_addr = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 4662);
        let state = session_state(false);
        let (handle, mut rx) = reask_command_channel();

        assert!(try_detach_queued_source_for_reask(
            &Some(handle),
            peer_addr,
            job_token,
            file_hash,
            &state,
            EMULE_CRYPT_SUPPORTS,
        ));

        match rx.try_recv().expect("register command") {
            ReaskCommand::Register(args) => {
                assert_eq!(args.job_token, job_token);
                assert_eq!(args.file_hash, file_hash);
                assert_eq!(args.endpoint, (Ipv4Addr::new(192, 0, 2, 10), 4672));
                // The TCP lease key port (core's source_endpoint_key), distinct
                // from the UDP routing port above (RUST-PAR-017 DL-11).
                assert_eq!(args.tcp_port, 4662);
                assert_eq!(args.udp_version, 4);
                assert_eq!(
                    args.initial_reask_delay,
                    crate::ed2k_client_udp::FILE_REASK_TIME
                );
                assert_eq!(args.user_hash, Some([0x42; 16]));
                assert!(args.should_crypt);
                assert!(!args.low_id);
                assert_eq!(
                    args.buddy_endpoint,
                    Some((Ipv4Addr::new(198, 51, 100, 10), 5000))
                );
                assert_eq!(args.buddy_id, None);
            }
            other => panic!("expected Register, got {other:?}"),
        }
    }

    #[test]
    fn high_id_ending_in_zero_detaches_for_udp_reask_when_it_matches_the_tcp_peer() {
        let file_hash = Ed2kHash::from_bytes([0x5b; 16]);
        let (_store, token) = crate::ed2k_transfer::test_support::admit_protocol_job(file_hash);
        let peer_ip = Ipv4Addr::new(192, 0, 2, 0);
        let peer_addr = SocketAddr::from((peer_ip, 4662));
        let mut state = session_state(true);
        state.peer_identity.client_id = Some(0x0002_00c0);
        assert!(state.peer_identity.is_low_id());
        let (handle, mut rx) = reask_command_channel();

        assert!(try_detach_queued_source_for_reask(
            &Some(handle),
            peer_addr,
            token,
            file_hash,
            &state,
            0,
        ));

        let ReaskCommand::Register(args) = rx.try_recv().unwrap() else {
            panic!("expected a direct UDP reask registration");
        };
        assert_eq!(args.endpoint, (peer_ip, 4672));
        assert_eq!(args.tcp_port, 4662);
        assert!(!args.low_id);
    }

    #[test]
    fn low_id_tcp_queued_source_without_buddy_id_stays_on_tcp_path() {
        let file_hash = Ed2kHash::from_bytes([0x6b; 16]);
        let (_job_store, job_token) =
            crate::ed2k_transfer::test_support::admit_protocol_job(file_hash);
        let peer_addr = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 0).into(), 4662);
        let state = session_state(true);
        let (handle, mut rx) = reask_command_channel();

        assert!(!try_detach_queued_source_for_reask(
            &Some(handle),
            peer_addr,
            job_token,
            file_hash,
            &state,
            0,
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn udp_reask_requires_the_advertised_version_and_preserves_wire_shape() {
        use crate::ed2k_client_udp::{OutboundReaskTarget, build_reask_file_ping_datagram};

        let hash = Ed2kHash::from_bytes([0x51; 16]);
        let (_store, token) = crate::ed2k_transfer::test_support::admit_protocol_job(hash);
        let address = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 30), 4662));
        for (version, expected_len) in [(0, 0), (1, 18), (2, 18), (3, 20), (4, 23)] {
            let mut state = session_state(false);
            state.peer_udp_version = version;
            let (handle, mut requests) = reask_command_channel();
            let outcome = incomplete_or_detached_queued_source(
                &Some(handle),
                address,
                token,
                hash,
                &state,
                0,
            );
            if version == 0 {
                assert_eq!(outcome, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
                assert!(requests.try_recv().is_err());
                continue;
            }
            assert_eq!(outcome, Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask);
            let ReaskCommand::Register(request) = requests.try_recv().unwrap() else {
                panic!("expected a UDP reask registration");
            };
            assert_eq!(request.udp_version, version);
            assert!(!request.should_crypt);
            let bytes = build_reask_file_ping_datagram(
                &hash,
                Some(&[true]),
                3,
                request.udp_version,
                &OutboundReaskTarget {
                    dest_user_hash: request.user_hash.unwrap(),
                    our_public_ip: [192, 0, 2, 31],
                    obfuscate: request.should_crypt,
                },
            );
            assert_eq!(bytes.len(), expected_len);
        }
    }

    #[test]
    fn diagnostics_initial_reask_delay_override_is_bounded() {
        assert_eq!(
            parse_diagnostic_initial_reask_delay("0"),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_diagnostic_initial_reask_delay("60"),
            Some(Duration::from_secs(60))
        );
        assert_eq!(parse_diagnostic_initial_reask_delay("61"), None);
        assert_eq!(parse_diagnostic_initial_reask_delay("invalid"), None);
    }
}
