use std::sync::Arc;
use tokio::time::Instant;

use super::super::super::{
    ED2K_SOURCE_EXCHANGE2_VERSION, Ed2kPeerSecureIdentState,
    hello::{DecodedHelloProfile, ExtendedRequestNegotiation},
};
use super::super::super::{browse::BrowsePeer, established_peer::EstablishedPeerIdentity};
use super::super::ActiveDownloadPiece;
use super::super::stale_guard::StaleBlockPacketGuard;

/// Connection-scoped peer state retained while full A4AF switches the requested
/// file in place. File-specific startup, availability, and block state stay in
/// [`DownloadSessionState`] and are reset for every file.
#[derive(Debug, Clone, Default)]
pub(in crate::ed2k_tcp) struct DownloadConnectionState {
    peer_secure_ident: Ed2kPeerSecureIdentState,
    browse_peer: Option<BrowsePeer>,
    hello_complete: bool,
    secure_ident_started: bool,
    remote_supports_aich: bool,
    remote_supports_large_files: bool,
    remote_supports_secure_ident: bool,
    remote_supports_file_identifiers: bool,
    remote_supports_multipacket: bool,
    remote_supports_ext_multipacket: bool,
    remote_supports_unicode: bool,
    extended_requests: ExtendedRequestNegotiation,
    remote_source_exchange_version: u8,
    remote_supports_source_exchange: bool,
    remote_supports_source_exchange2: bool,
    peer_user_hash: Option<[u8; 16]>,
    peer_client_software: String,
    peer_connect_options: Option<u8>,
    peer_udp_port: u16,
    peer_udp_version: u8,
    peer_identity: EstablishedPeerIdentity,
    peer_buddy_endpoint: Option<(std::net::Ipv4Addr, u16)>,
}

impl DownloadConnectionState {
    /// Hand the live identity back to the listener, including secure-ident
    /// exchanges and legacy capabilities received during the download.
    pub(in crate::ed2k_tcp) fn into_listener_state(
        self,
    ) -> (
        Ed2kPeerSecureIdentState,
        Option<BrowsePeer>,
        EstablishedPeerIdentity,
        ExtendedRequestNegotiation,
    ) {
        (
            self.peer_secure_ident,
            self.browse_peer,
            self.peer_identity,
            self.extended_requests,
        )
    }

    /// Expected discovery identity is never evidence of a completed hello.
    pub(in crate::ed2k_tcp) fn observed_peer_hash(&self) -> Option<[u8; 16]> {
        self.hello_complete.then_some(self.peer_user_hash).flatten()
    }

    pub(in crate::ed2k_tcp) fn from_inbound_hello(
        profile: &DecodedHelloProfile,
        peer_secure_ident: &Ed2kPeerSecureIdentState,
        secure_ident_started: bool,
    ) -> Self {
        Self {
            peer_secure_ident: peer_secure_ident.clone(),
            browse_peer: Some(BrowsePeer::from_hello(profile)),
            hello_complete: true,
            secure_ident_started,
            remote_supports_aich: profile.supports_aich,
            remote_supports_large_files: profile.supports_large_files,
            remote_supports_secure_ident: profile.supports_secure_ident,
            remote_supports_file_identifiers: profile.supports_file_identifiers,
            remote_supports_multipacket: profile.supports_multipacket,
            remote_supports_ext_multipacket: profile.supports_ext_multipacket,
            remote_supports_unicode: profile.misc_options1.unicode_support,
            extended_requests: ExtendedRequestNegotiation::from_hello(profile),
            remote_source_exchange_version: profile.source_exchange_version,
            remote_supports_source_exchange: profile.supports_source_exchange,
            remote_supports_source_exchange2: profile.supports_source_exchange2,
            peer_user_hash: Some(profile.identity.user_hash),
            peer_client_software: profile.client_software.clone().unwrap_or_default(),
            peer_connect_options: Some(profile.connect_options),
            peer_udp_port: profile.identity.udp_port,
            peer_udp_version: profile.misc_options1.udp_version,
            peer_identity: EstablishedPeerIdentity::from_hello(profile),
            peer_buddy_endpoint: profile.buddy.map(|buddy| (buddy.ip, buddy.udp_port)),
        }
    }
}

pub(super) struct DownloadSessionState {
    pub(super) peer_secure_ident: Ed2kPeerSecureIdentState,
    pub(super) browse_peer: Option<BrowsePeer>,
    pub(super) hello_complete: bool,
    pub(super) secure_ident_started: bool,
    pub(super) remote_supports_aich: bool,
    pub(super) remote_supports_large_files: bool,
    pub(super) remote_supports_secure_ident: bool,
    pub(super) remote_supports_file_identifiers: bool,
    pub(super) remote_supports_multipacket: bool,
    pub(super) remote_supports_ext_multipacket: bool,
    pub(super) remote_supports_unicode: bool,
    pub(super) extended_requests: ExtendedRequestNegotiation,
    pub(super) remote_source_exchange_version: u8,
    pub(super) remote_supports_source_exchange: bool,
    pub(super) remote_supports_source_exchange2: bool,
    pub(super) source_exchange_plan: crate::ed2k_transfer::SourceExchangePlan,
    pub(super) source_exchange_allowed: bool,
    pub(super) startup_file_requests_sent: bool,
    pub(super) last_tcp_file_request: Option<std::time::Instant>,
    pub(super) startup_file_response_received: bool,
    pub(super) source_request_sent: bool,
    /// Whether a peer's file identifier / startup metadata has advertised an
    /// AICH root for this file. Gates the OP_HASHSETREQUEST2 `request_aich`
    /// flag: we only fetch the AICH hashset when a peer signalled it has one.
    /// This is just a "has the peer offered AICH" signal, NOT a trust decision
    /// -- a network-learned root still needs IP corroboration before it can
    /// authorize salvage (see `record_network_aich_root`).
    pub(super) peer_advertised_aich_root: Option<[u8; 20]>,
    pub(super) aich_file_hash_requested: bool,
    pub(super) hashset_requested: bool,
    /// One AICH-set attempt per connection, bound to the accepted generation.
    /// Keep the attempted generation after consuming the reply: the wire has
    /// no request ID with which to distinguish a delayed ABA response.
    pub(super) aich_hashset_requested_generation: Option<u64>,
    pub(super) aich_hashset_answer_pending: bool,
    pub(super) hashset_requested_at: Option<Instant>,
    pub(super) upload_requested: bool,
    pub(super) returning_grant_stop: Option<tokio_util::sync::CancellationToken>,
    /// The next queue-rank packet is solicited by OP_STARTUPLOADREQ (or by an
    /// accepted slot), matching MFC `m_fQueueRankPending`. Once consumed, ranks
    /// received while not downloading feed the unsolicited-rank flood guard.
    pub(super) queue_rank_pending: bool,
    pub(super) upload_accepted: bool,
    pub(super) last_upload_grant_at: Option<Instant>,
    pub(super) part_response_deadline: Option<Instant>,
    pub(super) queued_until: Option<Instant>,
    pub(super) active_piece_request: Option<ActiveDownloadPiece>,
    pub(super) completed_block_count: usize,
    pub(super) session_payload_down: u64,
    pub(super) grant_payload_baseline: u64,
    pub(super) peer_user_hash: Option<[u8; 16]>,
    pub(super) peer_client_software: String,
    pub(super) peer_connect_options: Option<u8>,
    /// Peer's advertised eD2k UDP port (hello or OP_EMULEINFO), 0 if none.
    /// Used to detach a queued source onto UDP reask.
    pub(super) peer_udp_port: u16,
    /// Peer's advertised eD2k UDP version (hello or OP_EMULEINFO), 0 if unknown.
    pub(super) peer_udp_version: u8,
    /// Mutable client/server identity established by HELLO and later updated by
    /// OP_CHANGE_CLIENT_ID for callback and queued-source routing.
    pub(super) peer_identity: EstablishedPeerIdentity,
    /// The source's Kad buddy endpoint (ip, udp_port) decoded from its hello
    /// `CT_EMULE_BUDDYIP`/`CT_EMULE_BUDDYUDP`; `None` unless it advertised a buddy.
    pub(super) peer_buddy_endpoint: Option<(std::net::Ipv4Addr, u16)>,
    /// Connected peer's advertised per-part availability (OP_FILESTATUS), `None`
    /// until a status frame is seen. Gates part picking so we only request parts
    /// the peer holds (master `sender->IsPartAvailable`).
    pub(super) peer_part_bitmap: Option<Arc<[bool]>>,
    pub(super) rare_opportunity: Option<crate::ed2k_transfer::Ed2kRarePartOpportunity>,
    /// Parts whose MD4 verification just failed and which need an OP_AICHREQUEST
    /// to drive ICH block salvage. Drained by the session once a trusted AICH
    /// root is known and the peer supports AICH.
    /// Ownership follows this exact peer session and active transfer execution.
    pub(super) aich_request: Option<crate::ed2k_transfer::AichRecoveryPermit>,
    /// Rolling 32-in-15s stale block-packet cancel guard (oracle
    /// `ShouldAbortAfterStaleBlockPacket`, DownloadClient.cpp:2690-2712): stale
    /// / duplicate block payload is dropped and counted here instead of ending
    /// the session; only a sustained burst cancels the transfer.
    pub(super) stale_block_guard: StaleBlockPacketGuard,
}

impl DownloadSessionState {
    pub(super) fn new(
        initial_hello_complete: bool,
        initial_secure_ident_started: bool,
        source_exchange_allowed: bool,
        peer_user_hash: Option<[u8; 16]>,
        peer_connect_options: Option<u8>,
        connection_state: Option<&DownloadConnectionState>,
    ) -> Self {
        let connection_state =
            connection_state
                .cloned()
                .unwrap_or_else(|| DownloadConnectionState {
                    hello_complete: initial_hello_complete,
                    secure_ident_started: initial_secure_ident_started,
                    remote_supports_aich: initial_hello_complete,
                    remote_supports_secure_ident: initial_hello_complete,
                    remote_supports_multipacket: initial_hello_complete,
                    remote_supports_ext_multipacket: initial_hello_complete,
                    remote_supports_unicode: initial_hello_complete,
                    remote_source_exchange_version: if initial_hello_complete {
                        ED2K_SOURCE_EXCHANGE2_VERSION
                    } else {
                        0
                    },
                    remote_supports_source_exchange: initial_hello_complete,
                    remote_supports_source_exchange2: initial_hello_complete,
                    peer_user_hash,
                    peer_connect_options,
                    ..DownloadConnectionState::default()
                });
        Self {
            peer_secure_ident: connection_state.peer_secure_ident,
            browse_peer: connection_state.browse_peer,
            hello_complete: connection_state.hello_complete,
            secure_ident_started: connection_state.secure_ident_started,
            remote_supports_aich: connection_state.remote_supports_aich,
            remote_supports_large_files: connection_state.remote_supports_large_files,
            remote_supports_secure_ident: connection_state.remote_supports_secure_ident,
            remote_supports_file_identifiers: connection_state.remote_supports_file_identifiers,
            remote_supports_multipacket: connection_state.remote_supports_multipacket,
            remote_supports_ext_multipacket: connection_state.remote_supports_ext_multipacket,
            remote_supports_unicode: connection_state.remote_supports_unicode,
            extended_requests: connection_state.extended_requests,
            remote_source_exchange_version: connection_state.remote_source_exchange_version,
            remote_supports_source_exchange: connection_state.remote_supports_source_exchange,
            remote_supports_source_exchange2: connection_state.remote_supports_source_exchange2,
            source_exchange_plan: Default::default(),
            source_exchange_allowed,
            startup_file_requests_sent: false,
            last_tcp_file_request: None,
            startup_file_response_received: false,
            source_request_sent: false,
            peer_advertised_aich_root: None,
            aich_file_hash_requested: false,
            hashset_requested: false,
            aich_hashset_requested_generation: None,
            aich_hashset_answer_pending: false,
            hashset_requested_at: None,
            upload_requested: false,
            returning_grant_stop: None,
            queue_rank_pending: false,
            upload_accepted: false,
            last_upload_grant_at: None,
            part_response_deadline: None,
            queued_until: None,
            active_piece_request: None,
            completed_block_count: 0,
            session_payload_down: 0,
            grant_payload_baseline: 0,
            peer_user_hash: connection_state.peer_user_hash,
            peer_client_software: connection_state.peer_client_software,
            peer_connect_options: connection_state.peer_connect_options,
            peer_udp_port: connection_state.peer_udp_port,
            peer_udp_version: connection_state.peer_udp_version,
            peer_identity: connection_state.peer_identity,
            peer_buddy_endpoint: connection_state.peer_buddy_endpoint,
            peer_part_bitmap: None,
            rare_opportunity: None,
            aich_request: None,
            stale_block_guard: StaleBlockPacketGuard::default(),
        }
    }

    /// Extend an outstanding wire request only for validated progress.
    pub(super) fn note_part_progress(&mut self) {
        if let Some(deadline) = &mut self.part_response_deadline {
            *deadline = Instant::now() + super::PART_RESPONSE_GRACE;
        }
    }

    pub(super) fn part_response_timed_out(&self, now: Instant) -> bool {
        self.upload_accepted
            && self.queued_until.is_none()
            && self
                .part_response_deadline
                .is_some_and(|deadline| now >= deadline)
    }

    pub(super) fn connection_state(&self) -> DownloadConnectionState {
        DownloadConnectionState {
            peer_secure_ident: self.peer_secure_ident.clone(),
            browse_peer: self.browse_peer,
            hello_complete: self.hello_complete,
            secure_ident_started: self.secure_ident_started,
            remote_supports_aich: self.remote_supports_aich,
            remote_supports_large_files: self.remote_supports_large_files,
            remote_supports_secure_ident: self.remote_supports_secure_ident,
            remote_supports_file_identifiers: self.remote_supports_file_identifiers,
            remote_supports_multipacket: self.remote_supports_multipacket,
            remote_supports_ext_multipacket: self.remote_supports_ext_multipacket,
            remote_supports_unicode: self.remote_supports_unicode,
            extended_requests: self.extended_requests,
            remote_source_exchange_version: self.remote_source_exchange_version,
            remote_supports_source_exchange: self.remote_supports_source_exchange,
            remote_supports_source_exchange2: self.remote_supports_source_exchange2,
            peer_user_hash: self.peer_user_hash,
            peer_client_software: self.peer_client_software.clone(),
            peer_connect_options: self.peer_connect_options,
            peer_udp_port: self.peer_udp_port,
            peer_udp_version: self.peer_udp_version,
            peer_identity: self.peer_identity,
            peer_buddy_endpoint: self.peer_buddy_endpoint,
        }
    }

    /// Capture the connected source's client/server identity and Kad buddy
    /// endpoint from its decoded hello, so a queued LowID source can later be
    /// reasked through its buddy (`OP_REASKCALLBACKUDP`). The buddy *id* is not in
    /// the hello (the oracle only learns it via Kad source-finding), so only the
    /// endpoint and mutable client/server identity are captured here.
    pub(super) fn capture_peer_buddy(
        &mut self,
        profile: &super::super::super::hello::DecodedHelloProfile,
    ) {
        self.peer_identity = EstablishedPeerIdentity::from_hello(profile);
        if let Some(buddy) = profile.buddy {
            self.peer_buddy_endpoint = Some((buddy.ip, buddy.udp_port));
        }
    }

    /// Retain the direct client-UDP capability carried by the peer's hello.
    pub(super) fn capture_peer_udp_capability(
        &mut self,
        profile: &super::super::super::hello::DecodedHelloProfile,
    ) {
        if profile.identity.udp_port != 0 {
            self.peer_udp_port = profile.identity.udp_port;
        }
        if profile.misc_options1.udp_version != 0 {
            self.peer_udp_version = profile.misc_options1.udp_version;
        }
    }

    /// The peer user hash to attribute download credit to. Returns `Some` when
    /// the eMule `CClientCredits::AddDownloaded` gate permits accrual
    /// (ClientCredits.cpp:83-91): the peer's secure identity is verified
    /// (IS_IDENTIFIED) or the peer is a legacy client with no secure-ident
    /// capability (IS_NOTAVAILABLE). A crypto-capable-but-unverified peer
    /// (IS_IDNEEDED/IDFAILED/IDBADGUY) is skipped because its user hash is
    /// spoofable. Mirrors the upload path's identical gate.
    pub(super) fn credit_identity(&self) -> Option<crate::ed2k_transfer::PeerCreditIdentity> {
        if super::super::super::credit_accrual_allowed(
            self.peer_secure_ident.peer_ident_verified,
            self.remote_supports_secure_ident,
        ) {
            self.peer_user_hash
                .map(|user_hash| crate::ed2k_transfer::PeerCreditIdentity {
                    user_hash,
                    verified: self.peer_secure_ident.peer_ident_verified,
                })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_tcp::{Ed2kHelloIdentity, decode_hello_profile, encode_hello_request};

    #[test]
    fn payload_timeout_excludes_queue_waits_before_and_between_grants() {
        let now = Instant::now();
        let mut state = DownloadSessionState::new(true, false, false, None, None, None);
        state.queued_until = Some(now);
        assert!(!state.part_response_timed_out(now), "initial queue wait");
        state.last_upload_grant_at = Some(now);
        state.session_payload_down = 4096;
        assert!(!state.part_response_timed_out(now), "returned to the queue");
    }

    #[test]
    fn payload_timeout_needs_an_outstanding_request_at_its_deadline() {
        let now = Instant::now();
        let mut state = DownloadSessionState::new(true, false, false, None, None, None);
        assert!(!state.part_response_timed_out(now), "waiting for metadata");
        state.upload_accepted = true;
        state.last_upload_grant_at = Some(now);
        assert!(!state.part_response_timed_out(now), "no part requested");
        let deadline = now + std::time::Duration::from_secs(10);
        state.part_response_deadline = Some(deadline);
        assert!(!state.part_response_timed_out(now));
        assert!(state.part_response_timed_out(deadline), "first payload");
        state.session_payload_down = 1024;
        assert!(state.part_response_timed_out(deadline), "stalled payload");
        state.part_response_deadline = None;
        assert!(!state.part_response_timed_out(deadline), "request retired");
    }

    fn inbound_peer_profile() -> DecodedHelloProfile {
        let packet = encode_hello_request(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x31; 16],
            client_id: u32::from_le_bytes([198, 51, 100, 31]),
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: u32::from_le_bytes([203, 0, 113, 10]),
            server_port: 4661,
            connect_options: 0,
            direct_udp_callback: false,
        });
        decode_hello_profile(&packet[6..]).expect("decode generated hello")
    }

    #[test]
    fn callback_download_uses_only_the_negotiated_large_file_bit() {
        let mut profile = inbound_peer_profile();
        for supports_large_files in [false, true] {
            profile.supports_large_files = supports_large_files;
            let connection = DownloadConnectionState::from_inbound_hello(
                &profile,
                &Ed2kPeerSecureIdentState::default(),
                false,
            );
            let state =
                DownloadSessionState::new(true, false, false, None, None, Some(&connection));
            assert_eq!(state.remote_supports_large_files, supports_large_files);
        }
        let unknown = DownloadSessionState::new(true, false, false, None, None, None);
        assert!(!unknown.remote_supports_large_files);
    }

    #[test]
    fn inbound_hello_retains_client_udp_capability() {
        let mut profile = inbound_peer_profile();
        profile.misc_options1.udp_version = 3;

        let state = DownloadConnectionState::from_inbound_hello(
            &profile,
            &Ed2kPeerSecureIdentState::default(),
            false,
        );

        assert_eq!(state.peer_udp_port, 41000);
        assert_eq!(state.peer_udp_version, 3);
    }
}
