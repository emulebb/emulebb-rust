//! UDP global server-status (`OP_GLOBSERVSTATREQ`/`OP_GLOBSERVSTATRES`) challenge
//! handling, mirroring stock eMule's `CServerList::Process` /
//! `CUDPSocket::ProcessPacket` (`ServerList.cpp` / `UDPSocket.cpp`).
//!
//! eMule sends a 4-byte challenge (`0x55AA0000 | rand16`) in the status request,
//! stores it on the pinged server, and the response echoes the challenge in its
//! first 4 bytes; a mismatching (or stale) challenge is discarded as an
//! unsolicited reply. The user/file counters therefore live at offset 4/8, not
//! 0/4, and the server's live UDP capability flags trail at offset 24.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use parking_lot::Mutex;
use tokio::time::Instant as TokioInstant;

/// Base re-ask interval between successive UDP global-server-status pings for one
/// server (eMule `Opcodes.h`: `UDPSERVSTATREASKTIME = (time_t)HR2S(4.5)` = 4.5
/// hours). Pinging more often than this risks a server ban, so the per-server
/// status ping MUST be gated by this cadence and decoupled from the much shorter
/// TCP keepalive tick.
pub(super) const UDP_SERV_STAT_REASK_TIME: Duration = Duration::from_secs(4 * 3600 + 1800);

/// Minimum spacing between two status pings even when a premature ping is forced
/// (eMule `Opcodes.h`: `UDPSERVSTATMINREASKTIME = MIN2S(20)` = 20 minutes). Acts
/// as a hard floor below which we never re-ping a server.
pub(super) const UDP_SERV_STAT_MIN_REASK_TIME: Duration = Duration::from_secs(20 * 60);

/// Daemon-local probe history per resolved server base endpoint, shared by
/// both UDP status drivers across TCP reconnects and P2P runtime replacement.
#[derive(Default)]
pub struct ServerUdpPollSchedule(Mutex<HashMap<SocketAddr, ServerUdpPoll>>);

struct ServerUdpPoll {
    attempted_at: TokioInstant,
    public_ip: Option<Ipv4Addr>,
}

impl ServerUdpPollSchedule {
    pub(super) fn claim(
        &self,
        endpoint: SocketAddr,
        now: TokioInstant,
        public_ip: Option<Ipv4Addr>,
        obfuscation_enabled: bool,
    ) -> Result<(), TokioInstant> {
        let mut polls = self.0.lock();
        if let Some(last) = polls.get(&endpoint) {
            let address_changed =
                obfuscation_enabled && public_ip.is_some() && last.public_ip != public_ip;
            let next = last.attempted_at
                + if address_changed {
                    UDP_SERV_STAT_MIN_REASK_TIME
                } else {
                    UDP_SERV_STAT_REASK_TIME
                };
            if now < next {
                return Err(next);
            }
        }
        // Entries older than the regular interval no longer restrict a probe.
        polls.retain(|_, poll| !status_ping_due_at(Some(poll.attempted_at), now));
        polls.insert(
            endpoint,
            ServerUdpPoll {
                attempted_at: now,
                public_ip,
            },
        );
        Ok(())
    }
}

/// Whether a UDP global-server-status ping is due for a server whose last ping
/// happened at `last_status_ping` (or never, `None`), evaluated at `now`.
///
/// Mirrors eMule `CServerList::ServerStats`: a server is re-pinged only once its
/// last ping is at least [`UDP_SERV_STAT_REASK_TIME`] old, never sooner than the
/// [`UDP_SERV_STAT_MIN_REASK_TIME`] floor. A first ping (no prior ping) is always
/// due.
pub(super) fn status_ping_due_at(
    last_status_ping: Option<TokioInstant>,
    now: TokioInstant,
) -> bool {
    match last_status_ping {
        None => true,
        Some(last) => {
            let elapsed = now.saturating_duration_since(last);
            elapsed >= UDP_SERV_STAT_REASK_TIME && elapsed >= UDP_SERV_STAT_MIN_REASK_TIME
        }
    }
}

/// Build a stock global-server-status challenge: `0x55AA0000 | rand16`
/// (`ServerList.cpp`: `uChallenge = 0x55AA0000 + GetRandomUInt16()`).
pub(super) fn server_status_challenge() -> u32 {
    0x55AA_0000 | u32::from(rand::random::<u16>())
}

/// Decoded `OP_GLOBSERVSTATRES` body once its echoed challenge has matched the
/// outstanding request challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ServerStatusResponse {
    pub(super) challenge: u32,
    pub(super) users: u32,
    pub(super) files: u32,
    pub(super) max_users: u32,
    pub(super) soft_files: u32,
    pub(super) hard_files: u32,
    /// Live UDP capability flags (offset 24).
    pub(super) udp_flags: u32,
    pub(super) low_id_users: u32,
    pub(super) obfuscation_port_udp: u16,
    /// Absent when the status carried no TCP port evidence.
    pub(super) obfuscation_port_tcp: Option<u16>,
    pub(super) udp_key: u32,
}

fn read_u32_le(payload: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        payload[offset],
        payload[offset + 1],
        payload[offset + 2],
        payload[offset + 3],
    ])
}

/// Validate and decode an `OP_GLOBSERVSTATRES` payload against the challenge we
/// issued. Returns `None` when the payload is too short or the echoed challenge
/// does not match (an unsolicited/stale reply, which eMule discards).
///
/// Layout (`UDPSocket.cpp`): `[challenge@0][users@4][files@8][maxusers@12]`
/// `[softfiles@16][hardfiles@20][udpflags@24]...`. eMule requires `size >= 12`
/// (challenge + users + files); the trailing fields are optional.
pub(super) fn decode_server_status_response(
    payload: &[u8],
    expected_challenge: u32,
    server_port: u16,
) -> Option<ServerStatusResponse> {
    if payload.len() < 12 {
        return None;
    }
    let challenge = read_u32_le(payload, 0);
    if challenge != expected_challenge {
        return None;
    }
    let users = read_u32_le(payload, 4);
    let files = read_u32_le(payload, 8);
    let max_users = if payload.len() >= 16 {
        read_u32_le(payload, 12)
    } else {
        0
    };
    let (soft_files, hard_files) = if payload.len() >= 24 {
        (read_u32_le(payload, 16), read_u32_le(payload, 20))
    } else {
        (0, 0)
    };
    let udp_flags = if payload.len() >= 28 {
        read_u32_le(payload, 24)
    } else {
        0
    };
    let low_id_users = if payload.len() >= 32 {
        read_u32_le(payload, 28)
    } else {
        0
    };
    let (mut obfuscation_port_udp, tcp_hint, udp_key) = if payload.len() >= 40 {
        (
            u16::from_le_bytes(payload[32..34].try_into().ok()?),
            u16::from_le_bytes(payload[34..36].try_into().ok()?),
            read_u32_le(payload, 36),
        )
    } else {
        (0, 0, 0)
    };
    // Some servers fill in the alternate port even with its listener
    // disabled. An unflagged hint can neither establish TCP support nor
    // clear the port learned from an actual encrypted login.
    let obfuscation_port_tcp = (udp_flags & super::SERVER_UDP_FLAG_TCPOBFUSCATION != 0)
        .then_some(if tcp_hint == 0 { server_port } else { tcp_hint });
    if obfuscation_port_udp == 0 && udp_flags & super::SERVER_UDP_FLAG_UDPOBFUSCATION != 0 {
        obfuscation_port_udp = server_port.checked_add(12).unwrap_or_default();
    }
    Some(ServerStatusResponse {
        challenge,
        users,
        files,
        max_users,
        soft_files,
        hard_files,
        udp_flags,
        low_id_users,
        obfuscation_port_udp,
        obfuscation_port_tcp,
        udp_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_poll_schedule_shares_endpoint_cadence_and_bounds_rekeying() {
        let schedule = ServerUdpPollSchedule::default();
        let now = TokioInstant::now();
        let server = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4661));
        let other = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 4661));
        let before = Some(Ipv4Addr::new(198, 51, 100, 1));
        let after = Some(Ipv4Addr::new(198, 51, 100, 2));
        assert_eq!(schedule.claim(server, now, before, true), Ok(()));
        assert_eq!(schedule.claim(other, now, before, true), Ok(()));
        assert_eq!(
            schedule.claim(server, now + Duration::from_secs(60), before, true),
            Err(now + UDP_SERV_STAT_REASK_TIME)
        );
        let refresh = now + UDP_SERV_STAT_MIN_REASK_TIME;
        assert_eq!(
            schedule.claim(server, refresh - Duration::from_secs(1), after, true),
            Err(refresh)
        );
        assert_eq!(
            schedule.claim(server, refresh, after, false),
            Err(now + UDP_SERV_STAT_REASK_TIME)
        );
        assert_eq!(schedule.claim(server, refresh, after, true), Ok(()));
        assert_eq!(
            schedule.claim(server, refresh, after, true),
            Err(refresh + UDP_SERV_STAT_REASK_TIME)
        );
    }

    fn body(challenge: u32, users: u32, files: u32, trailer: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&challenge.to_le_bytes());
        payload.extend_from_slice(&users.to_le_bytes());
        payload.extend_from_slice(&files.to_le_bytes());
        payload.extend_from_slice(trailer);
        payload
    }

    #[test]
    fn challenge_uses_stock_prefix() {
        for _ in 0..64 {
            let challenge = server_status_challenge();
            assert_eq!(challenge & 0xFFFF_0000, 0x55AA_0000);
        }
    }

    #[test]
    fn decode_reads_users_and_files_at_stock_offsets() {
        let challenge = 0x55AA_1234;
        let payload = body(challenge, 5000, 90000, &[]);
        let decoded =
            decode_server_status_response(&payload, challenge, 4661).expect("matching challenge");
        assert_eq!(decoded.challenge, challenge);
        assert_eq!(decoded.users, 5000);
        assert_eq!(decoded.files, 90000);
        assert_eq!(decoded.max_users, 0);
        assert_eq!(decoded.soft_files, 0);
        assert_eq!(decoded.hard_files, 0);
        assert_eq!(decoded.udp_flags, 0);
        assert_eq!(decoded.low_id_users, 0);
        assert_eq!(decoded.obfuscation_port_udp, 0);
        assert_eq!(decoded.obfuscation_port_tcp, None);
        assert_eq!(decoded.udp_key, 0);
    }

    #[test]
    fn decode_harvests_udp_flags_at_offset_24() {
        let challenge = 0x55AA_ABCD;
        // maxusers@12, softfiles@16, hardfiles@20, udpflags@24
        let trailer = {
            let mut t = Vec::new();
            t.extend_from_slice(&7000u32.to_le_bytes()); // maxusers
            t.extend_from_slice(&1u32.to_le_bytes()); // softfiles
            t.extend_from_slice(&2u32.to_le_bytes()); // hardfiles
            t.extend_from_slice(&0x0000_0321u32.to_le_bytes()); // udpflags
            t
        };
        let payload = body(challenge, 100, 200, &trailer);
        let decoded =
            decode_server_status_response(&payload, challenge, 4661).expect("matching challenge");
        assert_eq!(decoded.users, 100);
        assert_eq!(decoded.files, 200);
        assert_eq!(decoded.max_users, 7000);
        assert_eq!(decoded.soft_files, 1);
        assert_eq!(decoded.hard_files, 2);
        assert_eq!(decoded.udp_flags, 0x0000_0321);
    }

    #[test]
    fn decode_rejects_mismatched_challenge() {
        let payload = body(0x55AA_0001, 1, 2, &[]);
        assert!(decode_server_status_response(&payload, 0x55AA_0002, 4661).is_none());
    }

    #[test]
    fn decode_rejects_short_payload() {
        let payload = body(0x55AA_0001, 1, 2, &[]);
        assert!(decode_server_status_response(&payload[..11], 0x55AA_0001, 4661).is_none());
    }

    #[test]
    fn decode_harvests_obfuscation_ports_key_and_default_ports() {
        let challenge = 0x1234_5678;
        let mut trailer = Vec::new();
        trailer.extend_from_slice(&7000u32.to_le_bytes());
        trailer.extend_from_slice(&500u32.to_le_bytes());
        trailer.extend_from_slice(&600u32.to_le_bytes());
        trailer.extend_from_slice(
            &(super::super::SERVER_UDP_FLAG_UDPOBFUSCATION
                | super::super::SERVER_UDP_FLAG_TCPOBFUSCATION)
                .to_le_bytes(),
        );
        trailer.extend_from_slice(&25u32.to_le_bytes());
        trailer.extend_from_slice(&0u16.to_le_bytes());
        trailer.extend_from_slice(&0u16.to_le_bytes());
        trailer.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        let decoded =
            decode_server_status_response(&body(challenge, 100, 200, &trailer), challenge, 4661)
                .expect("matching challenge");

        assert_eq!(decoded.low_id_users, 25);
        assert_eq!(decoded.obfuscation_port_tcp, Some(4661));
        assert_eq!(decoded.obfuscation_port_udp, 4673);
        assert_eq!(decoded.udp_key, 0xAABB_CCDD);
    }

    #[test]
    fn status_ping_constants_match_oracle_opcodes() {
        // Opcodes.h: UDPSERVSTATREASKTIME = HR2S(4.5) = 16200s; MIN2S(20) = 1200s.
        assert_eq!(UDP_SERV_STAT_REASK_TIME, Duration::from_secs(16_200));
        assert_eq!(UDP_SERV_STAT_MIN_REASK_TIME, Duration::from_secs(1_200));
    }

    #[test]
    fn first_status_ping_is_always_due() {
        assert!(status_ping_due_at(None, TokioInstant::now()));
    }

    /// A test "now" far enough past process start that backdating it by the
    /// 4.5h reask horizon cannot underflow the platform monotonic clock
    /// (Instant counts from boot; a fresh CI runner has minutes of uptime).
    fn anchored_now() -> TokioInstant {
        TokioInstant::now() + UDP_SERV_STAT_REASK_TIME * 2
    }

    #[test]
    fn status_ping_not_due_before_reask_time() {
        let now = anchored_now();
        // Just under the 4.5h cadence: not due (would be a ban-risk over-ping).
        let last = now - (UDP_SERV_STAT_REASK_TIME - Duration::from_secs(1));
        assert!(!status_ping_due_at(Some(last), now));
        // A 60s keepalive tick must never re-ping.
        let last_keepalive = now - Duration::from_secs(60);
        assert!(!status_ping_due_at(Some(last_keepalive), now));
    }

    #[test]
    fn status_ping_due_after_reask_time() {
        let now = anchored_now();
        let last = now - UDP_SERV_STAT_REASK_TIME;
        assert!(status_ping_due_at(Some(last), now));
        let well_past = now - (UDP_SERV_STAT_REASK_TIME + Duration::from_secs(3_600));
        assert!(status_ping_due_at(Some(well_past), now));
    }
}
