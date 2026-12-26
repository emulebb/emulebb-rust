//! IPv4 intermediary grammar from aMule NatRendezvousProtocol.h.
//! A stock reask (and the separate 0xAD companion) never enters this codec.
//! Neither the declarations nor a forwarded request enable a local transport.

use super::codec::ReaskCallbackUdp;
use emulebb_kad_proto::{Ed2kHash, NodeId};
use emulebb_settings::product::is_public_ipv4_range_only;
use std::net::{Ipv4Addr, SocketAddrV4};

const RENDEZVOUS: u8 = 0xa0;
const REQUESTER_UDP6: u8 = 1;
const SERVED_UDP6: u8 = 2;
const READS_HINT_BLOCK: u8 = 3;
const QUIC: u8 = 0x40;
const UTP: u8 = 0x80;
pub(crate) const TRANSPORTS: u8 = QUIC | UTP;
const WANTS_HINT: u8 = 0x20;
const CORE_SIZE: usize = 16 + 1 + 16 + 1 + 16;
const MAX_REQUEST_BLOCK: usize = 256;
const MAX_SERVED_BLOCK: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Incompatible = 1,
    Refused = 2,
    Unknown = 3,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Requester {
    pub address: SocketAddrV4,
    pub hash: [u8; 16],
    pub options: u8,
    /// Preserve the exact Buddy ID layout from the request when answering it.
    pub buddy: [u8; 16],
    pub file: [u8; 16],
    pub reads_block: bool,
    pub received_bytes: usize,
    pub obfuscated: bool,
}

impl Requester {
    pub fn wants_hint(&self) -> bool {
        self.options & WANTS_HINT != 0 && self.file != [0; 16]
    }

    pub fn failure(&self, why: Failure) -> Vec<u8> {
        let mut payload = Vec::with_capacity(17);
        payload.extend_from_slice(&self.buddy);
        payload.push(why as u8);
        payload
    }

    pub fn hint(
        &self,
        target: [u8; 16],
        address: SocketAddrV4,
        options: u8,
        block: &[u8],
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(56 + block.len());
        payload.push(1);
        payload.extend_from_slice(&target);
        payload.extend_from_slice(&self.buddy);
        payload.extend_from_slice(&self.file);
        payload.extend_from_slice(&address.ip().octets());
        payload.extend_from_slice(&address.port().to_le_bytes());
        payload.push(options & (TRANSPORTS | 7));
        if self.reads_block {
            payload.extend_from_slice(block);
        }
        payload
    }
}

pub(crate) struct Request {
    pub id: NodeId,
    pub requester: Requester,
    transports: u8,
    sanitized: ReaskCallbackUdp,
}

pub(crate) fn public(ip: Ipv4Addr) -> bool {
    is_public_ipv4_range_only(&ip.into())
}

#[derive(Default)]
struct Extensions {
    reads_block: bool,
    unknown: Vec<u8>,
}

// Never forward a partial TLV or let an oversized block displace the
// independently useful, fixed-size IPv4 core. As in aMule a malformed
// optional block contributes no elements. Keep only IPv4 endpoint data.
fn extensions(mut data: &[u8], served: bool) -> Extensions {
    let mut out = Extensions::default();
    if data.len()
        > if served {
            MAX_SERVED_BLOCK
        } else {
            MAX_REQUEST_BLOCK
        }
    {
        return out;
    }
    while !data.is_empty() {
        let [kind, count, rest @ ..] = data else {
            return Extensions::default();
        };
        let Some((value, tail)) = rest.split_at_checked(usize::from(*count)) else {
            return Extensions::default();
        };
        match *kind {
            REQUESTER_UDP6 | SERVED_UDP6 => {}
            READS_HINT_BLOCK if !served => out.reads_block = true,
            _ => {
                out.unknown.extend_from_slice(&[*kind, *count]);
                out.unknown.extend_from_slice(value);
            }
        }
        data = tail;
    }
    out
}

pub(crate) fn served_block(data: &[u8]) -> Vec<u8> {
    extensions(data, true).unknown
}

pub(crate) fn is_rendezvous(callback: &ReaskCallbackUdp) -> bool {
    callback.file_hash.0 == [0; 16] && callback.forwarded_tail.get(16) == Some(&RENDEZVOUS)
}

impl Request {
    pub fn compatible(&self, served_options: u8) -> bool {
        let served = served_options & TRANSPORTS;
        served == 0 || self.transports == 0 || served & self.transports != 0
    }

    pub fn frame(&self) -> Vec<u8> {
        let source = self.requester.address;
        // Only the actual UDP source controls the TCP callback destination.
        super::buddy_relay::encode_reask_callback_tcp_relay(
            &self.sanitized,
            *source.ip(),
            source.port(),
        )
    }

    pub fn parse(
        callback: &ReaskCallbackUdp,
        source: SocketAddrV4,
        received_bytes: usize,
        obfuscated: bool,
    ) -> Option<Self> {
        let buddy = callback.buddy_id.0;
        let (core, extra) = callback.forwarded_tail.split_at_checked(CORE_SIZE)?;
        if source.port() == 0 || buddy == [0; 16] || core[..16] != [0; 16] || core[16] != RENDEZVOUS
        {
            return None;
        }
        let hash = core[17..33].try_into().ok()?;
        if hash == [0; 16] {
            return None;
        }
        let options = core[33];
        let file = core[34..].try_into().ok()?;
        let mut endpoint = [0u8; 6];
        if let [a, b, c, d, lo, hi, ..] = extra {
            let ip = Ipv4Addr::new(*a, *b, *c, *d);
            if public(ip) && u16::from_le_bytes([*lo, *hi]) != 0 {
                endpoint.copy_from_slice(&extra[..6]);
            }
        }
        let selector = extra.get(6).copied().unwrap_or_default();
        let transports = (options & TRANSPORTS)
            | match selector {
                1 => UTP,
                2 => QUIC,
                _ => 0,
            };
        let ext = extensions(extra.get(7..).unwrap_or_default(), false);
        let mut forwarded_tail = core.to_vec();
        if endpoint != [0; 6] || selector != 0 || !ext.unknown.is_empty() {
            forwarded_tail.extend_from_slice(&endpoint);
            forwarded_tail.push(selector);
            forwarded_tail.extend_from_slice(&ext.unknown);
        }
        Some(Self {
            id: NodeId::from_be_bytes(buddy),
            requester: Requester {
                address: source,
                hash,
                options,
                buddy,
                file,
                reads_block: ext.reads_block,
                received_bytes,
                obfuscated,
            },
            transports,
            sanitized: ReaskCallbackUdp {
                buddy_id: callback.buddy_id,
                file_hash: Ed2kHash::from_bytes([0; 16]),
                forwarded_tail,
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Hint,
    Punch,
    Failed(Failure),
}

impl Response {
    pub fn packet(
        self,
        requester: Requester,
        local_options: u8,
        public_ip: [u8; 4],
        payload: &[u8],
    ) -> Option<super::outbound::ClientUdpDatagram> {
        use super::direct_callback::DirectCallbackSender;
        use super::outbound::{OutboundReaskTarget, frame_with_marker};
        use crate::ed2k_wire::OP_EMULEPROT;
        let crypt = DirectCallbackSender::obfuscation_mode(
            local_options,
            requester.options,
            Some(requester.hash),
            public_ip != [0; 4],
        )?;
        // Never answer an obfuscated request in the clear. In particular,
        // loss of our public address must not weaken a reply in flight.
        if requester.obfuscated && !crypt {
            return None;
        }
        let endpoint = OutboundReaskTarget {
            dest_user_hash: requester.hash,
            our_public_ip: public_ip,
            obfuscate: crypt,
        };
        let packet = match self {
            Self::Hint => frame_with_marker(OP_EMULEPROT, 0xaa, payload, &endpoint),
            Self::Punch => frame_with_marker(OP_EMULEPROT, 0xa1, &[], &endpoint),
            Self::Failed(reason) => {
                frame_with_marker(0xb2, 0x04, &requester.failure(reason), &endpoint)
            }
        };
        Some(packet)
    }
}

pub(crate) async fn send_response(
    dht: &emulebb_kad_dht::DhtNode,
    to: SocketAddrV4,
    packet: &super::outbound::ClientUdpDatagram,
) -> bool {
    use super::transport::{ClientUdpSendRole, send_client_udp_datagram};
    send_client_udp_datagram(dht, to.into(), ClientUdpSendRole::BuddyRendezvous, packet)
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::super::codec::decode_reask_callback_udp;
    use super::*;

    fn packet(options: u8, extra: &[u8]) -> ReaskCallbackUdp {
        let mut udp = Vec::from(*b"32107654ba98fedc");
        udp.extend_from_slice(&[0; 16]);
        udp.push(RENDEZVOUS);
        udp.extend_from_slice(&[0x72; 16]);
        udp.push(options);
        udp.extend_from_slice(&[0x51; 16]);
        udp.extend_from_slice(extra);
        decode_reask_callback_udp(&udp).unwrap()
    }

    fn parse(callback: &ReaskCallbackUdp) -> Option<Request> {
        Request::parse(
            callback,
            "192.0.2.2:4672".parse().unwrap(),
            18 + callback.forwarded_tail.len(),
            false,
        )
    }

    #[test]
    fn buddy_transport_intersection_uses_declarations_and_the_optional_selector() {
        // Both sides may omit their declaration. A selector contributes
        // a bit, it does not erase another explicitly supported transport.
        for options in [0, QUIC, UTP, TRANSPORTS] {
            for (selector, bit) in [(0, 0), (1, UTP), (2, QUIC), (3, 0), (255, 0)] {
                let request = parse(&packet(options | 7, &[0, 0, 0, 0, 0, 0, selector])).unwrap();
                for served in [0, QUIC, UTP, TRANSPORTS] {
                    let advertised = options | bit;
                    assert_eq!(
                        request.compatible(served | 3),
                        served == 0 || advertised == 0 || served & advertised != 0
                    );
                }
            }
        }
        assert!(!parse(&packet(QUIC, &[])).unwrap().compatible(UTP));
        assert!(parse(&packet(0, &[])).unwrap().compatible(QUIC));
    }

    #[test]
    fn buddy_control_requires_nonzero_identity_and_complete_fixed_core() {
        let mut message = packet(WANTS_HINT, &[]);
        assert!(is_rendezvous(&message));
        message.forwarded_tail[34..].fill(0);
        assert!(!parse(&message).unwrap().requester.wants_hint());
        for length in 16..CORE_SIZE {
            let mut short = message.clone();
            short.forwarded_tail.truncate(length);
            assert!(parse(&short).is_none());
        }
        let mut malformed = message.clone();
        malformed.forwarded_tail[17..33].fill(0);
        assert!(parse(&malformed).is_none());
        malformed = message.clone();
        malformed.buddy_id = Ed2kHash::from_bytes([0; 16]);
        assert!(parse(&malformed).is_none());
        assert!(Request::parse(&message, "192.0.2.2:0".parse().unwrap(), 68, false).is_none());
        message.forwarded_tail[16] = 0xad;
        assert!(!is_rendezvous(&message));
        message.forwarded_tail[16] = RENDEZVOUS;
        message.file_hash = Ed2kHash::from_bytes([1; 16]);
        assert!(!is_rendezvous(&message));
    }

    #[test]
    fn buddy_forwarded_core_has_observed_source_and_bounded_sanitized_elements() {
        let extra = [
            10, 9, 8, 7, 0x12, 0x34, 2, 3, 0, 0x7e, 1, 5, 1, 2, 1, 2, 2, 1, 9,
        ];
        let message = packet(QUIC | WANTS_HINT, &extra);
        let parsed = parse(&message).unwrap();
        assert_eq!(parsed.id.0, *b"0123456789abcdef");
        let frame = parsed.frame();
        assert_eq!(
            &frame[..12],
            &[0xc5, 67, 0, 0, 0, 0x9a, 192, 0, 2, 2, 0x40, 0x12]
        );
        assert_eq!(&frame[12..62], &message.forwarded_tail[..50]);
        assert_eq!(&frame[62..], &[0, 0, 0, 0, 0, 0, 2, 0x7e, 1, 5]);
        assert!(parsed.requester.reads_block);
        let hint = parsed.requester.hint(
            [0x82; 16],
            "198.51.100.7:4668".parse().unwrap(),
            0xff,
            &[0x7d, 1, 7],
        );
        assert_eq!(hint[0], 1);
        assert_eq!(&hint[1..17], &[0x82; 16]);
        assert_eq!(&hint[17..33], b"32107654ba98fedc");
        assert_eq!(&hint[33..49], &[0x51; 16]);
        assert_eq!(
            &hint[49..],
            &[198, 51, 100, 7, 0x3c, 0x12, 0xc7, 0x7d, 1, 7]
        );
        for (why, code) in [
            (Failure::Incompatible, 1),
            (Failure::Refused, 2),
            (Failure::Unknown, 3),
        ] {
            let payload = parsed.requester.failure(why);
            assert_eq!(&payload[..16], b"32107654ba98fedc");
            assert_eq!(&payload[16..], &[code]);
        }
        let public = [81, 82, 83, 84, 0x12, 0x34];
        assert_eq!(
            &parse(&packet(0, &public)).unwrap().frame()[62..],
            &[81, 82, 83, 84, 0x12, 0x34, 0]
        );
        assert_eq!(parse(&packet(0, &public[..5])).unwrap().frame().len(), 62);
        let mut incomplete = extra.to_vec();
        incomplete.push(0x7f);
        let parsed = parse(&packet(0, &incomplete)).unwrap();
        assert!(!parsed.requester.reads_block);
        assert_eq!(parsed.frame().len(), 69);
        let mut long = vec![0; 7];
        long.extend_from_slice(&[0x77, 255]);
        long.extend_from_slice(&[1; 255]);
        assert_eq!(parse(&packet(0, &long)).unwrap().frame().len(), 62);
        assert!(served_block(&long[7..]).is_empty());
        assert_eq!(served_block(&[0x77, 1, 8, 2, 1, 7]), &[0x77, 1, 8]);
        assert!(served_block(&[0x77, 1, 8, 0x7f]).is_empty());
    }

    #[test]
    fn buddy_obfuscated_control_responses_roundtrip_without_downgrading() {
        use crate::ed2k_client_udp_obfuscation::deobfuscate_client_udp;
        let mut request = parse(&packet(QUIC | WANTS_HINT | 7, &[]))
            .unwrap()
            .requester;
        request.obfuscated = true;
        let local = [81, 83, 84, 85];
        let hint = request.hint([0x9a; 16], "83.88.81.7:51121".parse().unwrap(), 0x83, &[]);
        let refused = request.failure(Failure::Incompatible);
        for (role, header, payload) in [
            (Response::Hint, [0xc5, 0xaa], hint.as_slice()),
            (Response::Punch, [0xc5, 0xa1], &[][..]),
            (
                Response::Failed(Failure::Incompatible),
                [0xb2, 4],
                refused.as_slice(),
            ),
        ] {
            let formatted = role.packet(request, 1, local, &hint).unwrap();
            assert!(formatted.obfuscated);
            assert_eq!([formatted.protocol_marker, formatted.opcode], header);
            let plain = deobfuscate_client_udp(&request.hash, local, &formatted.bytes).unwrap();
            assert_eq!(&plain[..2], header.as_slice());
            assert_eq!(&plain[2..], payload);
            assert!(role.packet(request, 0, local, &hint).is_none());
            assert!(role.packet(request, 1, [0; 4], &hint).is_none());
            assert!(
                role.packet(
                    Requester {
                        options: 0,
                        ..request
                    },
                    1,
                    local,
                    &hint
                )
                .is_none()
            );
            let stock = Requester {
                options: 0,
                obfuscated: false,
                ..request
            };
            assert_eq!(role.packet(stock, 0, local, &hint).unwrap().bytes, plain);
            assert!(role.packet(stock, 7, local, &hint).is_none());
        }
    }
}
