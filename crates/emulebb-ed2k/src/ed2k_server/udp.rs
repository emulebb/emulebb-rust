use std::net::{IpAddr, SocketAddr};

use md5::compute as md5_compute;
use rand::RngExt;

use super::obfuscation::Rc4KeyStream;
use super::{
    EMULE_UDP_CRYPT_HEADER_LEN, EMULE_UDP_CRYPT_MAGIC_CLIENT_SERVER,
    EMULE_UDP_CRYPT_MAGIC_SERVER_CLIENT, EMULE_UDP_CRYPT_MAGIC_SYNC_SERVER, OP_EDONKEYPROT,
    ResolvedServerEntry,
};

pub(super) fn server_udp_endpoint(server: &ResolvedServerEntry) -> SocketAddr {
    if !should_obfuscate_server_udp(server) {
        return server_udp_plain_endpoint(server);
    }
    let port = server.entry.obfuscation_port_udp;
    if port == 0 {
        return server_udp_crypt_ping_endpoint(server);
    }
    SocketAddr::new(IpAddr::V4(server.ip), port)
}

fn server_udp_plain_endpoint(server: &ResolvedServerEntry) -> SocketAddr {
    let port = server
        .entry
        .port
        .checked_add(4)
        .unwrap_or(server.entry.port);
    SocketAddr::new(IpAddr::V4(server.ip), port)
}

pub(super) fn server_udp_crypt_ping_endpoint(server: &ResolvedServerEntry) -> SocketAddr {
    let port = server
        .entry
        .port
        .checked_add(12)
        .unwrap_or(server.entry.port);
    SocketAddr::new(IpAddr::V4(server.ip), port)
}

/// Match the ordinary, crypt-ping and advertised UDP endpoints of a detached poll.
pub(super) fn matches_detached_server_udp_peer(
    server: &ResolvedServerEntry,
    peer: SocketAddr,
) -> bool {
    peer == server_udp_plain_endpoint(server)
        || peer == server_udp_crypt_ping_endpoint(server)
        || (server.entry.obfuscation_port_udp != 0
            && peer == SocketAddr::new(IpAddr::V4(server.ip), server.entry.obfuscation_port_udp))
}

pub(super) fn encode_server_udp_crypt_ping(challenge: u32, padding: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + padding.len());
    packet.extend_from_slice(&challenge.to_le_bytes());
    packet.extend_from_slice(padding);
    packet
}

pub(super) fn encode_server_udp_datagram(
    server: &ResolvedServerEntry,
    opcode: u8,
    payload: &[u8],
) -> (SocketAddr, Vec<u8>) {
    let mut plain = Vec::with_capacity(2 + payload.len());
    plain.push(OP_EDONKEYPROT);
    plain.push(opcode);
    plain.extend_from_slice(payload);
    if !should_obfuscate_server_udp(server) {
        return (server_udp_endpoint(server), plain);
    }

    let random_key_part = rand::rng().random::<u16>();
    let mut packet = Vec::with_capacity(EMULE_UDP_CRYPT_HEADER_LEN + plain.len());
    packet.push(random_non_ed2k_udp_marker());
    packet.extend_from_slice(&random_key_part.to_le_bytes());
    packet.extend_from_slice(&EMULE_UDP_CRYPT_MAGIC_SYNC_SERVER.to_le_bytes());
    packet.push(0);
    packet.extend_from_slice(&plain);
    let mut cipher = derive_server_udp_cipher(
        server.entry.udp_key,
        random_key_part,
        EMULE_UDP_CRYPT_MAGIC_CLIENT_SERVER,
    );
    cipher.apply(&mut packet[3..]);
    (server_udp_endpoint(server), packet)
}

pub(super) fn decode_server_udp_datagram(
    server: &ResolvedServerEntry,
    packet: &[u8],
) -> Option<Vec<u8>> {
    decode_server_udp_datagram_with_key(server, packet, None)
}

pub(super) fn decode_server_udp_datagram_with_key(
    server: &ResolvedServerEntry,
    packet: &[u8],
    decryption_key: Option<u32>,
) -> Option<Vec<u8>> {
    if packet.first().copied() == Some(OP_EDONKEYPROT) {
        return Some(packet.to_vec());
    }
    if !server.udp_obfuscation_enabled {
        return None;
    }
    let decryption_key = decryption_key
        .or_else(|| should_obfuscate_server_udp(server).then_some(server.entry.udp_key))?;
    if packet.len() <= EMULE_UDP_CRYPT_HEADER_LEN {
        return None;
    }

    let random_key_part = u16::from_le_bytes([packet[1], packet[2]]);
    let mut decrypted = packet[3..].to_vec();
    let mut cipher = derive_server_udp_cipher(
        decryption_key,
        random_key_part,
        EMULE_UDP_CRYPT_MAGIC_SERVER_CLIENT,
    );
    cipher.apply(&mut decrypted);
    if decrypted.len() < 5 {
        return None;
    }
    let magic = u32::from_le_bytes(decrypted[..4].try_into().ok()?);
    if magic != EMULE_UDP_CRYPT_MAGIC_SYNC_SERVER {
        return None;
    }
    let padding_len = usize::from(decrypted[4] & 0x0F);
    let payload_offset = 5usize.checked_add(padding_len)?;
    if decrypted.len() <= payload_offset {
        return None;
    }
    Some(decrypted[payload_offset..].to_vec())
}

pub(super) fn derive_server_udp_cipher(
    server_udp_key: u32,
    random_key_part: u16,
    magic: u8,
) -> Rc4KeyStream {
    let mut key_material = Vec::with_capacity(7);
    key_material.extend_from_slice(&server_udp_key.to_le_bytes());
    key_material.push(magic);
    key_material.extend_from_slice(&random_key_part.to_le_bytes());
    Rc4KeyStream::new_without_discard(&md5_compute(key_material).0)
}

fn should_obfuscate_server_udp(server: &ResolvedServerEntry) -> bool {
    // WHY: persisted and freshly learned keys are transport evidence.
    // Stock requires the local crypt preference as well.
    server.udp_obfuscation_enabled
        && server.entry.udp_key != 0
        && server.entry.supports_obfuscation_udp()
}

fn random_non_ed2k_udp_marker() -> u8 {
    loop {
        let marker = rand::rng().random::<u8>();
        if marker != OP_EDONKEYPROT {
            return marker;
        }
    }
}
