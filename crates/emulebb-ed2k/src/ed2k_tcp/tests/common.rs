use super::*;

pub(super) fn test_bind_ip() -> Ipv4Addr {
    crate::test_bind_ip()
}

pub(super) fn test_bind_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(test_bind_ip()), 0)
}

pub(super) async fn read_packet(stream: &mut TcpStream) -> Vec<u8> {
    try_read_packet(stream).await.unwrap()
}

pub(super) async fn try_read_packet(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 6];
    stream.read_exact(&mut header).await?;
    let packet_len = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
    let mut packet = header.to_vec();
    let mut payload = vec![0u8; packet_len - 1];
    stream.read_exact(&mut payload).await?;
    packet.extend_from_slice(&payload);
    Ok(packet)
}

pub(super) async fn read_until_opcode(stream: &mut TcpStream, protocol: u8, opcode: u8) -> Vec<u8> {
    loop {
        let packet = read_packet(stream).await;
        if packet[0] == protocol && packet[5] == opcode {
            return packet;
        }
    }
}

pub(super) fn compression_info_answer(version: u8) -> Vec<u8> {
    let mut info = vec![0x30, EMULE_PROTOCOL_VERSION, 1, 0, 0, 0];
    info.extend_from_slice(&[
        TAGTYPE_UINT32,
        1,
        0,
        crate::ed2k_tcp::ET_COMPRESSION,
        version,
        0,
        0,
        0,
    ]);
    encode_packet(OP_EMULEPROT, OP_EMULEINFOANSWER, &info)
}

pub(super) fn advertise_secure_ident_v2_only(hello: &mut [u8]) {
    let tag = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS1];
    let start = hello
        .windows(tag.len())
        .position(|bytes| bytes == tag)
        .unwrap()
        + tag.len();
    // SecureIdent is the four-bit field at offset 16 in MiscOptions1.
    hello[start + 2] = (hello[start + 2] & 0xf0) | 2;
}

pub(super) async fn challenge_high_id_v2_signature(stream: &mut TcpStream, assigned_ip: Ipv4Addr) {
    use crate::ed2k_tcp::identity::{
        CRYPT_CIP_LOCALCLIENT, decode_signature_payload, verify_inbound_signature,
    };

    let ident = Ed2kSecureIdent::generate().unwrap();
    let challenge = 0x7135_9bdd;
    stream
        .write_all(&encode_packet(
            OP_EMULEPROT,
            OP_PUBLICKEY,
            &ident.public_key_payload().unwrap(),
        ))
        .await
        .unwrap();
    stream
        .write_all(&encode_secident_state(
            ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED,
            challenge,
        ))
        .await
        .unwrap();
    let key = read_until_opcode(stream, OP_EMULEPROT, OP_PUBLICKEY).await;
    let key = decode_public_key_payload(&key[6..]).unwrap();
    let signature = read_until_opcode(stream, OP_EMULEPROT, OP_SIGNATURE).await;
    let signature = decode_signature_payload(&signature[6..]).unwrap();
    assert_eq!(signature.challenge_ip_kind, Some(CRYPT_CIP_LOCALCLIENT));
    assert!(
        verify_inbound_signature(
            ident.public_key_der(),
            challenge,
            &key,
            &signature,
            assigned_ip,
            None,
        )
        .unwrap()
    );
}
