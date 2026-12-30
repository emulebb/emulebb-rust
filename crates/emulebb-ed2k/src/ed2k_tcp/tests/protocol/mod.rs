use super::*;
mod callback;
mod codec;
mod dump_labels;
mod hello;
mod identity;
mod obfuscation;

/// Both peers greet the same TCP connection. Read each frame in order so a
/// second identity request cannot be skipped while waiting for the next reply.
pub(super) async fn answer_crossed_hellos(
    stream: &mut TcpStream,
    peer: &Ed2kHelloIdentity,
    peer_ident: &Ed2kSecureIdent,
    local_key: &[u8],
    expected_request: u8,
) {
    let hello = read_packet(stream).await;
    assert_eq!((hello[0], hello[5]), (OP_EDONKEYPROT, OP_HELLO));
    stream.write_all(&encode_hello_request(peer)).await.unwrap();
    let answer = read_packet(stream).await;
    assert_eq!((answer[0], answer[5]), (OP_EDONKEYPROT, OP_HELLOANSWER));
    let probe = read_packet(stream).await;
    assert_eq!((probe[0], probe[5]), (OP_EMULEPROT, OP_SECIDENTSTATE));
    let (request, challenge) = decode_secident_state(&probe[6..]).unwrap();
    assert_eq!(request, expected_request);
    assert_ne!(challenge, 0);

    stream.write_all(&encode_hello_answer(peer)).await.unwrap();
    if request == ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED {
        let key = peer_ident.public_key_payload().unwrap();
        stream
            .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICKEY, &key))
            .await
            .unwrap();
    }
    let signature = peer_ident.signature_payload(local_key, challenge).unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_SIGNATURE, &signature))
        .await
        .unwrap();
}
