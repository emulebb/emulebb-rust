//! Unit tests for the eD2k secure-ident signing/verification in
//! [`super`][`crate::ed2k_tcp::identity`]. Kept in a sibling file so the
//! production module remains focused on the secure-ident implementation.

use super::*;

fn ident() -> Ed2kSecureIdent {
    Ed2kSecureIdent::generate().expect("keypair")
}

/// A peer signs `our_pubkey ‖ challenge` (+ optional V2 ip-kind trailer) with
/// its own RSA key, exactly as `CClientCreditsList::CreateSignature` does.
fn peer_sign(
    peer: &Ed2kSecureIdent,
    our_public_key_der: &[u8],
    challenge: u32,
    v2: Option<(u8, [u8; 4])>,
) -> SecureIdentSignature {
    use rsa::signature::SignatureEncoding;
    let mut message = Vec::new();
    message.extend_from_slice(our_public_key_der);
    message.extend_from_slice(&challenge.to_le_bytes());
    if let Some((ip_kind, ip)) = v2 {
        message.extend_from_slice(&ip);
        message.push(ip_kind);
    }
    let signing_key = SigningKey::<Sha1>::new(peer.private_key.clone());
    let bytes = signing_key
        .try_sign_with_rng(&mut SysRng, &message)
        .unwrap()
        .to_bytes();
    SecureIdentSignature {
        signature_len: bytes.len() as u8,
        challenge_ip_kind: v2.map(|(kind, _)| kind),
        signature: bytes.to_vec(),
    }
}

#[test]
fn v1_valid_signature_verifies() {
    let us = ident();
    let peer = ident();
    let challenge = 0xDEAD_BEEF;
    let sig = peer_sign(&peer, us.public_key_der(), challenge, None);
    let ok = verify_inbound_signature(
        us.public_key_der(),
        challenge,
        peer.public_key_der(),
        &sig,
        Ipv4Addr::new(198, 51, 100, 7),
        None,
    )
    .expect("verify ran");
    assert!(ok, "a valid V1 signature must verify");
}

#[test]
fn tampered_signature_fails() {
    let us = ident();
    let peer = ident();
    let challenge = 0x0102_0304;
    let mut sig = peer_sign(&peer, us.public_key_der(), challenge, None);
    sig.signature[5] ^= 0xFF; // flip a byte
    let ok = verify_inbound_signature(
        us.public_key_der(),
        challenge,
        peer.public_key_der(),
        &sig,
        Ipv4Addr::new(198, 51, 100, 7),
        None,
    )
    .expect("verify ran");
    assert!(!ok, "a tampered signature must not verify");
}

#[test]
fn wrong_challenge_fails() {
    let us = ident();
    let peer = ident();
    let sig = peer_sign(&peer, us.public_key_der(), 0xAAAA_AAAA, None);
    // Verify with a different challenge than the one the peer signed over.
    let ok = verify_inbound_signature(
        us.public_key_der(),
        0xBBBB_BBBB,
        peer.public_key_der(),
        &sig,
        Ipv4Addr::new(198, 51, 100, 7),
        None,
    )
    .expect("verify ran");
    assert!(
        !ok,
        "a signature over a different challenge must not verify"
    );
}

#[test]
fn wrong_signer_key_fails() {
    let us = ident();
    let peer = ident();
    let impostor = ident();
    let challenge = 0x1111_2222;
    let sig = peer_sign(&peer, us.public_key_der(), challenge, None);
    // Verify the peer's signature against an impostor's public key.
    let ok = verify_inbound_signature(
        us.public_key_der(),
        challenge,
        impostor.public_key_der(),
        &sig,
        Ipv4Addr::new(198, 51, 100, 7),
        None,
    )
    .expect("verify ran");
    assert!(!ok, "a signature must not verify under a different key");
}

#[test]
fn v2_localclient_signature_binds_peer_ip() {
    let us = ident();
    let peer = ident();
    let challenge = 0x3333_4444;
    let peer_ip = Ipv4Addr::new(203, 0, 113, 42);
    let sig = peer_sign(
        &peer,
        us.public_key_der(),
        challenge,
        Some((CRYPT_CIP_LOCALCLIENT, peer_ip.octets())),
    );
    assert!(
        verify_inbound_signature(
            us.public_key_der(),
            challenge,
            peer.public_key_der(),
            &sig,
            peer_ip,
            None,
        )
        .expect("verify ran"),
        "V2 LOCALCLIENT verifies against the peer IP"
    );
    // Same signature replayed against a different endpoint IP must fail.
    assert!(
        !verify_inbound_signature(
            us.public_key_der(),
            challenge,
            peer.public_key_der(),
            &sig,
            Ipv4Addr::new(203, 0, 113, 99),
            None,
        )
        .expect("verify ran"),
        "V2 LOCALCLIENT must not verify when replayed to another IP"
    );
}

#[test]
fn v2_outbound_signature_round_trips_through_verify() {
    // B4: our V2 signing (challenge IP + ip-kind) must produce a payload our
    // own verify path accepts, with the ip-kind trailer on the wire.
    let signer = ident();
    let recipient = ident();
    let challenge = 0x7777_8888;
    let signer_ip = Ipv4Addr::new(192, 0, 2, 33);
    // Signer signs the recipient's public key + challenge + its own IP (V2
    // LOCALCLIENT), exactly as CreateSignature(byChaIPKind=LOCALCLIENT).
    let payload = signer
        .signature_payload_with_challenge_ip(
            recipient.public_key_der(),
            challenge,
            Some((CRYPT_CIP_LOCALCLIENT, signer_ip)),
        )
        .unwrap();
    let decoded = decode_signature_payload(&payload).unwrap();
    assert_eq!(decoded.challenge_ip_kind, Some(CRYPT_CIP_LOCALCLIENT));

    // The recipient verifies over its own public key + the challenge it
    // issued; LOCALCLIENT maps the challenge IP to the signer's (peer's) IP.
    let ok = verify_inbound_signature(
        recipient.public_key_der(),
        challenge,
        signer.public_key_der(),
        &decoded,
        signer_ip,
        None,
    )
    .expect("verify ran");
    assert!(ok, "our V2 signature verifies through our own verify path");
}

#[test]
fn verify_without_issued_challenge_errors() {
    let us = ident();
    let peer = ident();
    let sig = peer_sign(&peer, us.public_key_der(), 1, None);
    assert!(
        verify_inbound_signature(
            us.public_key_der(),
            0, // no challenge issued
            peer.public_key_der(),
            &sig,
            Ipv4Addr::new(198, 51, 100, 7),
            None,
        )
        .is_err()
    );
}

#[test]
fn public_key_decoder_accepts_stock_size_boundary_and_rejects_oversize() {
    // Framing does not parse DER; the same cap must reject an oversized key
    // before its bytes are copied into any of the secure-ident handlers.
    for key_len in [79u8, 80] {
        let mut payload = vec![0x30; usize::from(key_len) + 1];
        payload[0] = key_len;
        assert_eq!(decode_public_key_payload(&payload).unwrap(), payload[1..]);
    }
    for key_len in [81u8, u8::MAX] {
        let mut payload = vec![0x30; usize::from(key_len) + 1];
        payload[0] = key_len;
        let error = decode_public_key_payload(&payload).unwrap_err();
        assert!(error.to_string().contains("MAXPUBKEYSIZE 80"));
    }
    assert!(decode_public_key_payload(&[]).is_err());
    assert!(decode_public_key_payload(&[80, 0x30]).is_err());
    let mut mismatched = vec![0x30; 82];
    mismatched[0] = 80;
    assert!(
        decode_public_key_payload(&mismatched)
            .unwrap_err()
            .to_string()
            .starts_with("invalid OP_PUBLICKEY length prefix")
    );
}

#[test]
fn outbound_identity_rejects_public_key_exceeding_stock_cap() {
    let private_key = PrivateKey::new_unchecked(&mut SysRng, 512).unwrap();
    let public_key = PublicKey::from(&private_key).to_public_key_der().unwrap();
    assert!(public_key.as_bytes().len() > 80);
    let error = Ed2kSecureIdent::from_private_key(private_key).unwrap_err();
    assert!(error.to_string().contains("MAXPUBKEYSIZE 80"));
}

#[test]
fn emitted_public_key_is_spki_within_stock_cap() {
    // A1: stock eMule (`CClientCredits::SetSecureIdent`) rejects any key longer
    // than MAXPUBKEYSIZE (80 bytes), and its Crypto++ verifier expects SPKI
    // DER. The MFC packet dump confirms that on-wire form.
    let us = ident();
    let payload = us.public_key_payload().expect("public-key payload");
    let key_len = payload[0] as usize;
    assert_eq!(
        key_len,
        payload.len() - 1,
        "length prefix must match key bytes"
    );
    let key_bytes = &payload[1..];
    assert_eq!(decode_public_key_payload(&payload).unwrap(), key_bytes);
    assert_eq!(
        key_bytes,
        us.public_key_der(),
        "wire bytes == public_key_der"
    );
    assert!(
        key_bytes.len() <= 80,
        "emitted key {} bytes must fit MAXPUBKEYSIZE",
        key_bytes.len()
    );

    assert!(SubjectPublicKeyInfoRef::from_der(key_bytes).is_ok());
    assert!(RsaPublicKeyRef::from_der(key_bytes).is_err());
    let public = PublicKey::from(&us.private_key);
    assert_eq!(parse_peer_public_key(key_bytes).unwrap(), public);
    let bare = pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&public).unwrap();
    assert_eq!(parse_peer_public_key(bare.as_bytes()).unwrap(), public);

    // Signatures must verify over the same SPKI bytes emitted on the wire.
    let peer = ident();
    let peer_key = decode_public_key_payload(&peer.public_key_payload().unwrap()).unwrap();
    let challenge = 0x4242_4242;
    let sig = peer_sign(&peer, us.public_key_der(), challenge, None);
    assert!(
        verify_inbound_signature(
            us.public_key_der(),
            challenge,
            &peer_key,
            &sig,
            Ipv4Addr::new(198, 51, 100, 7),
            None,
        )
        .expect("verify ran"),
        "sign->verify must pass over the SPKI public-key bytes"
    );
}

#[test]
fn valid_first_attempt_is_preserved_for_repeated_signatures() {
    let us = ident();
    let peer = ident();
    let challenge = 0x5555_6666;
    let peer_addr: SocketAddr = "198.51.100.7:4662".parse().unwrap();

    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(peer.public_key_der().to_vec()),
        challenge_for: Some(challenge),
        ..Default::default()
    };
    let good = peer_sign(&peer, us.public_key_der(), challenge, None);
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &good, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Verified
    );
    assert!(state.peer_ident_verified);
    assert!(state.peer_signature_received);

    // A subsequent packet for the same challenge and peer IP does not perform
    // another RSA verification or overwrite the successful verdict.
    let mut bad = good.clone();
    bad.signature[3] ^= 0xFF;
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &bad, peer_addr, None),
        PeerSecureIdentVerificationOutcome::AlreadyAttempted { verified: true }
    );
    assert!(state.peer_ident_verified);
    assert!(state.peer_signature_received);
}

#[test]
fn invalid_first_attempt_blocks_repeated_rsa_work() {
    let us = ident();
    let peer = ident();
    let challenge = 0x1111_2222;
    let peer_addr: SocketAddr = "198.51.100.7:4662".parse().unwrap();
    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(peer.public_key_der().to_vec()),
        challenge_for: Some(challenge),
        ..Default::default()
    };
    let good = peer_sign(&peer, us.public_key_der(), challenge, None);
    let mut bad = good.clone();
    bad.signature[3] ^= 0xFF;

    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &bad, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Unverified
    );
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &good, peer_addr, None),
        PeerSecureIdentVerificationOutcome::AlreadyAttempted { verified: false }
    );
    assert!(!state.peer_ident_verified);
}

#[test]
fn new_challenge_allows_one_new_verification_attempt() {
    let us = ident();
    let peer = ident();
    let first_challenge = 0x3333_4444;
    let second_challenge = 0x5555_7777;
    let peer_addr: SocketAddr = "198.51.100.7:4662".parse().unwrap();
    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(peer.public_key_der().to_vec()),
        challenge_for: Some(first_challenge),
        ..Default::default()
    };

    let first = peer_sign(&peer, us.public_key_der(), first_challenge, None);
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &first, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Verified
    );

    state.challenge_for = Some(second_challenge);
    let second = peer_sign(&peer, us.public_key_der(), second_challenge, None);
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &second, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Verified
    );
    assert!(state.peer_ident_verified);
}

#[test]
fn pinned_key_mismatch_is_rejected_before_identity_verification() {
    let us = ident();
    let pinned_peer = ident();
    let replacement_peer = ident();
    let challenge = 0x8888_9999;
    let peer_addr: SocketAddr = "198.51.100.7:4662".parse().unwrap();
    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(replacement_peer.public_key_der().to_vec()),
        pinned_public_key: Some(pinned_peer.public_key_der().to_vec()),
        challenge_for: Some(challenge),
        ..Default::default()
    };
    let replacement_signature = peer_sign(&replacement_peer, us.public_key_der(), challenge, None);

    assert_eq!(
        verify_peer_secure_ident_signature(
            &us,
            &mut state,
            &replacement_signature,
            peer_addr,
            None,
        ),
        PeerSecureIdentVerificationOutcome::Unverified
    );
    assert!(!state.peer_ident_verified);
}

#[test]
fn oversized_restored_pin_cannot_replace_an_admitted_wire_key() {
    let us = ident();
    let peer = ident();
    let wire_key = decode_public_key_payload(&peer.public_key_payload().unwrap()).unwrap();
    let restored_pin = vec![0x30; 81];
    let challenge = 0x1122_3344;
    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(wire_key.clone()),
        pinned_public_key: Some(restored_pin.clone()),
        challenge_for: Some(challenge),
        ..Default::default()
    };
    let signature = peer_sign(&peer, us.public_key_der(), challenge, None);
    assert_eq!(
        verify_peer_secure_ident_signature(
            &us,
            &mut state,
            &signature,
            "198.51.100.7:4662".parse().unwrap(),
            None,
        ),
        PeerSecureIdentVerificationOutcome::Unverified
    );
    assert!(!state.peer_ident_verified);
    assert_eq!(state.peer_public_key.as_deref(), Some(wire_key.as_slice()));
    assert_eq!(
        state.pinned_public_key.as_deref(),
        Some(restored_pin.as_slice())
    );
}

#[test]
fn secure_ident_v2_requires_negotiation_and_a_real_receiver_address() {
    let us = ident();
    let peer = ident();
    let challenge = 0x1234_5678;
    let peer_addr = "198.51.100.7:4662".parse().unwrap();
    let local: SocketAddr = "192.0.2.12:4662".parse().unwrap();
    let local_ip: Ipv4Addr = "192.0.2.12".parse().unwrap();
    let high_id_ip: Ipv4Addr = "203.0.113.80".parse().unwrap();
    let mut identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x11; 16],
        client_id: 42,
        tcp_port: 4662,
        udp_port: 4672,
        server_ip: u32::from_le_bytes([192, 0, 2, 40]),
        server_port: 4661,
        connect_options: 0,
        direct_udp_callback: false,
    };
    assert_eq!(
        secure_ident_receiver_ipv4(&identity, Some(local)),
        Some(local_ip)
    );
    assert_eq!(secure_ident_receiver_ipv4(&identity, None), None);
    identity.client_id = u32::from_le_bytes(high_id_ip.octets());
    assert_eq!(
        secure_ident_receiver_ipv4(&identity, Some(local)),
        Some(high_id_ip)
    );
    identity.server_port = 0;
    assert_eq!(
        secure_ident_receiver_ipv4(&identity, Some(local)),
        Some(local_ip)
    );

    let mut state = Ed2kPeerSecureIdentState {
        peer_public_key: Some(peer.public_key_der().to_vec()),
        challenge_for: Some(challenge),
        peer_sec_ident: 1,
        ..Default::default()
    };
    let v2 = peer_sign(
        &peer,
        us.public_key_der(),
        challenge,
        Some((CRYPT_CIP_REMOTECLIENT, local_ip.octets())),
    );
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &v2, peer_addr, Some(local_ip)),
        PeerSecureIdentVerificationOutcome::Ignored,
    );
    assert!(!state.peer_signature_received);
    let v1 = peer_sign(&peer, us.public_key_der(), challenge, None);
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &v1, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Verified,
    );

    state.peer_sec_ident = 3;
    state.signature_verification_attempt = None;
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &v2, peer_addr, None),
        PeerSecureIdentVerificationOutcome::Ignored,
    );
    assert_eq!(
        verify_peer_secure_ident_signature(&us, &mut state, &v2, peer_addr, Some(local_ip)),
        PeerSecureIdentVerificationOutcome::Verified,
    );
}

#[tokio::test]
async fn outbound_secure_ident_v2_uses_the_current_server_assignment() {
    let our_ip = Ipv4Addr::new(203, 0, 113, 9);
    let peer_ip = Ipv4Addr::new(198, 51, 100, 7);
    let server = RwLock::new(Ed2kServerState {
        connected: true,
        client_id: Some(u32::from_le_bytes(our_ip.octets())),
        ..Default::default()
    });

    // secIdent=2 (bit 0 clear) -> V2. HighID (our IP known) signs LOCALCLIENT with
    // our own public IP (master GetClientID()).
    assert_eq!(
        select_outbound_challenge_ip(2, Some(&server), Some(peer_ip)).await,
        Some((CRYPT_CIP_LOCALCLIENT, our_ip)),
    );
    // A remembered HighID after disconnect cannot supply the signing address.
    server.write().await.connected = false;
    assert_eq!(
        select_outbound_challenge_ip(2, Some(&server), Some(peer_ip)).await,
        Some((CRYPT_CIP_REMOTECLIENT, peer_ip)),
    );
    {
        let mut server = server.write().await;
        server.connected = true;
        server.client_id = Some(42);
    }
    assert_eq!(
        select_outbound_challenge_ip(2, Some(&server), Some(peer_ip)).await,
        Some((CRYPT_CIP_REMOTECLIENT, peer_ip)),
    );
    assert_eq!(
        select_outbound_challenge_ip(2, None, Some(peer_ip)).await,
        Some((CRYPT_CIP_REMOTECLIENT, peer_ip)),
    );

    // secIdent=3 (bit 0 set) -> V1 (no challenge-IP trailer), the common case.
    assert_eq!(
        select_outbound_challenge_ip(3, Some(&server), Some(peer_ip)).await,
        None
    );
    // Unknown level (0) stays on the safe V1 path.
    assert_eq!(
        select_outbound_challenge_ip(0, Some(&server), Some(peer_ip)).await,
        None
    );
}

#[tokio::test]
async fn outbound_secure_ident_v2_payload_differs_from_v1() {
    // A V2 payload carries an extra ip-kind trailer byte after the signature, so a
    // V2-only peer (secIdent=2) and a V1 peer (secIdent=3) produce different wire
    // payloads from the same challenge.
    let us = ident();
    let peer = ident();
    let challenge = 0x1234_5678u32;
    let our_ip = Ipv4Addr::new(203, 0, 113, 9);

    let server = RwLock::new(Ed2kServerState {
        connected: true,
        client_id: Some(u32::from_le_bytes(our_ip.octets())),
        ..Default::default()
    });
    let v2_sel = select_outbound_challenge_ip(2, Some(&server), None).await;
    let v1_sel = select_outbound_challenge_ip(3, Some(&server), None).await;
    let v2 = us
        .signature_payload_with_challenge_ip(peer.public_key_der(), challenge, v2_sel)
        .expect("v2 payload");
    let v1 = us
        .signature_payload_with_challenge_ip(peer.public_key_der(), challenge, v1_sel)
        .expect("v1 payload");
    assert_eq!(
        v2.len(),
        v1.len() + 1,
        "V2 appends the ip-kind trailer byte"
    );
    assert_eq!(*v2.last().unwrap(), CRYPT_CIP_LOCALCLIENT);
}

#[test]
fn credit_accrual_gate_matches_oracle_ident_states() {
    // eMule CClientCredits::AddUploaded/AddDownloaded (ClientCredits.cpp:83-113).
    // Verified peer (IS_IDENTIFIED): accrue, regardless of advertised support.
    assert!(credit_accrual_allowed(true, true));
    assert!(credit_accrual_allowed(true, false));
    // Legacy peer with no secure-ident support (IS_NOTAVAILABLE): still accrue.
    assert!(credit_accrual_allowed(false, false));
    // Crypto-capable peer that has not verified yet (IS_IDNEEDED/IDFAILED/
    // IDBADGUY): skip -- its user hash is spoofable.
    assert!(!credit_accrual_allowed(false, true));
}
