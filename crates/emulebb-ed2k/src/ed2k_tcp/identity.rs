use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result};
use rand::rngs::SysRng;
use rsa::{
    BoxedUint, PrivateKey, PublicKey,
    pkcs1::{self, RsaPublicKeyRef},
    pkcs1v15::{Signature, SigningKey, VerifyingKey},
    pkcs8::{
        DecodePrivateKey, EncodePrivateKey, EncodePublicKey, SubjectPublicKeyInfoRef,
        der::{Decode, asn1::Null},
    },
    signature::{RandomizedSigner, SignatureEncoding, Verifier},
};
use sha1::Sha1;
use tokio::sync::RwLock;

use crate::ed2k_server::Ed2kServerState;
use crate::ed2k_transfer::Ed2kTransferRuntime;

use super::{
    ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, ED2K_SECURE_IDENT_KEY_BITS,
    ED2K_SECURE_IDENT_SIGNATURE_NEEDED, Ed2kTransport, OP_EMULEPROT, OP_SECIDENTSTATE,
    OP_SIGNATURE, encode_packet,
};

/// Stock eMule `MAXPUBKEYSIZE` (`ClientCredits.h`): the secure-ident public-key
/// buffer cap. `CClientCredits::SetSecureIdent` rejects any key longer than
/// this, so both received and emitted keys must fit.
const ED2K_MAX_PUBKEY_SIZE: usize = 80;

/// The stock eD2k wire format fixes the local key size below RSA's default minimum.
pub(super) fn generate_stock_ed2k_ident_keypair() -> Result<PrivateKey> {
    PrivateKey::new_unchecked(&mut SysRng, ED2K_SECURE_IDENT_KEY_BITS)
        .context("failed to generate stock eD2k secure-ident keypair")
}

/// Persistent RSA identity used for the eMule secure-ident side channel.
#[derive(Debug)]
pub struct Ed2kSecureIdent {
    pub(super) private_key: PrivateKey,
    public_key_der: Vec<u8>,
}

impl Ed2kSecureIdent {
    /// Load the oracle-compatible ED2K secure-ident keypair from disk or create it on first use.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let bytes =
                fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
            return Self::from_pkcs8_der(&bytes).with_context(|| {
                format!("invalid PKCS#8 ED2K secure-ident key at {}", path.display())
            });
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }

        let identity = Self::generate()?;
        let encoded = identity.to_pkcs8_der()?;
        fs::write(path, &encoded).with_context(|| format!("failed to write {}", path.display()))?;
        Ok(identity)
    }

    pub fn generate() -> Result<Self> {
        Self::from_private_key(generate_stock_ed2k_ident_keypair()?)
    }

    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self> {
        let private_key = PrivateKey::from_pkcs8_der(bytes)
            .context("invalid PKCS#8 ED2K secure-ident private key")?;
        Self::from_private_key(private_key)
    }

    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>> {
        Ok(self
            .private_key
            .to_pkcs8_der()
            .context("failed to encode ED2K secure-ident private key")?
            .as_bytes()
            .to_vec())
    }

    pub(super) fn from_private_key(private_key: PrivateKey) -> Result<Self> {
        // WHY: MFC's Crypto++ GetMaterial().Save() emits SPKI DER, and its
        // VerifyIdent rejects bare PKCS#1 with a decoder exception. Mirror the
        // observed OP_PUBLICKEY form while keeping the stock 80-byte limit.
        let public_key_der = PublicKey::from(&private_key)
            .to_public_key_der()
            .context("failed to encode ED2K secure-ident public key")?
            .as_bytes()
            .to_vec();
        if public_key_der.len() > ED2K_MAX_PUBKEY_SIZE {
            anyhow::bail!(
                "ED2K secure-ident public key is {} bytes, exceeds stock MAXPUBKEYSIZE {}",
                public_key_der.len(),
                ED2K_MAX_PUBKEY_SIZE
            );
        }
        Ok(Self {
            private_key,
            public_key_der,
        })
    }

    /// Our SPKI DER bytes — the exact bytes we send in
    /// `OP_PUBLICKEY`, so an inbound signature must be verified over them (eMule
    /// signs over the recipient's public key, `m_abyMyPublicKey`).
    pub(super) fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    pub(super) fn public_key_payload(&self) -> Result<Vec<u8>> {
        let key_len = u8::try_from(self.public_key_der.len())
            .context("ED2K secure-ident public key exceeds u8 length")?;
        let mut payload = Vec::with_capacity(1 + self.public_key_der.len());
        payload.push(key_len);
        payload.extend_from_slice(&self.public_key_der);
        Ok(payload)
    }

    /// V1 outbound signature (`CClientCreditsList::CreateSignature` with
    /// `byChaIPKind = 0`): sign `peer_public_key ‖ challenge`. eMule uses V1 by
    /// default (V2 only for V2-only peers), so this is the normal path.
    pub(super) fn signature_payload(
        &self,
        peer_public_key: &[u8],
        challenge: u32,
    ) -> Result<Vec<u8>> {
        self.signature_payload_with_challenge_ip(peer_public_key, challenge, None)
    }

    /// Outbound signature with an optional V2 challenge-IP trailer
    /// (`CreateSignature` with `byChaIPKind != 0`): the signed message gains
    /// `‖ challenge_ip ‖ ip_kind`, and the wire payload appends the ip-kind byte
    /// after the signature (mirroring `SendSignaturePacket`'s `bUseV2` branch).
    pub(super) fn signature_payload_with_challenge_ip(
        &self,
        peer_public_key: &[u8],
        challenge: u32,
        challenge_ip: Option<(u8, Ipv4Addr)>,
    ) -> Result<Vec<u8>> {
        let mut message = Vec::with_capacity(peer_public_key.len() + 9);
        message.extend_from_slice(peer_public_key);
        message.extend_from_slice(&challenge.to_le_bytes());
        if let Some((ip_kind, ip)) = challenge_ip {
            message.extend_from_slice(&ip.octets());
            message.push(ip_kind);
        }

        let signing_key = SigningKey::<Sha1>::new(self.private_key.clone());
        let signature = signing_key
            .try_sign_with_rng(&mut SysRng, &message)
            .map_err(|error| {
                anyhow::anyhow!("failed to sign eD2k secure-ident challenge: {error}")
            })?;
        let signature_bytes = signature.to_bytes();
        let sig_len = u8::try_from(signature_bytes.len())
            .context("ED2K secure-ident signature exceeds u8 length")?;
        let mut payload = Vec::with_capacity(2 + signature_bytes.len());
        payload.push(sig_len);
        payload.extend_from_slice(signature_bytes.as_ref());
        if let Some((ip_kind, _)) = challenge_ip {
            payload.push(ip_kind);
        }
        Ok(payload)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Ed2kPeerSecureIdentState {
    pub(super) peer_public_key: Option<Vec<u8>>,
    /// First successfully verified key loaded from the peer credit store. Once
    /// present, a different wire key is never used for RSA verification.
    pub(super) pinned_public_key: Option<Vec<u8>>,
    pub(super) peer_challenge_from: Option<u32>,
    pub(super) challenge_for: Option<u32>,
    pub(super) pending_signature: bool,
    pub(super) peer_signature_received: bool,
    /// Set only after [`verify_inbound_signature`] succeeds: the peer's user hash
    /// (and thus its credit-store identity) is cryptographically proven. eMule's
    /// `IS_IDENTIFIED`. Credits must only be attributed when this is true.
    pub(super) peer_ident_verified: bool,
    pub(super) verified_user_hash: Option<[u8; 16]>,
    /// The peer's advertised secure-ident level (`m_bySupportSecIdent`, the
    /// CT_EMULE_MISCOPTIONS1 sub-field / ET_FEATURES low bits). Drives our
    /// outbound signature version: V2 when bit 0 is clear (V2-only peer, e.g. 2),
    /// V1 otherwise (the common case, e.g. 3). Defaults to 0; a 0 value keeps the
    /// V1 path since we only ever sign after a peer that supports SUI probed us.
    pub(super) peer_sec_ident: u8,
    /// Live server assignment used to choose the V2 signing address. Public
    /// discovery and Kad can supply an address without an eD2k HighID.
    pub(super) server_state: Option<Arc<RwLock<Ed2kServerState>>>,
    signature_verification_attempt: Option<SecureIdentVerificationAttempt>,
}

impl Ed2kPeerSecureIdentState {
    pub(super) fn verified_browse_key(&self) -> Option<([u8; 16], &[u8])> {
        let (hash, key) = (self.verified_user_hash?, self.pinned_public_key.as_deref()?);
        if self.peer_ident_verified && self.peer_public_key.as_deref() == Some(key) {
            Some((hash, key))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecureIdentVerificationAttempt {
    challenge: u32,
    peer_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerSecureIdentVerificationOutcome {
    Ignored,
    Verified,
    Unverified,
    KeyConflict,
    AlreadyAttempted { verified: bool },
}

impl PeerSecureIdentVerificationOutcome {
    pub(super) fn admitted(self) -> bool {
        matches!(self, Self::Verified | Self::Unverified | Self::KeyConflict)
    }

    pub(super) fn verified(self) -> bool {
        matches!(
            self,
            Self::Verified | Self::AlreadyAttempted { verified: true }
        )
    }

    pub(super) fn newly_verified(self) -> bool {
        self == Self::Verified
    }
}

/// eMule credit-accrual gate for `CClientCredits::AddUploaded` /
/// `AddDownloaded` (ClientCredits.cpp:83-113). Credit is accrued for the served
/// / received bytes only when the peer's identity state permits it:
///
/// - `IS_IDENTIFIED` (`ident_verified`): the peer proved its user hash by secure
///   identification, so its credit slot is authentic;
/// - `IS_NOTAVAILABLE` (`!peer_supports_secure_ident`): a legacy peer that does
///   not implement secure identification, credited for backward compatibility
///   exactly like the oracle (crypto cannot be applied to it).
///
/// A crypto-capable peer that has not verified yet (`IS_IDNEEDED` /
/// `IS_IDFAILED` / `IS_IDBADGUY`) is skipped: its user hash is spoofable while
/// the local client can verify, so crediting it would let an attacker steal the
/// upload ratio bound to that hash. This mirrors the oracle's `switch` that
/// early-returns for those three states when `CryptoAvailable()`.
pub(in crate::ed2k_tcp) fn credit_accrual_allowed(
    ident_verified: bool,
    peer_supports_secure_ident: bool,
) -> bool {
    ident_verified || !peer_supports_secure_ident
}

pub(super) fn encode_secident_state(state: u8, challenge: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(5);
    payload.push(state);
    payload.extend_from_slice(&challenge.to_le_bytes());
    encode_packet(OP_EMULEPROT, OP_SECIDENTSTATE, &payload)
}

pub(super) fn decode_secident_state(payload: &[u8]) -> Result<(u8, u32)> {
    if payload.len() != 5 {
        anyhow::bail!("invalid OP_SECIDENTSTATE payload size {}", payload.len());
    }
    Ok((
        payload[0],
        u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]),
    ))
}

pub(super) fn decode_public_key_payload(payload: &[u8]) -> Result<Vec<u8>> {
    let Some((&key_len, key_bytes)) = payload.split_first() else {
        anyhow::bail!("empty OP_PUBLICKEY payload");
    };
    if usize::from(key_len) != key_bytes.len() {
        anyhow::bail!(
            "invalid OP_PUBLICKEY length prefix {} for payload size {}",
            key_len,
            key_bytes.len()
        );
    }
    // WHY: stock SetSecureIdent rejects keys above MAXPUBKEYSIZE. Enforce its
    // boundary before copying a wire key into peer state or attempting RSA.
    if key_bytes.len() > ED2K_MAX_PUBKEY_SIZE {
        anyhow::bail!(
            "OP_PUBLICKEY key length {} exceeds stock MAXPUBKEYSIZE {}",
            key_bytes.len(),
            ED2K_MAX_PUBKEY_SIZE
        );
    }
    Ok(key_bytes.to_vec())
}

/// eMule secure-ident V2 challenge-IP kinds (`ClientCredits.h` `CRYPT_CIP_*`):
/// they select which IP the signer folded into the signed message so a captured
/// V1 signature cannot be replayed against a different endpoint.
pub(super) const CRYPT_CIP_REMOTECLIENT: u8 = 10;
pub(super) const CRYPT_CIP_LOCALCLIENT: u8 = 20;
pub(super) const CRYPT_CIP_NONECLIENT: u8 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SecureIdentSignature {
    pub(super) signature_len: u8,
    pub(super) challenge_ip_kind: Option<u8>,
    /// The raw RSA signature bytes (the payload after the length prefix, before
    /// any V2 ip-kind trailer), retained so the caller can RSA-verify it.
    pub(super) signature: Vec<u8>,
}

pub(super) fn decode_signature_payload(payload: &[u8]) -> Result<SecureIdentSignature> {
    if !(10..=250).contains(&payload.len()) {
        anyhow::bail!("invalid OP_SIGNATURE payload size {}", payload.len());
    }
    let signature_len = payload[0];
    let challenge_ip_kind = if usize::from(signature_len) == payload.len() - 1 {
        None
    } else if usize::from(signature_len) == payload.len() - 2 {
        payload.last().copied()
    } else {
        anyhow::bail!(
            "invalid OP_SIGNATURE length prefix {} for payload size {}",
            signature_len,
            payload.len()
        );
    };
    let signature = payload[1..1 + usize::from(signature_len)].to_vec();
    Ok(SecureIdentSignature {
        signature_len,
        challenge_ip_kind,
        signature,
    })
}

/// Parse a peer's secure-ident public key. Stock eMule uses SPKI DER; accept
/// bare PKCS#1 as well for peers that emit that alternate form.
fn parse_peer_public_key(bytes: &[u8]) -> Result<PublicKey> {
    if bytes.len() > ED2K_MAX_PUBKEY_SIZE {
        anyhow::bail!("peer secure-ident public key exceeds stock MAXPUBKEYSIZE");
    }
    let pkcs1_der = if let Ok(info) = SubjectPublicKeyInfoRef::from_der(bytes) {
        info.algorithm.assert_algorithm_oid(pkcs1::ALGORITHM_OID)?;
        if info.algorithm.parameters_any()? != Null.into() {
            anyhow::bail!("invalid RSA algorithm parameters in peer secure-ident public key");
        }
        info.subject_public_key
            .as_bytes()
            .context("peer secure-ident public key has unused bits")?
    } else {
        bytes
    };
    let key = RsaPublicKeyRef::from_der(pkcs1_der)
        .context("peer secure-ident public key is neither PKCS#1 nor SPKI DER")?;
    PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(key.modulus.as_bytes()),
        BoxedUint::from_be_slice_vartime(key.public_exponent.as_bytes()),
        1..=ED2K_MAX_PUBKEY_SIZE * u8::BITS as usize,
    )
    .context("invalid peer secure-ident RSA public key")
}

/// Reconstruct the challenge IP a V2 signer folded into the signed message,
/// mirroring `CClientCreditsList::VerifyIdent`. The bytes match eMule's
/// `PokeUInt32(network-order IP)` on a little-endian host, which is the dotted
/// octets in natural order.
fn challenge_ip_bytes(
    ip_kind: u8,
    peer_ip: Ipv4Addr,
    our_external_ip: Option<Ipv4Addr>,
) -> Option<[u8; 4]> {
    match ip_kind {
        // The peer is HighID and signed with its own (server-assigned) IP, which
        // is exactly our view of the peer's IP.
        CRYPT_CIP_LOCALCLIENT => Some(peer_ip.octets()),
        // The peer was LowID and could not know its own IP, so it signed with
        // ours; reconstruct with our own external IP (eMule: GetClientID/LocalIP).
        CRYPT_CIP_REMOTECLIENT => our_external_ip.map(|ip| ip.octets()),
        CRYPT_CIP_NONECLIENT => Some([0, 0, 0, 0]),
        _ => None,
    }
}

async fn live_server_high_id_ipv4(
    server_state: Option<&RwLock<Ed2kServerState>>,
) -> Option<Ipv4Addr> {
    let state = server_state?.read().await;
    state
        .client_id
        .filter(|_| state.connected && state.assigned_low_id() == Some(false))
        .map(|id| Ipv4Addr::from(id.to_le_bytes()))
}

/// Select the address a V2 REMOTECLIENT signature should cover.
async fn secure_ident_receiver_ipv4(
    server_state: Option<&RwLock<Ed2kServerState>>,
    local_addr: Option<SocketAddr>,
) -> Option<Ipv4Addr> {
    // WHY: stock uses the assigned HighID while connected to a server. A
    // LowID or serverless session uses the actual local route's address.
    if let Some(ip) = live_server_high_id_ipv4(server_state).await {
        return Some(ip);
    }
    let SocketAddr::V4(addr) = local_addr? else {
        return None;
    };
    (!addr.ip().is_unspecified()).then_some(*addr.ip())
}

impl Ed2kPeerSecureIdentState {
    /// Both directions share one decision about an admitted signature. The key
    /// can be pinned by another connection between the lookup and the bind.
    pub(super) async fn verify_and_bind(
        &mut self,
        secure_ident: &Ed2kSecureIdent,
        runtime: &Ed2kTransferRuntime,
        user_hash: Option<[u8; 16]>,
        signature: &SecureIdentSignature,
        peer_addr: SocketAddr,
        local_addr: Option<SocketAddr>,
    ) -> PeerSecureIdentVerificationOutcome {
        use PeerSecureIdentVerificationOutcome::{Ignored, KeyConflict, Unverified, Verified};

        if self.challenge_for.is_none_or(|challenge| challenge == 0)
            || self.peer_public_key.is_none()
        {
            return Ignored;
        }
        // A signature on an anonymous connection cannot bind the placeholder hash.
        let user_hash = user_hash.filter(|hash| *hash != [0; 16]);
        if let Some(hash) = user_hash {
            match runtime.pinned_secure_ident_public_key(hash) {
                Ok(key) => self.pinned_public_key = key,
                Err(error) => {
                    tracing::debug!("failed to hydrate pinned secure-ident pubkey: {error:#}");
                    return Ignored;
                }
            }
        }

        let receiver_ip = self.signature_receiver_ipv4(signature, local_addr).await;
        let outcome = verify_peer_secure_ident_signature(
            secure_ident,
            self,
            signature,
            peer_addr,
            receiver_ip,
        );
        if outcome == KeyConflict {
            tracing::debug!("peer key conflicts with pinned identity, upload score is zero");
        }
        if !outcome.newly_verified() {
            return outcome;
        }
        let (Some(hash), Some(key)) = (user_hash, self.peer_public_key.as_deref()) else {
            return Verified;
        };
        match runtime.bind_verified_secure_ident(hash, key) {
            Ok(binding) => {
                self.pinned_public_key = Some(binding.pinned_public_key().to_vec());
                if binding.accepted() {
                    self.verified_user_hash = Some(hash);
                    Verified
                } else {
                    self.peer_ident_verified = false;
                    tracing::debug!("rejected mismatched secure-ident pubkey for pinned identity");
                    KeyConflict
                }
            }
            Err(error) => {
                self.peer_ident_verified = false;
                tracing::debug!("failed to bind verified secure-ident pubkey: {error:#}");
                Unverified
            }
        }
    }

    async fn signature_receiver_ipv4(
        &self,
        signature: &SecureIdentSignature,
        local_addr: Option<SocketAddr>,
    ) -> Option<Ipv4Addr> {
        if signature.challenge_ip_kind != Some(CRYPT_CIP_REMOTECLIENT) {
            return None;
        }
        secure_ident_receiver_ipv4(self.server_state.as_deref(), local_addr).await
    }
}

/// RSA-verify an inbound secure-ident signature (`CClientCreditsList::VerifyIdent`,
/// `RSASSA_PKCS1v15_SHA` = PKCS#1 v1.5 over SHA-1). The signed message is our own
/// public key followed by the challenge we issued the peer (V1), plus the
/// challenge IP + ip-kind byte when the peer used V2. Returns `true` only on a
/// cryptographically valid signature so the caller can gate credit attribution.
pub(super) fn verify_inbound_signature(
    our_public_key_der: &[u8],
    our_challenge_for: u32,
    peer_public_key: &[u8],
    signature: &SecureIdentSignature,
    peer_ip: Ipv4Addr,
    our_external_ip: Option<Ipv4Addr>,
) -> Result<bool> {
    // eMule refuses to verify without an outstanding challenge (replay guard).
    if our_challenge_for == 0 {
        anyhow::bail!("cannot verify secure-ident signature without an issued challenge");
    }
    let public_key = parse_peer_public_key(peer_public_key)?;

    let mut message = Vec::with_capacity(our_public_key_der.len() + 9);
    message.extend_from_slice(our_public_key_der);
    message.extend_from_slice(&our_challenge_for.to_le_bytes());
    if let Some(ip_kind) = signature.challenge_ip_kind {
        let Some(ip_bytes) = challenge_ip_bytes(ip_kind, peer_ip, our_external_ip) else {
            anyhow::bail!("unsupported secure-ident V2 ip-kind {ip_kind}");
        };
        message.extend_from_slice(&ip_bytes);
        message.push(ip_kind);
    }

    let parsed_signature = Signature::try_from(signature.signature.as_slice())
        .context("malformed RSA signature bytes")?;
    let verifying_key = VerifyingKey::<Sha1>::new(public_key);
    Ok(verifying_key.verify(&message, &parsed_signature).is_ok())
}

/// Verify a received `OP_SIGNATURE` against the peer's public key + the challenge
/// we issued, updating the peer secure-ident state. Records admitted
/// signatures and sets `peer_ident_verified` only on a cryptographically
/// valid signature (eMule `IS_IDENTIFIED`). At most one cryptographic attempt
/// is made for each issued challenge and peer IP; repeated signatures preserve
/// the first verdict.
pub(super) fn verify_peer_secure_ident_signature(
    secure_ident: &Ed2kSecureIdent,
    peer_state: &mut Ed2kPeerSecureIdentState,
    signature: &SecureIdentSignature,
    peer_addr: SocketAddr,
    our_external_ip: Option<Ipv4Addr>,
) -> PeerSecureIdentVerificationOutcome {
    if let Some(kind) = signature.challenge_ip_kind
        && (peer_state.peer_sec_ident & 0x02 == 0
            || (kind == CRYPT_CIP_REMOTECLIENT && our_external_ip.is_none())
            || !matches!(
                kind,
                CRYPT_CIP_LOCALCLIENT | CRYPT_CIP_REMOTECLIENT | CRYPT_CIP_NONECLIENT
            ))
    {
        // WHY: unsupported framing must leave the issued challenge and the
        // first valid verification attempt available.
        return PeerSecureIdentVerificationOutcome::Ignored;
    }
    let Some(peer_public_key) = peer_state.peer_public_key.as_deref() else {
        return PeerSecureIdentVerificationOutcome::Ignored;
    };
    let Some(challenge) = peer_state.challenge_for.filter(|challenge| *challenge != 0) else {
        return PeerSecureIdentVerificationOutcome::Ignored;
    };
    let SocketAddr::V4(peer_v4) = peer_addr else {
        return PeerSecureIdentVerificationOutcome::Ignored;
    };
    let attempt = SecureIdentVerificationAttempt {
        challenge,
        peer_ip: *peer_v4.ip(),
    };
    if peer_state.signature_verification_attempt == Some(attempt) {
        return PeerSecureIdentVerificationOutcome::AlreadyAttempted {
            verified: peer_state.peer_ident_verified,
        };
    }
    peer_state.peer_signature_received = true;
    peer_state.signature_verification_attempt = Some(attempt);
    peer_state.peer_ident_verified = false;

    let verification_key = match peer_state.pinned_public_key.as_deref() {
        Some(pinned_public_key) if pinned_public_key != peer_public_key => {
            return PeerSecureIdentVerificationOutcome::KeyConflict;
        }
        Some(pinned_public_key) => pinned_public_key,
        None => peer_public_key,
    };

    match verify_inbound_signature(
        secure_ident.public_key_der(),
        challenge,
        verification_key,
        signature,
        *peer_v4.ip(),
        our_external_ip,
    ) {
        Ok(true) => {
            peer_state.peer_ident_verified = true;
            PeerSecureIdentVerificationOutcome::Verified
        }
        Ok(false) | Err(_) => PeerSecureIdentVerificationOutcome::Unverified,
    }
}

pub(super) fn random_nonzero_u32() -> u32 {
    loop {
        let value: u32 = rand::random();
        if value != 0 {
            return value;
        }
    }
}

pub(super) fn begin_secure_ident_probe(peer_state: &mut Ed2kPeerSecureIdentState) -> Vec<u8> {
    let challenge_for = random_nonzero_u32();
    peer_state.challenge_for = Some(challenge_for);
    peer_state.signature_verification_attempt = None;
    peer_state.peer_signature_received = false;
    peer_state.peer_ident_verified = false;
    let state = if let Some(pinned_key) = &peer_state.pinned_public_key {
        peer_state.peer_public_key = Some(pinned_key.clone());
        ED2K_SECURE_IDENT_SIGNATURE_NEEDED
    } else {
        ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED
    };
    encode_secident_state(state, challenge_for)
}

/// Challenge the bound user hash using its previously verified public key when available.
pub(super) fn begin_persisted_secure_ident_probe(
    peer_state: &mut Ed2kPeerSecureIdentState,
    transfer_runtime: &Ed2kTransferRuntime,
    user_hash: Option<[u8; 16]>,
) -> Vec<u8> {
    if let Some(user_hash) = user_hash.filter(|hash| *hash != [0; 16]) {
        match transfer_runtime.pinned_secure_ident_public_key(user_hash) {
            Ok(pinned_key) => peer_state.pinned_public_key = pinned_key,
            Err(error) => tracing::debug!(
                "failed to load pinned secure-ident pubkey before challenge: {error:#}"
            ),
        }
    }
    begin_secure_ident_probe(peer_state)
}

/// Choose the outbound secure-ident signature variant + challenge IP, mirroring
/// eMule `CUpDownClient::SendSignaturePacket` (BaseClient.cpp:1905-1918):
/// `bUseV2 = !(m_bySupportSecIdent & 1)`, so we sign V2 only when the peer's
/// advertised SUI level has bit 0 CLEAR (V2-only peers, e.g. value 2); V1 stays
/// the default for peers advertising bit 0 (e.g. 3). A 0 level means we never
/// learned the peer's level, so we keep the safe V1 path (the master is only ever
/// here with a known SUI peer). For V2 the challenge IP + ip-kind follow our
/// HighID/LowID state: HighID signs with our own public IP (CRYPT_CIP_LOCALCLIENT,
/// `GetClientID()`); LowID cannot prove its own IP and folds in the remote peer's
/// IP instead (CRYPT_CIP_REMOTECLIENT, `GetIP()`).
async fn select_outbound_challenge_ip(
    peer_sec_ident: u8,
    server_state: Option<&RwLock<Ed2kServerState>>,
    peer_ip: Option<Ipv4Addr>,
) -> Option<(u8, Ipv4Addr)> {
    let use_v2 = peer_sec_ident != 0 && (peer_sec_ident & 1) == 0;
    if !use_v2 {
        return None;
    }
    match live_server_high_id_ipv4(server_state).await {
        Some(our_ip) => Some((CRYPT_CIP_LOCALCLIENT, our_ip)),
        // LowID / IP unknown: fall back to V1 if we also lack a usable peer IP.
        None => peer_ip.map(|ip| (CRYPT_CIP_REMOTECLIENT, ip)),
    }
}

/// `flow` is the calling session's packet-dump flow (`"listener"`,
/// `"native_download"`, or `"udp_firewall_check"`): this helper is shared by
/// all three session kinds, so the dump must be attributed to the caller's
/// flow rather than a hardcoded one.
pub(super) async fn try_send_secure_ident_signature(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Ed2kSecureIdent,
    peer_state: &mut Ed2kPeerSecureIdentState,
    flow: &'static str,
) -> Result<bool> {
    let Some(peer_public_key) = peer_state
        .pinned_public_key
        .as_deref()
        .or(peer_state.peer_public_key.as_deref())
    else {
        return Ok(false);
    };
    let Some(challenge) = peer_state.peer_challenge_from else {
        return Ok(false);
    };
    if !peer_state.pending_signature {
        return Ok(false);
    }
    let peer_ip = match peer_addr {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(_) => None, // IPv4-only client
    };
    let challenge_ip = select_outbound_challenge_ip(
        peer_state.peer_sec_ident,
        peer_state.server_state.as_deref(),
        peer_ip,
    )
    .await;
    let signature = encode_packet(
        OP_EMULEPROT,
        OP_SIGNATURE,
        &secure_ident.signature_payload_with_challenge_ip(
            peer_public_key,
            challenge,
            challenge_ip,
        )?,
    );
    transport
        .write_all_diagnostic(flow, peer_addr, "signature", &signature)
        .await
        .with_context(|| format!("failed to send OP_SIGNATURE to {peer_addr}"))?;
    peer_state.pending_signature = false;
    Ok(true)
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
