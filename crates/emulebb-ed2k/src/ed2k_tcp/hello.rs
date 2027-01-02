use anyhow::{Context, Result};
use emulebb_metadata::has_usable_peer_user_hash;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::ed2k_transfer::Ed2kUploadPeerIdentity;
use crate::{client_udp_version::local_client_udp_version, ed2k_string::Ed2kStringEncoding};

use super::client_software::StockUploadSoftware;
use super::hello_buddy::hello_buddy_snapshot;
use super::hello_miscoptions::{
    MiscOptions1, decode_misc_options1, decode_misc_options2_connect_options, hello_crypt_options,
};
use super::{
    CT_EMULE_BUDDYIP, CT_EMULE_BUDDYUDP, CT_EMULE_MISCOPTIONS1, CT_EMULE_MISCOPTIONS2,
    CT_EMULE_UDPPORTS, CT_EMULE_VERSION, CT_MOD_VERSION, CT_NAME, CT_VERSION, EDONKEY_VERSION,
    EMULE_ADVERTISED_KAD_VERSION, EMULE_INFO_FEATURES, EMULE_PROTOCOL_VERSION,
    EMULE_SECURE_IDENT_VERSION, EMULE_VERSION_MAJOR, EMULE_VERSION_MINOR, EMULE_VERSION_SHORT,
    EMULE_VERSION_UPDATE, ET_COMMENTS, ET_COMPATIBLECLIENT, ET_COMPRESSION, ET_EXTENDEDREQUEST,
    ET_FEATURES, ET_SOURCEEXCHANGE, ET_UDPPORT, ET_UDPVER, Ed2kHelloIdentity, OP_EDONKEYPROT,
    OP_EMULEINFO, OP_EMULEINFOANSWER, OP_EMULEPROT, OP_HELLO, OP_HELLOANSWER, TAG_SHORT_NAME_MASK,
    TAGTYPE_BLOB, TAGTYPE_BOOL, TAGTYPE_BOOLARRAY, TAGTYPE_BSOB, TAGTYPE_FLOAT32, TAGTYPE_STR1,
    TAGTYPE_STR22, TAGTYPE_STRING, TAGTYPE_UINT8, TAGTYPE_UINT16, TAGTYPE_UINT32, TAGTYPE_UINT64,
    encode_packet,
};

// Shared aMule capability. This separate bitfield has no relationship
// to bit 12 of CT_EMULE_MISCOPTIONS2 (direct UDP callback).
const CT_MOD_MISCOPTIONS: u8 = 0xaa;
const MOD_MISCOPT_KADCALLBACK_CRYPT: u32 = 1 << 12;
const CT_EMULECOMPAT_OPTIONS: u8 = 0xef;

pub(super) fn encode_hello_request(identity: &Ed2kHelloIdentity) -> Vec<u8> {
    encode_hello_request_with_share_policy(identity, false)
}

pub(super) fn encode_hello_request_with_share_policy(
    identity: &Ed2kHelloIdentity,
    no_view_shared_files: bool,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96);
    payload.push(16);
    payload.extend_from_slice(&encode_hello_type_payload(identity, no_view_shared_files));
    encode_packet(OP_EDONKEYPROT, OP_HELLO, &payload)
}

fn encode_hello_type_payload(identity: &Ed2kHelloIdentity, no_view_shared_files: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96);
    payload.extend_from_slice(&identity.user_hash);
    payload.extend_from_slice(&identity.client_id.to_le_bytes());
    payload.extend_from_slice(&identity.tcp_port.to_le_bytes());
    append_recent_emule_hello_tags(&mut payload, identity, no_view_shared_files);
    payload.extend_from_slice(&identity.server_ip.to_le_bytes());
    payload.extend_from_slice(&identity.server_port.to_le_bytes());
    payload
}

fn encode_ed2k_short_tag_header(payload: &mut Vec<u8>, type_byte: u8, name: u8) {
    payload.push(type_byte);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(name);
}

fn push_ed2k_u32_tag(payload: &mut Vec<u8>, name: u8, value: u32) {
    encode_ed2k_short_tag_header(payload, TAGTYPE_UINT32, name);
    payload.extend_from_slice(&value.to_le_bytes());
}

fn push_ed2k_string_tag(payload: &mut Vec<u8>, name: u8, value: &str) {
    // OP_HELLO / OP_HELLOANSWER string tags (CT_NAME, CT_MOD_VERSION) use eMule
    // `CTag::WriteTagToFile`: always `TAGTYPE_STRING` + u16 length, NEVER the
    // compact `WriteNewEd2kTag` STR optimization (which the offerfiles/search path
    // uses). A compact STR type here was a unique non-stock fingerprint on every
    // hello, so force the length-prefixed stock form.
    let value_bytes = value.as_bytes();
    encode_ed2k_short_tag_header(payload, TAGTYPE_STRING, name);
    payload.extend_from_slice(
        &u16::try_from(value_bytes.len())
            .expect("string tag length fits in u16")
            .to_le_bytes(),
    );
    payload.extend_from_slice(value_bytes);
}

pub(super) fn emule_misc_options1() -> u32 {
    let supports_aich = 1u32;
    let supports_unicode = 1u32;
    let udp_version = u32::from(local_client_udp_version());
    let data_compression_version = 1u32;
    let secure_ident_version = EMULE_SECURE_IDENT_VERSION;
    // Runtime source exchange is SX2-only; avoid advertising deprecated SX1.
    let source_exchange_version = 0u32;
    let extended_requests_version = 2u32;
    // Stock v0.72a advertises comment/rating acceptance (we decode OP_FILEDESC).
    let comments_version = 1u32;
    // Recent stock eMule no longer advertises peer cache support.
    let peer_cache = 0u32;
    // Recent captures + local 0.72a advertise the packed/multipacket startup.
    let multipacket = 1u32;
    let preview_supported = 0u32;
    (supports_aich << 29)
        | (supports_unicode << 28)
        | (udp_version << 24)
        | (data_compression_version << 20)
        | (secure_ident_version << 16)
        | (source_exchange_version << 12)
        | (extended_requests_version << 8)
        | (comments_version << 4)
        | (peer_cache << 3)
        | (multipacket << 1)
        | preview_supported
}

pub(super) fn emule_misc_options2(connect_options: u8, direct_udp_callback: bool) -> u32 {
    // Mirror the recent eMule hello profile (sources2/EXT2/hashset-request2).
    let supports_file_identifiers = 1u32;
    let direct_udp_callback = u32::from(direct_udp_callback);
    // Captcha is an interactive peer-chat capability: a truthful implementation
    // needs a message inbox plus user-visible image challenge and answer state.
    // This headless client intentionally has no peer-chat surface, so do not
    // advertise a capability it cannot complete. Unsolicited packets remain
    // safely decoded and ignored for interoperability diagnostics.
    let supports_captcha = 0u32;
    let supports_source_exchange2 = 1u32;
    let crypt_layer = u32::from(hello_crypt_options(connect_options));
    let ext_multipacket = 1u32;
    let supports_large_files = 1u32;
    let kad_version = EMULE_ADVERTISED_KAD_VERSION;
    (supports_file_identifiers << 13)
        | (direct_udp_callback << 12)
        | (supports_captcha << 11)
        | (supports_source_exchange2 << 10)
        | (crypt_layer << 7)
        | (ext_multipacket << 5)
        | (supports_large_files << 4)
        | kad_version
}

pub(super) fn emule_version_tag() -> u32 {
    (EMULE_VERSION_MAJOR << 17) | (EMULE_VERSION_MINOR << 10) | (EMULE_VERSION_UPDATE << 7)
}

fn append_recent_emule_hello_tags(
    payload: &mut Vec<u8>,
    identity: &Ed2kHelloIdentity,
    no_view_shared_files: bool,
) {
    // Advertise the buddy link only while firewalled with a buddy (snapshot is
    // `Some` exactly then = `buddySnapshot.bShouldAdvertise`), with the matching
    // +2 tag bump (CT_EMULE_BUDDYIP + CT_EMULE_BUDDYUDP).
    let buddy = hello_buddy_snapshot();
    let mod_version = identity.advertisement.mod_version.as_deref();
    let mut tag_count = 7 + u32::from(mod_version.is_some());
    if buddy.is_some() {
        tag_count += 2;
    }
    payload.extend_from_slice(&tag_count.to_le_bytes());
    push_ed2k_string_tag(payload, CT_NAME, identity.advertisement.nickname());
    push_ed2k_u32_tag(payload, CT_VERSION, EDONKEY_VERSION);
    if let Some(mod_version) = mod_version {
        push_ed2k_string_tag(payload, CT_MOD_VERSION, mod_version);
    }
    // One UDP surface today: advertise the Kad port in both halves.
    push_ed2k_u32_tag(
        payload,
        CT_EMULE_UDPPORTS,
        (u32::from(identity.udp_port) << 16) | u32::from(identity.udp_port),
    );
    if let Some(buddy) = buddy {
        // eMule stores GetIP() (in_addr); the tag value is that uint32, equal to
        // the octets read little-endian (same convention as the other IP fields).
        push_ed2k_u32_tag(
            payload,
            CT_EMULE_BUDDYIP,
            u32::from_le_bytes(buddy.ip.octets()),
        );
        // Low 16 bits = buddy UDP port; high 16 reserved (eMule writes 0).
        push_ed2k_u32_tag(payload, CT_EMULE_BUDDYUDP, u32::from(buddy.udp_port));
    }
    push_ed2k_u32_tag(
        payload,
        CT_EMULE_MISCOPTIONS1,
        emule_misc_options1() | (u32::from(no_view_shared_files) << 2),
    );
    push_ed2k_u32_tag(
        payload,
        CT_EMULE_MISCOPTIONS2,
        emule_misc_options2(identity.connect_options, identity.direct_udp_callback),
    );
    push_ed2k_u32_tag(payload, CT_MOD_MISCOPTIONS, MOD_MISCOPT_KADCALLBACK_CRYPT);
    push_ed2k_u32_tag(payload, CT_EMULE_VERSION, emule_version_tag());
}

pub(super) fn encode_hello_answer(identity: &Ed2kHelloIdentity) -> Vec<u8> {
    encode_hello_answer_with_share_policy(identity, false)
}

fn encode_hello_answer_with_share_policy(
    identity: &Ed2kHelloIdentity,
    no_view_shared_files: bool,
) -> Vec<u8> {
    encode_packet(
        OP_EDONKEYPROT,
        OP_HELLOANSWER,
        &encode_hello_type_payload(identity, no_view_shared_files),
    )
}

fn encode_emule_info_payload(kad_udp_port: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48);
    payload.push(EMULE_VERSION_SHORT);
    payload.push(EMULE_PROTOCOL_VERSION);
    payload.extend_from_slice(&7u32.to_le_bytes());
    push_ed2k_u32_tag(&mut payload, ET_COMPRESSION, 1);
    push_ed2k_u32_tag(&mut payload, ET_UDPVER, 4);
    push_ed2k_u32_tag(&mut payload, ET_UDPPORT, u32::from(kad_udp_port));
    // Runtime source exchange is SX2-only. ET_SOURCEEXCHANGE is the legacy
    // SX1 version advertised to old peers, so keep it at zero just like the
    // CT_EMULE_MISCOPTIONS1 SX1 field above. SX2 remains advertised through
    // CT_EMULE_MISCOPTIONS2 and is unaffected by this compatibility packet.
    push_ed2k_u32_tag(&mut payload, ET_SOURCEEXCHANGE, 0);
    push_ed2k_u32_tag(&mut payload, ET_COMMENTS, 1);
    push_ed2k_u32_tag(&mut payload, ET_EXTENDEDREQUEST, 2);
    push_ed2k_u32_tag(&mut payload, ET_FEATURES, EMULE_INFO_FEATURES);
    payload
}

pub(super) fn encode_emule_info_request(kad_udp_port: u16) -> Vec<u8> {
    encode_packet(
        OP_EMULEPROT,
        OP_EMULEINFO,
        &encode_emule_info_payload(kad_udp_port),
    )
}

pub(super) fn encode_emule_info_answer(kad_udp_port: u16) -> Vec<u8> {
    encode_packet(
        OP_EMULEPROT,
        OP_EMULEINFOANSWER,
        &encode_emule_info_payload(kad_udp_port),
    )
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct DecodedEmuleInfoProfile {
    pub(super) data_compression_version: Option<u8>,
    pub(super) udp_version: Option<u8>,
    udp_port: Option<u16>,
    source_exchange_version: Option<u8>,
    pub(super) extended_requests_version: Option<u8>,
    pub(super) supported_protocol: bool,
    accept_comment_version: Option<u8>,
    pub(super) secure_ident: Option<u8>,
    pub(super) supports_preview: bool,
    /// Peer eMule compatibility version byte (eMule `m_byEmuleVersion`, leading
    /// byte of OP_EMULEINFO); feeds the old-client upload-score penalty.
    pub(super) emule_version: u8,
    compatible_client: u8,
}

impl DecodedEmuleInfoProfile {
    pub(super) fn udp_port_update(&self, requests: ExtendedRequestNegotiation) -> Option<u16> {
        self.data_extension_update(requests, self.udp_port)
    }

    pub(super) fn source_exchange_version_update(
        &self,
        requests: ExtendedRequestNegotiation,
    ) -> Option<u8> {
        self.data_extension_update(requests, self.source_exchange_version)
    }

    fn data_extension_update<T: Default>(
        &self,
        requests: ExtendedRequestNegotiation,
        value: Option<T>,
    ) -> Option<T> {
        if !self.supported_protocol {
            None
        } else if requests.compression_version == 0 {
            Some(T::default())
        } else {
            value
        }
    }

    pub(super) fn apply_upload_version(&self, peer: &mut Ed2kUploadPeerIdentity) {
        peer.emule_version = self.emule_version;
        if self.supported_protocol {
            peer.stock_software.apply_info(self.compatible_client);
        }
    }

    pub(super) fn apply_upload_info(
        &self,
        peer: &mut Ed2kUploadPeerIdentity,
        requests: ExtendedRequestNegotiation,
        accept_comment_version: &mut u8,
    ) {
        self.apply_upload_version(peer);
        if !self.supported_protocol {
            return;
        }
        peer.is_emule_client = true;
        if let Some(version) = self.udp_version {
            peer.udp_version = version;
        }
        if let Some(port) = self.udp_port_update(requests) {
            peer.udp_port = (port != 0).then_some(port);
        }
        if let Some(version) = self.data_extension_update(requests, self.accept_comment_version) {
            *accept_comment_version = version;
        }
    }
}

/// File-request capabilities fixed by HELLO and amended by legacy eMule INFO.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ExtendedRequestNegotiation {
    compression_version: u8,
    pub(super) version: u8,
}

impl ExtendedRequestNegotiation {
    pub(super) fn from_hello(profile: &DecodedHelloProfile) -> Self {
        Self {
            compression_version: profile.misc_options1.data_compression_version,
            version: profile.misc_options1.extended_requests_version,
        }
    }

    /// Official aMule sends zlib blocks only for the negotiated v1 format.
    pub(super) fn supports_upload_compression(self) -> bool {
        self.compression_version == 1
    }

    pub(super) fn apply_hello_answer(&mut self, profile: &DecodedHelloProfile) {
        // Legacy eMule can send INFO before a HELLOANSWER without this tag.
        if profile.has_misc_options1 {
            *self = Self::from_hello(profile);
        }
    }

    pub(super) fn apply_info(&mut self, profile: &DecodedEmuleInfoProfile) {
        if !profile.supported_protocol {
            return;
        }
        if let Some(compression) = profile.data_compression_version {
            self.compression_version = compression;
        }
        // Stock applies the compression veto after the INFO tags update the
        // existing connection state. Absent tags cannot erase HELLO values.
        if self.compression_version == 0 {
            self.version = 0;
        } else if let Some(version) = profile.extended_requests_version {
            self.version = version;
        }
    }
}

struct DecodedHelloTag<'a> {
    tag_name: Option<u8>,
    hybrid_tag: bool,
    base_type: u8,
    value: &'a [u8],
    remaining: &'a [u8],
}

fn decode_hello_tag(mut bytes: &[u8]) -> Result<DecodedHelloTag<'_>> {
    if bytes.len() < 2 {
        anyhow::bail!("short eD2k hello tag header");
    }
    let type_byte = bytes[0];
    let short_name = (type_byte & TAG_SHORT_NAME_MASK) != 0;
    let base_type = type_byte & !TAG_SHORT_NAME_MASK;
    bytes = &bytes[1..];

    let (tag_name, hybrid_tag) = if short_name {
        let name = bytes[0];
        bytes = &bytes[1..];
        (Some(name), false)
    } else {
        if bytes.len() < 2 {
            anyhow::bail!("short eD2k hello long-name length");
        }
        let name_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        bytes = &bytes[2..];
        if bytes.len() < name_len {
            anyhow::bail!("short eD2k hello long-name bytes");
        }
        let name = if name_len == 1 { Some(bytes[0]) } else { None };
        let hybrid_tag = bytes[..name_len].starts_with(b"pr");
        bytes = &bytes[name_len..];
        (name, hybrid_tag)
    };

    let (value, remaining) = match base_type {
        TAGTYPE_STRING => {
            if bytes.len() < 2 {
                anyhow::bail!("short eD2k hello string tag length");
            }
            let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            if bytes.len() < 2 + len {
                anyhow::bail!("short eD2k hello string tag value");
            }
            (&bytes[2..2 + len], &bytes[2 + len..])
        }
        // Stock's receive vocabulary includes the historical STR17..STR22
        // values even though current writers compact only strings up to STR16.
        TAGTYPE_STR1..=TAGTYPE_STR22 => {
            let len = usize::from(base_type - TAGTYPE_STR1 + 1);
            if bytes.len() < len {
                anyhow::bail!("short eD2k hello compact string tag value");
            }
            (&bytes[..len], &bytes[len..])
        }
        TAGTYPE_UINT32 | TAGTYPE_FLOAT32 => {
            if bytes.len() < 4 {
                anyhow::bail!("short eD2k hello 32-bit tag value");
            }
            (&bytes[..4], &bytes[4..])
        }
        TAGTYPE_UINT64 => {
            if bytes.len() < 8 {
                anyhow::bail!("short eD2k hello uint64 tag value");
            }
            (&bytes[..8], &bytes[8..])
        }
        TAGTYPE_UINT16 => {
            if bytes.len() < 2 {
                anyhow::bail!("short eD2k hello uint16 tag value");
            }
            (&bytes[..2], &bytes[2..])
        }
        TAGTYPE_UINT8 | TAGTYPE_BOOL => {
            if bytes.is_empty() {
                anyhow::bail!("short eD2k hello uint8/bool tag value");
            }
            (&bytes[..1], &bytes[1..])
        }
        TAGTYPE_BOOLARRAY => {
            if bytes.len() < 2 {
                anyhow::bail!("short eD2k hello bool-array tag length");
            }
            let bit_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            let byte_len = (bit_len / 8).saturating_add(1);
            if bytes.len() < 2 + byte_len {
                anyhow::bail!("short eD2k hello bool-array tag value");
            }
            (&bytes[..2 + byte_len], &bytes[2 + byte_len..])
        }
        TAGTYPE_BLOB => {
            if bytes.len() < 4 {
                anyhow::bail!("short eD2k hello blob tag length");
            }
            let blob_len = usize::try_from(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
                .context("eD2k hello blob length overflow")?;
            if bytes.len() < 4 + blob_len {
                anyhow::bail!("short eD2k hello blob tag value");
            }
            (&bytes[4..4 + blob_len], &bytes[4 + blob_len..])
        }
        TAGTYPE_BSOB => {
            let Some((&len, value_bytes)) = bytes.split_first() else {
                anyhow::bail!("short eD2k hello BSOB tag length");
            };
            let len = usize::from(len);
            if value_bytes.len() < len {
                anyhow::bail!("short eD2k hello BSOB tag value");
            }
            (&value_bytes[..len], &value_bytes[len..])
        }
        // TAGTYPE_NONE carries no value. It is part of the stock enum and can
        // be skipped safely because the next byte is unambiguously the next tag.
        0x00 => (&bytes[..0], bytes),
        0x01 => {
            if bytes.len() < 16 {
                anyhow::bail!("short eD2k hello hash tag value");
            }
            (&bytes[..16], &bytes[16..])
        }
        _ => anyhow::bail!("unsupported eD2k hello tag type 0x{base_type:02X}"),
    };

    Ok(DecodedHelloTag {
        tag_name,
        hybrid_tag,
        base_type,
        value,
        remaining,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DecodedHelloIdentity {
    pub(super) user_hash: [u8; 16],
    pub(super) client_id: u32,
    pub(super) tcp_port: u16,
    /// Peer's eD2k client UDP port (low 16 bits of `CT_EMULE_UDPPORTS`, eMule
    /// `m_nUDPPort`); `0` when not advertised. Correlates inbound UDP source-reask.
    pub(super) udp_port: u16,
    /// Peer's Kad UDP port (high 16 bits of `CT_EMULE_UDPPORTS`, eMule `m_nKadPort`);
    /// `0` when not Kad-reachable. Feeds the firewalled-LowID callback guard.
    pub(super) kad_port: u16,
    /// Server endpoint from the mandatory six-byte HELLO trailer. LowID client
    /// IDs are scoped to this endpoint and cannot be correlated safely without
    /// it. Zero/unspecified trailers are represented as `None`.
    pub(super) server_endpoint: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DecodedHelloProfile {
    pub(super) identity: DecodedHelloIdentity,
    pub(super) kad_version: u8,
    pub(super) is_mule_hello: bool,
    pub(super) emule_version_tag: Option<u32>,
    pub(super) client_id_change_reader: Option<ClientIdChangeReader>,
    pub(super) supports_aich: bool,
    pub(super) supports_secure_ident: bool,
    pub(super) supports_multipacket: bool,
    pub(super) supports_ext_multipacket: bool,
    pub(super) source_exchange_version: u8,
    pub(super) supports_source_exchange: bool,
    pub(super) supports_source_exchange2: bool,
    pub(super) supports_file_identifiers: bool,
    pub(super) supports_large_files: bool,
    /// Peer advertises MISCOPTIONS2 bit 12 (eMule `m_fDirectUDPCallback`,
    /// BaseClient.cpp:559): it is firewalled but its UDP is open+verified, so a
    /// downloader/uploader may poke it with `OP_DIRECTCALLBACKREQ` to have it
    /// TCP-connect back instead of relying on a server/buddy callback. Consumed
    /// by the LowID upload-promote direct-callback path.
    pub(super) supports_direct_udp_callback: bool,
    pub(super) relays_callback_crypt: bool,
    pub(super) connect_options: u8,
    pub(super) gpl_evildoer: bool,
    pub(super) misc_options1: MiscOptions1,
    has_misc_options1: bool,
    pub(super) buddy: Option<super::hello_buddy::DecodedHelloBuddy>,
    /// Peer software string derived from CT_EMULE_VERSION (e.g. `eMule v0.60.0`).
    /// `None` for pure-eDonkey peers that send no eMule version tag.
    pub(super) client_software: Option<String>,
    pub(super) stock_software: StockUploadSoftware,
}

/// Per-connection HELLO evidence for the two reviewed OP_CHANGE_CLIENT_ID readers.
/// A software claim alone cannot establish that a particular transition is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientIdChangeReader {
    Stock072a,
    AMuleGit320,
}

impl ClientIdChangeReader {
    // WHY: the ordinary HELLO decoder tolerates duplicate and float-valued
    // version tags. Limit this optional control to the actual SendHelloTypePacket
    // layouts, including the optional Buddy pair, without changing that decoder.
    fn tag_name(tag: &DecodedHelloTag<'_>) -> Option<u8> {
        let name = tag.tag_name?;
        let expected = match name {
            CT_NAME => tag.base_type == TAGTYPE_STRING,
            CT_VERSION => {
                tag.base_type == TAGTYPE_UINT32 && tag.value == EDONKEY_VERSION.to_le_bytes()
            }
            CT_MOD_VERSION => tag.base_type == TAGTYPE_STRING && tag.value == b"aMule GIT",
            _ => tag.base_type == TAGTYPE_UINT32,
        };
        expected.then_some(name)
    }

    fn from_tags(version: Option<u32>, names: &[u8]) -> Option<Self> {
        let names = names.strip_prefix(&[CT_NAME, CT_VERSION, CT_EMULE_UDPPORTS])?;
        let names = names
            .strip_prefix(&[CT_EMULE_BUDDYIP, CT_EMULE_BUDDYUDP])
            .unwrap_or(names);
        match (version?, names) {
            (
                0x0001_2000,
                [
                    CT_EMULE_MISCOPTIONS1,
                    CT_EMULE_MISCOPTIONS2,
                    CT_EMULE_VERSION,
                ],
            ) => Some(Self::Stock072a),
            // Official aMule 946b85e advertises 3.2.0-dev with its Git marker.
            // No transport, callback or other capability bit implies support.
            (
                0x0306_0800,
                [
                    CT_EMULE_VERSION,
                    CT_EMULE_MISCOPTIONS1,
                    CT_EMULE_MISCOPTIONS2,
                    CT_EMULECOMPAT_OPTIONS,
                    CT_MOD_MISCOPTIONS,
                    CT_MOD_VERSION,
                ],
            ) => Some(Self::AMuleGit320),
            _ => None,
        }
    }
}

fn decode_hello_tag_u32(tag: &DecodedHelloTag<'_>) -> Option<u32> {
    match tag.base_type {
        TAGTYPE_UINT32 | TAGTYPE_FLOAT32 => Some(u32::from_le_bytes(tag.value.try_into().ok()?)),
        TAGTYPE_UINT16 => Some(u16::from_le_bytes(tag.value.try_into().ok()?).into()),
        TAGTYPE_UINT8 | TAGTYPE_BOOL => Some(u32::from(tag.value.first().copied()?)),
        _ => None,
    }
}

pub(super) fn decode_emule_info_profile(payload: &[u8]) -> Result<DecodedEmuleInfoProfile> {
    if payload.len() < 2 + 4 {
        anyhow::bail!("short eMule info payload {}", payload.len());
    }
    // eMule ProcessMuleInfoPacket: the leading byte is m_byEmuleVersion, with the
    // 0x2B -> 0x22 legacy normalisation; it is read before the protocol check.
    let emule_version = if payload[0] == 0x2B { 0x22 } else { payload[0] };
    if payload[1] != EMULE_PROTOCOL_VERSION {
        return Ok(DecodedEmuleInfoProfile {
            emule_version,
            ..DecodedEmuleInfoProfile::default()
        });
    }
    let mut cursor = &payload[2..];
    let tag_count = usize::try_from(u32::from_le_bytes(cursor[..4].try_into().unwrap()))
        .context("eMule info tag count overflow")?;
    cursor = &cursor[4..];

    let mut profile = DecodedEmuleInfoProfile {
        emule_version,
        supported_protocol: true,
        udp_version: (0x23..0x25).contains(&emule_version).then_some(1),
        source_exchange_version: (0x22..0x25).contains(&emule_version).then_some(1),
        accept_comment_version: (emule_version == 0x24).then_some(1),
        ..DecodedEmuleInfoProfile::default()
    };
    for _ in 0..tag_count {
        let tag = decode_hello_tag(cursor)?;
        if let Some(value) = decode_hello_tag_u32(&tag) {
            match tag.tag_name {
                Some(ET_COMPRESSION) => profile.data_compression_version = Some(value as u8),
                Some(ET_UDPVER) => profile.udp_version = Some(value as u8),
                Some(ET_UDPPORT) => profile.udp_port = Some(value as u16),
                Some(ET_SOURCEEXCHANGE) => profile.source_exchange_version = Some(value as u8),
                Some(ET_COMMENTS) => profile.accept_comment_version = Some(value as u8),
                Some(ET_EXTENDEDREQUEST) => profile.extended_requests_version = Some(value as u8),
                Some(ET_COMPATIBLECLIENT)
                    if matches!(
                        tag.base_type,
                        TAGTYPE_UINT8 | TAGTYPE_UINT16 | TAGTYPE_UINT32
                    ) =>
                {
                    profile.compatible_client = value as u8;
                }
                Some(ET_FEATURES) => {
                    profile.secure_ident = Some((value & 0x03) as u8);
                    profile.supports_preview = ((value >> 7) & 1) != 0;
                }
                _ => {}
            }
        }
        cursor = tag.remaining;
    }
    Ok(profile)
}

fn decode_hello_profile_from_type_payload(type_payload: &[u8]) -> Result<DecodedHelloProfile> {
    if type_payload.len() < 16 + 4 + 2 + 4 {
        anyhow::bail!("short eD2k hello identity payload");
    }
    let mut identity = DecodedHelloIdentity {
        user_hash: type_payload[..16]
            .try_into()
            .context("short eD2k hello user hash")?,
        client_id: u32::from_le_bytes([
            type_payload[16],
            type_payload[17],
            type_payload[18],
            type_payload[19],
        ]),
        tcp_port: u16::from_le_bytes([type_payload[20], type_payload[21]]),
        udp_port: 0,
        kad_port: 0,
        server_endpoint: None,
    };

    let mut cursor = &type_payload[22..];
    let tag_count = usize::try_from(u32::from_le_bytes(cursor[..4].try_into().unwrap()))
        .context("eD2k hello tag count overflow")?;
    cursor = &cursor[4..];

    let mut is_mule_hello = false;
    let mut kad_version = 0;
    let mut emule_version_tag = None;
    let mut client_software = None;
    let mut named = false;
    let mut hybrid_tag = false;
    let mut supports_ext_multipacket = false;
    let mut source_exchange_version = 0;
    let mut supports_source_exchange = false;
    let mut supports_source_exchange2 = false;
    let mut supports_file_identifiers = false;
    let mut supports_large_files = false;
    let mut supports_direct_udp_callback = false;
    let mut relays_callback_crypt = false;
    let mut connect_options = 0;
    let mut gpl_evildoer = false;
    let mut misc_options1 = MiscOptions1::default();
    let mut has_misc_options1 = false;
    let (mut buddy_ip, mut buddy_udp) = (None, None);
    // The larger writer has nine tags plus the optional Buddy pair.
    let mut reader_tags = [0; 11];
    for index in 0..tag_count {
        let tag = decode_hello_tag(cursor)?;
        if let Some(name) = reader_tags.get_mut(index)
            && cursor[0] & TAG_SHORT_NAME_MASK == 0
        {
            *name = ClientIdChangeReader::tag_name(&tag).unwrap_or_default();
        }
        named |= tag.tag_name == Some(CT_NAME)
            && matches!(tag.base_type, TAGTYPE_STRING | TAGTYPE_STR1..=TAGTYPE_STR22);
        hybrid_tag |= tag.hybrid_tag;
        if tag.tag_name == Some(CT_EMULE_VERSION)
            && let Some(version_tag) = decode_hello_tag_u32(&tag)
        {
            is_mule_hello = true;
            emule_version_tag = Some(version_tag);
            client_software = Some(super::client_software::client_software_from_emule_version(
                version_tag,
            ));
        }
        if tag.tag_name == Some(CT_MOD_VERSION) {
            let mod_version = Ed2kStringEncoding::Utf8.decode(tag.value);
            if super::hello_gpl::is_gpl_evildoer_mod_version(&mod_version) {
                gpl_evildoer = true;
            }
        }
        if tag.tag_name == Some(CT_EMULE_MISCOPTIONS2)
            && let Some(misc_options2) = decode_hello_tag_u32(&tag)
        {
            kad_version = (misc_options2 & 0x0F) as u8;
            supports_file_identifiers = ((misc_options2 >> 13) & 1) != 0;
            supports_direct_udp_callback = ((misc_options2 >> 12) & 1) != 0;
            supports_source_exchange2 = ((misc_options2 >> 10) & 1) != 0;
            connect_options = decode_misc_options2_connect_options(misc_options2);
            supports_ext_multipacket = ((misc_options2 >> 5) & 1) != 0;
            supports_large_files = ((misc_options2 >> 4) & 1) != 0;
        }
        if tag.tag_name == Some(CT_MOD_MISCOPTIONS)
            && let Some(bits) = decode_hello_tag_u32(&tag)
        {
            relays_callback_crypt = bits & MOD_MISCOPT_KADCALLBACK_CRYPT != 0;
        }
        if tag.tag_name == Some(CT_EMULE_MISCOPTIONS1)
            && let Some(misc_options1_value) = decode_hello_tag_u32(&tag)
        {
            misc_options1 = decode_misc_options1(misc_options1_value);
            has_misc_options1 = true;
            source_exchange_version = ((misc_options1_value >> 12) & 0x0F) as u8;
            supports_source_exchange = source_exchange_version != 0;
        }
        if tag.tag_name == Some(CT_EMULE_UDPPORTS)
            && let Some(udp_ports) = decode_hello_tag_u32(&tag)
        {
            identity.udp_port = udp_ports as u16;
            identity.kad_port = (udp_ports >> 16) as u16;
        }
        // CT_EMULE_BUDDYIP/CT_EMULE_BUDDYUDP: a LowID source's buddy endpoint.
        match tag.tag_name {
            Some(CT_EMULE_BUDDYIP) => buddy_ip = decode_hello_tag_u32(&tag),
            Some(CT_EMULE_BUDDYUDP) => buddy_udp = decode_hello_tag_u32(&tag),
            _ => {}
        }
        cursor = tag.remaining;
    }

    if cursor.len() < 6 {
        anyhow::bail!("short eD2k hello server endpoint trailer");
    }
    let server_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&cursor[..4]).unwrap());
    let server_port = u16::from_le_bytes(cursor[4..6].try_into().unwrap());
    if !server_ip.is_unspecified() && server_port != 0 {
        identity.server_endpoint = Some(SocketAddr::new(IpAddr::V4(server_ip), server_port));
    }

    let stock_software = StockUploadSoftware::from_hello(
        named,
        identity.user_hash,
        hybrid_tag,
        &cursor[6..],
        emule_version_tag,
    );
    // Keep the raw bytes for software detection above.
    if !has_usable_peer_user_hash(&identity.user_hash) {
        identity.user_hash = [0; 16];
    }
    Ok(DecodedHelloProfile {
        identity,
        kad_version,
        is_mule_hello,
        emule_version_tag,
        client_id_change_reader: reader_tags
            .get(..tag_count)
            .filter(|_| cursor.len() == 6 && identity.user_hash != [0; 16])
            .and_then(|names| ClientIdChangeReader::from_tags(emule_version_tag, names)),
        supports_aich: misc_options1.supports_aich(),
        supports_secure_ident: misc_options1.supports_secure_ident(),
        supports_multipacket: misc_options1.multipacket,
        supports_ext_multipacket,
        source_exchange_version,
        supports_source_exchange,
        supports_source_exchange2,
        supports_file_identifiers,
        supports_large_files,
        supports_direct_udp_callback,
        relays_callback_crypt,
        connect_options,
        gpl_evildoer,
        misc_options1,
        has_misc_options1,
        buddy: super::hello_buddy::DecodedHelloBuddy::from_tag_values(buddy_ip, buddy_udp),
        client_software,
        stock_software,
    })
}

pub(super) fn decode_hello_profile(payload: &[u8]) -> Result<DecodedHelloProfile> {
    if let Some(rest) = payload.strip_prefix(&[16]) {
        return decode_hello_profile_from_type_payload(rest);
    }
    // Legacy requests without the hash length still participate in HELLO.
    let mut profile = decode_hello_profile_from_type_payload(payload)?;
    profile.client_id_change_reader = None;
    Ok(profile)
}

pub(super) fn decode_hello_answer_profile(payload: &[u8]) -> Result<DecodedHelloProfile> {
    decode_hello_profile_from_type_payload(payload)
}

fn is_mule_hello_type_payload(payload: &[u8]) -> Result<bool> {
    Ok(decode_hello_profile_from_type_payload(payload)?.is_mule_hello)
}

pub(super) fn is_mule_hello(payload: &[u8]) -> Result<bool> {
    if payload.len() < 1 + 16 + 4 + 2 + 4 {
        anyhow::bail!("short eD2k OP_HELLO payload");
    }
    is_mule_hello_type_payload(&payload[1..])
}

pub(super) fn build_hello_responses(
    incoming_payload: &[u8],
    response_identity: &Ed2kHelloIdentity,
) -> Result<Vec<Vec<u8>>> {
    build_hello_responses_with_share_policy(incoming_payload, response_identity, false)
}

pub(super) fn build_hello_responses_with_share_policy(
    incoming_payload: &[u8],
    response_identity: &Ed2kHelloIdentity,
    no_view_shared_files: bool,
) -> Result<Vec<Vec<u8>>> {
    let is_mule_hello = is_mule_hello(incoming_payload)?;
    let mut replies = Vec::with_capacity(2);
    if !is_mule_hello {
        replies.push(encode_emule_info_request(response_identity.udp_port));
    }
    replies.push(encode_hello_answer_with_share_policy(
        response_identity,
        no_view_shared_files,
    ));
    Ok(replies)
}
