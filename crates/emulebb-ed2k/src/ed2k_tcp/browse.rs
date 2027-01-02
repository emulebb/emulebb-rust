//! Catalog serving and browse commands share one protocol across peer directions.
mod catalog;
pub(crate) mod requests;

use std::{net::SocketAddr, time::Duration};

use anyhow::Result;
use emulebb_settings::product::SharedFilesVisibility;
use sha2::{Digest, Sha256};
use tokio::time::{Instant, error::Elapsed, timeout_at};

use crate::{ed2k_string::Ed2kStringEncoding, ed2k_transfer::Ed2kTransferRuntime};

use super::peer_upload::{PeerInput, PeerUploadFacet, wait_for_peer_input};
use super::{
    Ed2kHelloIdentity, Ed2kPeerDispatcher, EmuleTcpPacket, OP_ASKSHAREDDIRS, OP_ASKSHAREDFILES,
    OP_ASKSHAREDFILESDIR,
    codec::{
        encode_empty_shared_files_answer, encode_shared_browse_denied_answer,
        shared_browse::{
            BrowseReplyTooLarge, PeerBrowseEncoding, encode_browse_dirs, encode_browse_files,
            split_browse_directory,
        },
    },
    hello::{DecodedEmuleInfoProfile, DecodedHelloProfile},
    identity::Ed2kPeerSecureIdentState,
};
use catalog::DirectoryFiles;
use requests::PeerBrowseSession;

const LEGACY_BROWSE_INFO_GRACE: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug)]
pub(super) struct BrowsePeer {
    pub(super) allows_browse: bool,
    pub(super) supports_dirs: bool,
    listen_port: u16,
    high_id: Option<std::net::Ipv4Addr>,
    pub(super) requires_obfuscation: bool,
    mldonkey: bool,
    expects_legacy_info: bool,
    encoding: PeerBrowseEncoding,
}

impl BrowsePeer {
    pub(super) fn from_hello(hello: &DecodedHelloProfile) -> Self {
        // Stock BaseClient separates the top software byte and ignores the
        // seven build bits. Compatible clients negotiate by version too.
        let emule_version = hello
            .emule_version_tag
            .map(|tag| tag & 0x00ff_ff80)
            .filter(|v| *v != 0);
        let compact_tags = emule_version.is_some_and(|version| version >= ((42 << 10) | (7 << 7)));
        let supports_dirs = hello.is_mule_hello || hello.stock_software.is_hybrid();
        let mldonkey = hello.stock_software.has_mldonkey_trailer();
        Self {
            allows_browse: !hello.misc_options1.no_view_shared_files,
            supports_dirs,
            listen_port: hello.identity.tcp_port,
            high_id: (!crate::ed2k_transfer::is_low_id_client_id(hello.identity.client_id))
                .then(|| std::net::Ipv4Addr::from(hello.identity.client_id.to_le_bytes())),
            requires_obfuscation: hello.connect_options & super::EMULE_CRYPT_REQUIRES != 0,
            mldonkey,
            expects_legacy_info: !supports_dirs
                && !mldonkey
                && hello.stock_software.has_emule_hash(),
            encoding: PeerBrowseEncoding {
                strings: Ed2kStringEncoding::from_unicode_support(
                    hello.misc_options1.unicode_support,
                ),
                compact_tags,
                integer_media_length: emule_version.is_some_and(|v| v >= ((42 << 10) | (4 << 7))),
                numeric_media_tags: hello.stock_software.is_amule(),
                emule_family: emule_version.is_some(),
                supports_large_files: hello.supports_large_files,
                local_endpoint: None,
            },
        }
    }

    pub(super) fn bind(
        self,
        runtime: &Ed2kTransferRuntime,
        user_hash: [u8; 16],
        remote: SocketAddr,
        session: &mut Option<PeerBrowseSession>,
    ) {
        if let Some(session) = session {
            self.update(session);
            return;
        }
        let endpoint = if self.listen_port == 0 {
            remote
        } else {
            SocketAddr::new(remote.ip(), self.listen_port)
        };
        *session = self.register(runtime, user_hash, endpoint);
        if let Some(session) = session {
            let direct = self.listen_port != 0
                && !self.requires_obfuscation
                && self
                    .high_id
                    .is_some_and(|ip| remote.ip() == std::net::IpAddr::V4(ip));
            session.observe_connected(direct);
        }
    }

    pub(super) fn register(
        self,
        runtime: &Ed2kTransferRuntime,
        user_hash: [u8; 16],
        endpoint: SocketAddr,
    ) -> Option<PeerBrowseSession> {
        runtime.peer_browse_registry().register(
            user_hash,
            endpoint,
            self.allows_browse,
            self.supports_dirs,
            self.encoding.strings,
        )
    }

    pub(super) fn update(self, session: &PeerBrowseSession) {
        session.update(
            self.allows_browse,
            self.supports_dirs,
            self.encoding.strings,
        );
    }
}

#[derive(Default)]
pub(super) struct BrowseConnection {
    pub(super) session: Option<PeerBrowseSession>,
    pub(super) serving: BrowseServing,
    pub(super) legacy_info_deadline: Option<Instant>,
    legacy_info_dirs: Option<bool>,
}

impl BrowseConnection {
    /// Preserve both a remote peer's directory listing and our own pending request.
    pub(super) fn detach_if_idle(&self) -> bool {
        self.serving
            .directories
            .as_ref()
            .is_none_or(|dirs| dirs.labels().is_empty())
            && self
                .session
                .as_ref()
                .is_none_or(PeerBrowseSession::detach_if_idle)
    }

    pub(super) fn negotiate_hello(&mut self, hello: &DecodedHelloProfile) -> BrowsePeer {
        self.apply_legacy_info(BrowsePeer::from_hello(hello))
    }

    pub(super) fn apply_legacy_info(&mut self, mut peer: BrowsePeer) -> BrowsePeer {
        if let Some(supports_dirs) = self.legacy_info_dirs {
            peer.supports_dirs |= supports_dirs && !peer.mldonkey;
        } else if peer.expects_legacy_info {
            // WHY: A browse may already be queued when HELLOANSWER arrives.
            // Give older eMule peers one bounded interval to follow it with INFO.
            self.legacy_info_deadline
                .get_or_insert_with(|| Instant::now() + LEGACY_BROWSE_INFO_GRACE);
        } else {
            self.legacy_info_deadline = None;
        }
        peer
    }

    pub(super) fn observe_emule_info(
        &mut self,
        info: &DecodedEmuleInfoProfile,
        peer: Option<&mut BrowsePeer>,
    ) {
        if !info.supported_protocol {
            return;
        }
        self.legacy_info_deadline = None;
        // The decoder has already normalized stock's special 0x2B version.
        self.legacy_info_dirs =
            Some(self.legacy_info_dirs == Some(true) || info.emule_version >= 0x28);
        if let Some(peer) = peer {
            *peer = self.apply_legacy_info(*peer);
            if let Some(session) = &self.session {
                peer.update(session);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct BrowseServing {
    directories: Option<catalog::BrowseDirectories>,
}

#[derive(Clone, Copy)]
pub(super) struct BrowseIdentity<'a> {
    pub(super) user_hash: Option<[u8; 16]>,
    pub(super) secure_ident: &'a Ed2kPeerSecureIdentState,
}

impl BrowseServing {
    pub(super) async fn reply(
        &mut self,
        runtime: &Ed2kTransferRuntime,
        opcode: u8,
        request: &[u8],
        peer: BrowsePeer,
        local: &Ed2kHelloIdentity,
        identity: BrowseIdentity<'_>,
    ) -> Result<Vec<u8>> {
        if !authorized(runtime, identity).await {
            self.directories = None;
            return Ok(denied(opcode));
        }
        let Some(_permit) = runtime.try_browse_catalog_read() else {
            return Ok(encode_shared_browse_denied_answer());
        };
        let mut encoding = peer.encoding;
        encoding.local_endpoint = Some((local.client_id, local.tcp_port));
        let encoded = match opcode {
            OP_ASKSHAREDFILES => match catalog::flat_files(runtime, encoding).await {
                Ok(files) => encode_browse_files(&files, None, encoding),
                Err(error) => Err(error),
            },
            OP_ASKSHAREDDIRS => {
                self.directories = None;
                match catalog::BrowseDirectories::build(runtime, encoding).await {
                    Ok(directories) => {
                        let encoded = encode_browse_dirs(directories.labels())?;
                        self.directories = Some(directories);
                        Ok(encoded)
                    }
                    Err(error) => Err(error),
                }
            }
            OP_ASKSHAREDFILESDIR => {
                let (raw_label, _) = split_browse_directory(request)?;
                let files = if let Some(directories) = &self.directories {
                    directories.files(runtime, raw_label, encoding).await?
                } else {
                    DirectoryFiles::Unknown
                };
                match files {
                    DirectoryFiles::Unknown => encode_browse_files(&[], Some(raw_label), encoding),
                    DirectoryFiles::Available(files) => {
                        encode_browse_files(&files, Some(raw_label), encoding)
                    }
                    DirectoryFiles::Invalidated => {
                        // WHY: An empty success can finalize and save a partial
                        // refresh. Stock denial ends the outstanding browse.
                        self.directories = None;
                        Ok(encode_shared_browse_denied_answer())
                    }
                }
            }
            _ => unreachable!("share browse handler only serves request opcodes"),
        };
        if !authorized(runtime, identity).await {
            self.directories = None;
            return Ok(denied(opcode));
        }
        match encoded {
            Err(error) if error.is::<BrowseReplyTooLarge>() => {
                Ok(encode_shared_browse_denied_answer())
            }
            result => result,
        }
    }
}

fn denied(opcode: u8) -> Vec<u8> {
    if opcode == OP_ASKSHAREDFILES {
        encode_empty_shared_files_answer()
    } else {
        encode_shared_browse_denied_answer()
    }
}

async fn authorized(runtime: &Ed2kTransferRuntime, identity: BrowseIdentity<'_>) -> bool {
    match runtime.shared_files_visibility() {
        SharedFilesVisibility::Everyone => true,
        SharedFilesVisibility::Off => false,
        SharedFilesVisibility::Friends => {
            let Some((hash, key)) = identity.secure_ident.verified_browse_key() else {
                return false;
            };
            if identity.user_hash != Some(hash) {
                return false;
            }
            runtime
                .authorizes_friend_browse(hash, Sha256::digest(key).into())
                .await
        }
    }
}

pub(super) enum PeerOrBrowse {
    Packet(std::result::Result<Result<Option<EmuleTcpPacket>>, Elapsed>),
    Command(super::peer_dispatcher::PeerCommand),
    LocalWork,
    Upload,
}

pub(super) async fn read_peer_or_browse(
    transport: &mut Ed2kPeerDispatcher,
    read_timeout: Duration,
    flow: &'static str,
    peer_addr: SocketAddr,
    upload: Option<&mut PeerUploadFacet>,
    local_work: impl Future<Output = ()>,
) -> PeerOrBrowse {
    let deadline = Instant::now() + read_timeout;
    let input = tokio::select! {
        biased;
        input = timeout_at(deadline, wait_for_peer_input(transport, upload)) => input,
        () = local_work => return PeerOrBrowse::LocalWork,
    };
    let read = match input {
        Ok(Ok(PeerInput::Upload)) => return PeerOrBrowse::Upload,
        Ok(Ok(PeerInput::Socket(Some(frame)))) => return PeerOrBrowse::Command(frame),
        Ok(Ok(PeerInput::Socket(None))) => {
            Ok(read_ready_packet(transport, deadline, flow, peer_addr).await)
        }
        Ok(Err(error)) => Ok(Err(error.into())),
        Err(elapsed) => Err(elapsed),
    };
    PeerOrBrowse::Packet(read)
}

/// Completing the header and body advances the stream cipher. An assembly
/// timeout closes the connection instead of polling the partially read frame.
pub(super) async fn read_ready_packet(
    transport: &mut Ed2kPeerDispatcher,
    deadline: Instant,
    flow: &'static str,
    peer_addr: SocketAddr,
) -> Result<Option<EmuleTcpPacket>> {
    timeout_at(
        deadline,
        transport.read_packet_diagnostic(flow, peer_addr, "session"),
    )
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_client_id_negotiate_independent_browse_fields() {
        use crate::ed2k_tcp::{
            CT_EMULE_VERSION, TAGTYPE_UINT32, hello::decode_hello_answer_profile,
        };
        let decode = |tag: u32| {
            let mut hello = vec![0x61; 16];
            hello.extend(0u32.to_le_bytes());
            hello.extend(4662u16.to_le_bytes());
            hello.extend(1u32.to_le_bytes());
            hello.extend([TAGTYPE_UINT32, 1, 0, CT_EMULE_VERSION]);
            hello.extend(tag.to_le_bytes());
            hello.extend([0; 6]);
            BrowsePeer::from_hello(&decode_hello_answer_profile(&hello).unwrap()).encoding
        };
        let v042 = 42 << 10;
        for (tag, family, integer, compact, numeric) in [
            (
                (3 << 24) | (2 << 17) | (3 << 10) | (1 << 7),
                true,
                true,
                true,
                true,
            ),
            (0x7f, false, false, false, false),
            (v042 | (3 << 7) | 0x7f, true, false, false, false),
            (v042 | (4 << 7), true, true, false, false),
            (v042 | (7 << 7), true, true, true, false),
        ] {
            let peer = decode(tag);
            assert_eq!(
                (
                    peer.emule_family,
                    peer.integer_media_length,
                    peer.compact_tags,
                    peer.numeric_media_tags
                ),
                (family, integer, compact, numeric),
                "CT_EMULE_VERSION {tag:#x}"
            );
        }
    }

    fn identity(hash: [u8; 16], session: &Ed2kPeerSecureIdentState) -> BrowseIdentity<'_> {
        BrowseIdentity {
            user_hash: Some(hash),
            secure_ident: session,
        }
    }

    #[tokio::test]
    async fn friends_visibility_needs_the_enrolled_signing_key_on_the_current_session() {
        let temp = tempfile::tempdir().unwrap();
        let store = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let runtime =
            Ed2kTransferRuntime::load_or_create_with_metadata(temp.path(), store.clone()).unwrap();
        let hash = [0x42; 16];
        let friend = emulebb_metadata::MetadataFriend {
            user_hash: hex::encode(hash),
            name: "Trusted peer".into(),
            last_address: None,
            last_port: 0,
            first_seen_s: 0,
            last_seen_s: None,
        };
        let mut session = Ed2kPeerSecureIdentState::default();
        assert!(authorized(&runtime, identity(hash, &session)).await);
        runtime.set_shared_files_visibility(SharedFilesVisibility::Friends);
        store.upsert_friend(&friend).unwrap();

        let public_key = vec![1, 2, 3];
        session.peer_public_key = Some(public_key.clone());
        session.pinned_public_key = Some(public_key.clone());
        session.peer_ident_verified = true;
        session.verified_user_hash = Some(hash);
        assert!(
            !authorized(&runtime, identity(hash, &session)).await,
            "TOFU is insufficient"
        );
        store
            .upsert_friend_with_browse_key(&friend, Some(Sha256::digest(&public_key).into()))
            .unwrap();
        assert!(authorized(&runtime, identity(hash, &session)).await);
        assert!(!authorized(&runtime, identity([0x43; 16], &session)).await);

        session.peer_ident_verified = false;
        assert!(!authorized(&runtime, identity(hash, &session)).await);
        session.peer_ident_verified = true;
        runtime.set_shared_files_visibility(SharedFilesVisibility::Off);
        assert!(!authorized(&runtime, identity(hash, &session)).await);
        runtime.set_shared_files_visibility(SharedFilesVisibility::Friends);
        store.delete_friend(&friend.user_hash).unwrap();
        store.upsert_friend(&friend).unwrap();
        assert!(
            !authorized(&runtime, identity(hash, &session)).await,
            "removal revokes the enrolled key"
        );
    }
}
