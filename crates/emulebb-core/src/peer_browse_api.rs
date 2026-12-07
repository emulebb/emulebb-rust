use super::*;

use emulebb_ed2k::ed2k_tcp::PeerBrowseStart;
use emulebb_metadata::{KnownPeer, SavedPeerFile};
use serde::Serialize;

pub const PEER_BROWSE_MAX_OFFSET: usize = 100_000;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownPeerView {
    pub id: String,
    pub user_hash: String,
    pub endpoint: String,
    pub friend_name: Option<String>,
    pub connected: bool,
    pub browse_available: bool,
    pub last_seen_at: i64,
    pub last_attempt_at: Option<i64>,
    pub last_attempt_status: Option<&'static str>,
    pub last_successful_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedBrowseFile {
    pub directory: Option<String>,
    pub file_hash: String,
    pub display_name: String,
    pub size_bytes: u64,
}

impl From<SavedPeerFile> for SavedBrowseFile {
    fn from(file: SavedPeerFile) -> Self {
        Self {
            directory: file.directory,
            file_hash: hex::encode(file.file_hash),
            display_name: file.display_name,
            size_bytes: file.size_bytes,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedBrowsePage {
    pub saved_at: i64,
    pub total: usize,
    pub offset: usize,
    pub files: Vec<SavedBrowseFile>,
}

impl EmulebbCore {
    pub async fn known_peers(
        &self,
        before_id: Option<i64>,
        limit: usize,
        hash: Option<[u8; 16]>,
    ) -> Result<Vec<KnownPeerView>> {
        ensure!((1..=201).contains(&limit), "invalid known peer page size");
        let metadata = self.metadata_store.clone();
        let records = tokio::task::spawn_blocking(move || {
            metadata.list_known_peers(
                time::OffsetDateTime::now_utc().unix_timestamp(),
                before_id,
                limit,
                hash,
            )
        })
        .await??;
        let state = self.state.lock().await;
        let registry = self.ed2k_transfers.peer_browse_registry();
        Ok(records
            .into_iter()
            .map(|peer| {
                let endpoint = peer.endpoint.into();
                let connected = registry.has_peer_session(peer.user_hash, endpoint);
                let (allows, pending) = registry.peer_state(Some(peer.user_hash), endpoint);
                let banned = self
                    .ed2k_transfers
                    .is_client_banned(Some(*peer.endpoint.ip()), Some(&peer.user_hash));
                let user_hash = hex::encode(peer.user_hash);
                KnownPeerView {
                    id: peer.id.to_string(),
                    friend_name: state
                        .friends
                        .get(&user_hash)
                        .map(|friend| friend.name.clone()),
                    user_hash,
                    endpoint: peer.endpoint.to_string(),
                    connected,
                    browse_available: !banned
                        && (allows || pending || (!connected && peer.direct_route)),
                    last_seen_at: peer.last_seen_at_s,
                    last_attempt_at: peer.last_browse_at_s,
                    last_attempt_status: peer.browse_status.map(|status| match status {
                        PeerBrowseStatus::Pending if !pending => {
                            PeerBrowseStatus::Disconnected.as_str()
                        }
                        status => status.as_str(),
                    }),
                    last_successful_at: peer.saved_at_s,
                }
            })
            .collect())
    }

    async fn read_known_peer(&self, id: i64) -> Result<Option<KnownPeer>> {
        let metadata = self.metadata_store.clone();
        tokio::task::spawn_blocking(move || {
            metadata.known_peer(id, time::OffsetDateTime::now_utc().unix_timestamp())
        })
        .await?
    }

    pub async fn browse_known_peer(&self, id: i64) -> Result<Option<PeerBrowseStart>> {
        let Some(peer) = self.read_known_peer(id).await? else {
            return Ok(None);
        };
        self.start_peer_browse(peer.endpoint, Some(peer.user_hash), None, peer.direct_route)
            .await
            .map(Some)
    }

    pub async fn known_peer_browse_page(
        &self,
        id: i64,
        search_id: u64,
        query: PeerBrowseQuery,
    ) -> Result<Option<PeerBrowsePage>> {
        let Some(peer) = self.read_known_peer(id).await? else {
            return Ok(None);
        };
        let registry = self.ed2k_transfers.peer_browse_registry().clone();
        Ok(tokio::task::spawn_blocking(move || {
            registry.filtered_page_for_peer(
                Some(peer.user_hash),
                peer.endpoint.into(),
                search_id,
                &query,
            )
        })
        .await?)
    }

    pub async fn saved_peer_browse_page(
        &self,
        id: i64,
        query: PeerBrowseQuery,
    ) -> Result<Option<SavedBrowsePage>> {
        let PeerBrowseQuery {
            offset,
            limit,
            filter,
            directory,
        } = query;
        ensure!(
            (1..=200).contains(&limit)
                && offset <= PEER_BROWSE_MAX_OFFSET
                && filter.len() <= 256
                && directory.as_ref().is_none_or(|value| value.len() <= 4096),
            "invalid saved browse query"
        );
        let metadata = self.metadata_store.clone();
        tokio::task::spawn_blocking(move || {
            if metadata
                .known_peer(id, time::OffsetDateTime::now_utc().unix_timestamp())?
                .is_none()
            {
                return Ok(None);
            }
            Ok(metadata
                .saved_peer_browse(id, &filter, directory.as_deref(), offset, limit)?
                .map(|page| SavedBrowsePage {
                    saved_at: page.saved_at_s,
                    total: page.total,
                    offset: offset.min(page.total),
                    files: page.files.into_iter().map(Into::into).collect(),
                }))
        })
        .await?
    }
}
