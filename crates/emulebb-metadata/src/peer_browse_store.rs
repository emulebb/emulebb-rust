use std::net::SocketAddrV4;

use anyhow::{Result, ensure};
use rusqlite::{
    OptionalExtension, Row, params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};

use crate::{MetadataStore, text::normalize_search_text};

const KNOWN_PEER_LIMIT: i64 = 10_000;
const KNOWN_PEER_AGE_S: i64 = 30 * 86_400;
const SNAPSHOT_BYTES: i64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerBrowseStatus {
    Pending,
    Complete,
    Denied,
    Timeout,
    Disconnected,
    Malformed,
    Limit,
}

impl PeerBrowseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Complete => "complete",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
            Self::Disconnected => "disconnected",
            Self::Malformed => "malformed",
            Self::Limit => "limit",
        }
    }
}

impl FromSql for PeerBrowseStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = value.as_str()?;
        [
            Self::Pending,
            Self::Complete,
            Self::Denied,
            Self::Timeout,
            Self::Disconnected,
            Self::Malformed,
            Self::Limit,
        ]
        .into_iter()
        .find(|status| status.as_str() == text)
        .ok_or_else(|| FromSqlError::Other(format!("unknown peer browse status: {text}").into()))
    }
}

#[derive(Clone, Debug)]
pub struct KnownPeer {
    pub id: i64,
    pub user_hash: [u8; 16],
    pub endpoint: SocketAddrV4,
    pub direct_route: bool,
    pub last_seen_at_s: i64,
    pub last_browse_at_s: Option<i64>,
    pub browse_status: Option<PeerBrowseStatus>,
    pub saved_at_s: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
pub struct PeerBrowseAttempt {
    pub peer_id: i64,
    pub generation: i64,
}

#[derive(Clone, Debug)]
pub struct SavedPeerFile {
    pub directory: Option<String>,
    pub file_hash: [u8; 16],
    pub display_name: String,
    pub size_bytes: u64,
}

pub struct SavedPeerBrowse {
    pub saved_at_s: i64,
    pub total: usize,
    pub files: Vec<SavedPeerFile>,
}

const PEER_COLUMNS: &str = "p.id, p.user_hash, p.endpoint, p.direct_route, p.last_seen_at_s,
    p.last_browse_at_s, p.browse_status, s.saved_at_s";

fn read_peer(row: &Row<'_>) -> rusqlite::Result<KnownPeer> {
    let endpoint: String = row.get(2)?;
    Ok(KnownPeer {
        id: row.get(0)?,
        user_hash: row.get(1)?,
        endpoint: endpoint.parse().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        direct_route: row.get(3)?,
        last_seen_at_s: row.get(4)?,
        last_browse_at_s: row.get(5)?,
        browse_status: row.get(6)?,
        saved_at_s: row.get(7)?,
    })
}

impl MetadataStore {
    pub fn observe_browse_peer(
        &self,
        hash: [u8; 16],
        endpoint: SocketAddrV4,
        direct_route: bool,
        now: i64,
    ) -> Result<i64> {
        let mut connection = self.connection()?;
        let tx = connection.transaction()?;
        let id = tx.query_row(
            "INSERT INTO known_peers(user_hash, endpoint, direct_route, last_seen_at_s)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_hash, endpoint) DO UPDATE SET
                 direct_route = CASE
                     WHEN excluded.last_seen_at_s >= known_peers.last_seen_at_s
                     THEN excluded.direct_route ELSE known_peers.direct_route END,
                 last_seen_at_s = max(known_peers.last_seen_at_s, excluded.last_seen_at_s)
             RETURNING id",
            params![hash, endpoint.to_string(), direct_route, now],
            |row| row.get(0),
        )?;
        tx.execute(
            "DELETE FROM known_peers WHERE id IN (
                 SELECT p.id FROM known_peers p WHERE p.last_seen_at_s < ?1
                 AND NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL))",
            [now.saturating_sub(KNOWN_PEER_AGE_S)],
        )?;
        tx.execute(
            "DELETE FROM known_peers WHERE id IN (
                 SELECT p.id FROM known_peers p
                 WHERE NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL)
                 ORDER BY p.last_seen_at_s DESC, p.id DESC LIMIT -1 OFFSET ?1)",
            [KNOWN_PEER_LIMIT],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn list_known_peers(
        &self,
        now: i64,
        before_id: Option<i64>,
        limit: usize,
        hash: Option<[u8; 16]>,
    ) -> Result<Vec<KnownPeer>> {
        let connection = self.connection()?;
        let filter = if hash.is_some() {
            "p.user_hash=?3"
        } else {
            "?3 IS NULL"
        };
        let upper_id = before_id.map_or(i64::MAX, |id| id.saturating_sub(1));
        let mut query = connection.prepare(&format!(
            "SELECT {PEER_COLUMNS} FROM known_peers p LEFT JOIN peer_browse_snapshots s ON s.peer_id=p.id
             WHERE {filter} AND p.id <= ?4 AND (p.last_seen_at_s >= ?1 OR EXISTS (
                 SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL))
             ORDER BY p.id DESC LIMIT ?2"
        ))?;
        Ok(query
            .query_map(
                params![
                    now.saturating_sub(KNOWN_PEER_AGE_S),
                    i64::try_from(limit)?,
                    hash,
                    upper_id,
                ],
                read_peer,
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn known_peer(&self, id: i64, now: i64) -> Result<Option<KnownPeer>> {
        Ok(self.connection()?.query_row(
            &format!("SELECT {PEER_COLUMNS} FROM known_peers p LEFT JOIN peer_browse_snapshots s ON s.peer_id=p.id
             WHERE p.id=?1 AND (p.last_seen_at_s >= ?2 OR EXISTS (
                 SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL))"),
            params![id, now.saturating_sub(KNOWN_PEER_AGE_S)], read_peer,
        ).optional()?)
    }

    pub fn begin_peer_browse(
        &self,
        hash: [u8; 16],
        endpoint: SocketAddrV4,
        now: i64,
        automatic_interval_s: Option<i64>,
    ) -> Result<Option<PeerBrowseAttempt>> {
        let earliest = automatic_interval_s.map(|interval| now.saturating_sub(interval));
        Ok(self
            .connection()?
            .query_row(
                "UPDATE known_peers SET last_browse_at_s=?3, browse_status=?5,
                    browse_generation=browse_generation+1
             WHERE user_hash=?1 AND endpoint=?2 AND
                (?4 IS NULL OR NOT EXISTS (
                    SELECT 1 FROM known_peers other
                    WHERE other.user_hash=?1 AND other.last_browse_at_s > ?4))
             RETURNING id, browse_generation",
                params![
                    hash,
                    endpoint.to_string(),
                    now,
                    earliest,
                    PeerBrowseStatus::Pending.as_str()
                ],
                |row| {
                    Ok(PeerBrowseAttempt {
                        peer_id: row.get(0)?,
                        generation: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn finish_peer_browse(
        &self,
        attempt: PeerBrowseAttempt,
        status: PeerBrowseStatus,
        now: i64,
        files: Option<Vec<SavedPeerFile>>,
    ) -> Result<()> {
        let mut connection = self.connection()?;
        let tx = connection.transaction()?;
        tx.execute(
            "UPDATE known_peers SET browse_status=?3 WHERE id=?1 AND browse_generation=?2",
            params![attempt.peer_id, attempt.generation, status.as_str()],
        )?;
        if let Some(files) = files {
            // A newer attempt may already be running. Preserve this success
            // unless the peer was removed or a newer success was saved.
            let retain = tx.query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM known_peers p
                    LEFT JOIN peer_browse_snapshots s ON s.peer_id=p.id
                    WHERE p.id=?1 AND
                        (s.attempt_generation IS NULL OR s.attempt_generation<?2))",
                params![attempt.peer_id, attempt.generation],
                |row| row.get::<_, bool>(0),
            )?;
            if !retain {
                tx.commit()?;
                return Ok(());
            }
            ensure!(
                status == PeerBrowseStatus::Complete && files.len() <= 100_000,
                "invalid browse snapshot"
            );
            let files: Vec<_> = files
                .into_iter()
                .map(|file| {
                    let text = normalize_search_text(&format!(
                        "{} {}",
                        file.display_name,
                        file.directory.as_deref().unwrap_or("")
                    ));
                    (file, text)
                })
                .collect();
            let charge = files
                .iter()
                .map(|(file, text)| {
                    (64 + file.display_name.len()
                        + file.directory.as_ref().map_or(0, String::len)
                        + text.len()) as i64
                })
                .sum::<i64>();
            ensure!(
                charge <= SNAPSHOT_BYTES,
                "browse snapshot exceeds cache budget"
            );
            tx.execute(
                "DELETE FROM peer_browse_snapshots WHERE peer_id=?1",
                [attempt.peer_id],
            )?;
            tx.execute(
                "INSERT INTO peer_browse_snapshots
                    (peer_id, attempt_generation, saved_at_s, logical_bytes)
                 VALUES (?1, ?2, ?3, ?4)",
                params![attempt.peer_id, attempt.generation, now, charge],
            )?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO peer_browse_snapshot_files
                     (peer_id, ordinal, directory, file_hash, display_name, size_bytes, search_text)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for (ordinal, (file, text)) in files.into_iter().enumerate() {
                    insert.execute(params![
                        attempt.peer_id,
                        i64::try_from(ordinal)?,
                        file.directory,
                        file.file_hash,
                        file.display_name,
                        i64::try_from(file.size_bytes)?,
                        text
                    ])?;
                }
            }
            tx.execute(
                "DELETE FROM peer_browse_snapshots WHERE peer_id IN (
                    SELECT peer_id FROM (
                        SELECT peer_id, sum(logical_bytes) OVER (
                            ORDER BY saved_at_s DESC, peer_id DESC
                            ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                        ) AS retained FROM peer_browse_snapshots
                    ) WHERE retained > ?1)",
                [SNAPSHOT_BYTES],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn saved_peer_browse(
        &self,
        id: i64,
        filter: &str,
        directory: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Option<SavedPeerBrowse>> {
        let mut connection = self.connection()?;
        let tx = connection.transaction()?;
        let Some(saved_at_s) = tx
            .query_row(
                "SELECT saved_at_s FROM peer_browse_snapshots WHERE peer_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let filter = normalize_search_text(filter);
        let predicate = "peer_id=?1 AND instr(search_text, ?2)>0 AND (?3 IS NULL OR directory=?3)";
        let total: i64 = tx.query_row(
            &format!("SELECT count(*) FROM peer_browse_snapshot_files WHERE {predicate}"),
            params![id, filter, directory],
            |row| row.get(0),
        )?;
        let mut query = tx.prepare(&format!(
            "SELECT directory, file_hash, display_name, size_bytes FROM peer_browse_snapshot_files
             WHERE {predicate} ORDER BY ordinal LIMIT ?4 OFFSET ?5",
        ))?;
        let files = query
            .query_map(
                params![
                    id,
                    filter,
                    directory,
                    i64::try_from(limit)?,
                    i64::try_from(offset)?
                ],
                |row| {
                    Ok(SavedPeerFile {
                        directory: row.get(0)?,
                        file_hash: row.get(1)?,
                        display_name: row.get(2)?,
                        size_bytes: row.get::<_, i64>(3)? as u64,
                    })
                },
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(SavedPeerBrowse {
            saved_at_s,
            total: usize::try_from(total)?,
            files,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_boundary_survives_recency_changes_insertions_and_anchor_deletion() {
        let store = MetadataStore::in_memory().unwrap();
        let endpoint = |port| SocketAddrV4::new("192.0.2.1".parse().unwrap(), port);
        let hash = [1; 16];
        let oldest = store
            .observe_browse_peer(hash, endpoint(4661), true, 100)
            .unwrap();
        let anchor = store
            .observe_browse_peer(hash, endpoint(4662), true, 101)
            .unwrap();
        let other = store
            .observe_browse_peer([2; 16], endpoint(4663), true, 102)
            .unwrap();
        let page = |before, filter| {
            store
                .list_known_peers(104, before, 3, filter)
                .unwrap()
                .into_iter()
                .map(|peer| peer.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(page(None, Some(hash)), [anchor, oldest]);
        store
            .observe_browse_peer(hash, endpoint(4661), true, 103)
            .unwrap();
        let newest = store
            .observe_browse_peer(hash, endpoint(4664), true, 104)
            .unwrap();
        assert_eq!(page(None, None), [newest, other, anchor]);
        store
            .connection()
            .unwrap()
            .execute("DELETE FROM known_peers WHERE id=?1", [anchor])
            .unwrap();
        assert_eq!(page(Some(anchor), Some(hash)), [oldest]);
        assert_eq!(page(Some(anchor), None), [oldest]);
    }

    #[test]
    fn older_peer_observation_preserves_the_route_of_the_newest_observation() {
        let store = MetadataStore::in_memory().unwrap();
        let hash = [1; 16];
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let id = store
            .observe_browse_peer(hash, endpoint, true, 100)
            .unwrap();
        assert_eq!(
            store
                .observe_browse_peer(hash, endpoint, false, 99)
                .unwrap(),
            id
        );
        let peer = store.known_peer(id, 100).unwrap().unwrap();
        assert!(peer.direct_route);
        assert_eq!(peer.last_seen_at_s, 100);

        assert_eq!(
            store
                .observe_browse_peer(hash, endpoint, false, 101)
                .unwrap(),
            id
        );
        let peer = store.known_peer(id, 101).unwrap().unwrap();
        assert!(!peer.direct_route);
        assert_eq!(peer.last_seen_at_s, 101);
    }

    #[test]
    fn browse_attempt_and_snapshot_generations_progress_independently() {
        let directory = tempfile::tempdir().unwrap();
        let store = MetadataStore::open(directory.path().join("metadata.db")).unwrap();
        let hash = [1; 16];
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let now = 1_000_000;
        let peer = store
            .observe_browse_peer(hash, endpoint, true, now)
            .unwrap();
        let begin = |at| {
            store
                .begin_peer_browse(hash, endpoint, at, None)
                .unwrap()
                .unwrap()
        };
        let first = begin(now);
        let second = begin(now + 1);
        let file = |name: &str| SavedPeerFile {
            directory: None,
            file_hash: [2; 16],
            display_name: name.into(),
            size_bytes: 10,
        };
        store
            .finish_peer_browse(
                first,
                PeerBrowseStatus::Complete,
                now + 2,
                Some(vec![file("first.bin")]),
            )
            .unwrap();
        let pending = store.known_peer(peer, now + 2).unwrap().unwrap();
        assert_eq!(pending.browse_status, Some(PeerBrowseStatus::Pending));
        assert_eq!(pending.saved_at_s, Some(now + 2));
        store
            .finish_peer_browse(second, PeerBrowseStatus::Timeout, now + 3, None)
            .unwrap();
        let saved = || {
            store
                .saved_peer_browse(peer, "", None, 0, 10)
                .unwrap()
                .unwrap()
        };
        assert_eq!(saved().files[0].display_name, "first.bin");

        let third = begin(now + 4);
        let fourth = begin(now + 5);
        store
            .finish_peer_browse(
                fourth,
                PeerBrowseStatus::Complete,
                now + 6,
                Some(vec![file("latest.bin")]),
            )
            .unwrap();
        store
            .finish_peer_browse(
                third,
                PeerBrowseStatus::Complete,
                now + 7,
                Some(vec![file("stale.bin")]),
            )
            .unwrap();
        assert_eq!(saved().files[0].display_name, "latest.bin");
    }

    #[test]
    fn saved_peer_browse_survives_restart_and_failed_refresh() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("metadata.db");
        let store = MetadataStore::open(&database).unwrap();
        let hash = [1; 16];
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let now = 1_000_000;
        let interval = 7 * 86_400;
        let id = store
            .observe_browse_peer(hash, endpoint, true, now)
            .unwrap();
        let attempt = store
            .begin_peer_browse(hash, endpoint, now, Some(interval))
            .unwrap()
            .unwrap();
        let file = SavedPeerFile {
            directory: Some("Library".into()),
            file_hash: [2; 16],
            display_name: "Sample Title.bin".into(),
            size_bytes: 10,
        };
        store
            .finish_peer_browse(attempt, PeerBrowseStatus::Complete, now, Some(vec![file]))
            .unwrap();
        drop(store);

        let store = MetadataStore::open(&database).unwrap();
        assert!(
            store
                .begin_peer_browse(hash, endpoint, now + 1, Some(interval))
                .unwrap()
                .is_none()
        );
        let new_route = "192.0.2.2:4662".parse().unwrap();
        store
            .observe_browse_peer(hash, new_route, true, now + 1)
            .unwrap();
        assert!(
            store
                .begin_peer_browse(hash, new_route, now + 1, Some(interval))
                .unwrap()
                .is_none()
        );
        let retry = store
            .begin_peer_browse(hash, endpoint, now + 1, None)
            .unwrap()
            .unwrap();
        store
            .finish_peer_browse(retry, PeerBrowseStatus::Timeout, now + 2, None)
            .unwrap();
        let peer = store.known_peer(id, now + 2).unwrap().unwrap();
        assert_eq!(peer.browse_status, Some(PeerBrowseStatus::Timeout));
        assert_eq!(peer.saved_at_s, Some(now));
        let page = store
            .saved_peer_browse(id, "SAMPLE", Some("Library"), 0, 20)
            .unwrap()
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.files[0].file_hash, [2; 16]);
        assert!(
            store
                .known_peer(id, now + KNOWN_PEER_AGE_S + 1)
                .unwrap()
                .is_none()
        );
    }
}
