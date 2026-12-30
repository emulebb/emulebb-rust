use std::net::SocketAddrV4;

use anyhow::{Result, ensure};
use rusqlite::{
    OptionalExtension, Row, params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};

use crate::{
    MetadataStore,
    text::{normalize_bounded_search_text, normalize_search_text},
};

mod metadata;
pub use metadata::PeerBrowseMetadata;

#[cfg(test)]
mod page_cost;

const KNOWN_PEER_LIMIT: i64 = 10_000;
const KNOWN_PEER_AGE_S: i64 = 30 * 86_400;

const EXPIRE_PEERS: &str = "DELETE FROM known_peers WHERE id IN (
                 SELECT p.id FROM known_peers p WHERE p.last_seen_at_s < ?1
                 AND NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL))";

const TRIM_PEERS: &str = "DELETE FROM known_peers WHERE id IN (
    SELECT p.id FROM known_peers p
    WHERE NOT EXISTS (SELECT 1 FROM friends f WHERE f.user_hash=p.user_hash AND f.deleted_at_s IS NULL)
    ORDER BY p.last_seen_at_s, p.id
    LIMIT (SELECT CASE WHEN n <= ?1 THEN 0 ELSE max(0, n - ?1 - (
        SELECT count(*) FROM friends f CROSS JOIN known_peers p
        WHERE f.deleted_at_s IS NULL AND p.user_hash=f.user_hash
    )) END FROM (SELECT count(*) AS n FROM known_peers)))";

/// Apply both limits in the transaction that changed the eligible population.
/// Count physical rows first, without a full offset walk. Only an overfull
/// table needs the count of exempt endpoints, including multiple per friend.
pub(crate) fn prune_known_peers(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<()> {
    tx.prepare_cached(EXPIRE_PEERS)?
        .execute([now.saturating_sub(KNOWN_PEER_AGE_S)])?;
    tx.prepare_cached(TRIM_PEERS)?.execute([KNOWN_PEER_LIMIT])?;
    Ok(())
}

const SNAPSHOT_BYTES: i64 = 256 * 1024 * 1024;
const SNAPSHOT_MAX_FILES: usize = 100_000;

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
    pub metadata: Option<Box<PeerBrowseMetadata>>,
}

pub struct PeerBrowseSnapshotRow<'a> {
    pub directory: Option<&'a str>,
    pub file_hash: [u8; 16],
    pub display_name: &'a str,
    pub size_bytes: u64,
    pub metadata: Option<&'a PeerBrowseMetadata>,
}

struct PreparedPeerBrowseRow<'a> {
    directory: Option<&'a str>,
    file_hash: [u8; 16],
    display_name: &'a str,
    size_bytes: i64,
    search_text: Box<str>,
    metadata: Option<&'a PeerBrowseMetadata>,
}

/// Rows borrow the immutable browse results through the database write.
pub struct PeerBrowseSnapshot<'a> {
    rows: Vec<PreparedPeerBrowseRow<'a>>,
    charge: i64,
}

impl<'a> PeerBrowseSnapshot<'a> {
    pub fn prepare(rows: impl IntoIterator<Item = PeerBrowseSnapshotRow<'a>>) -> Option<Self> {
        Self::prepare_with_budget(rows, SNAPSHOT_BYTES as usize)
    }

    fn prepare_with_budget(
        rows: impl IntoIterator<Item = PeerBrowseSnapshotRow<'a>>,
        budget: usize,
    ) -> Option<Self> {
        let mut prepared = Vec::new();
        let mut remaining = budget;
        for row in rows {
            if prepared.len() == SNAPSHOT_MAX_FILES {
                return None;
            }
            let size_bytes = i64::try_from(row.size_bytes).ok()?;
            let directory = row.directory.unwrap_or_default();
            remaining = remaining.checked_sub(64)?;
            remaining = remaining.checked_sub(row.display_name.len())?;
            remaining = remaining.checked_sub(directory.len())?;
            let metadata = row.metadata.filter(|value| !value.is_empty());
            if let Some(value) = metadata {
                remaining = remaining.checked_sub(value.snapshot_bytes()?)?;
            }
            let search_text = normalize_bounded_search_text(
                row.display_name
                    .chars()
                    .chain(std::iter::once(' '))
                    .chain(directory.chars()),
                remaining,
            )?;
            remaining -= search_text.len();
            prepared.push(PreparedPeerBrowseRow {
                directory: row.directory,
                file_hash: row.file_hash,
                display_name: row.display_name,
                size_bytes,
                search_text: search_text.into_boxed_str(),
                metadata,
            });
        }
        Some(Self {
            rows: prepared,
            charge: i64::try_from(budget - remaining).ok()?,
        })
    }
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
        ensure!(
            crate::has_usable_peer_user_hash(&hash),
            "known peers require a usable user hash"
        );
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
        prune_known_peers(&tx, now)?;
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
        snapshot: Option<PeerBrowseSnapshot<'_>>,
    ) -> Result<()> {
        ensure!(
            snapshot.is_none() || status == PeerBrowseStatus::Complete,
            "invalid browse snapshot"
        );
        let mut connection = self.connection()?;
        let tx = connection.transaction()?;
        tx.execute(
            "UPDATE known_peers SET browse_status=?3 WHERE id=?1 AND browse_generation=?2",
            params![attempt.peer_id, attempt.generation, status.as_str()],
        )?;
        if let Some(snapshot) = snapshot {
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
            tx.execute(
                "DELETE FROM peer_browse_snapshots WHERE peer_id=?1",
                [attempt.peer_id],
            )?;
            tx.execute(
                "INSERT INTO peer_browse_snapshots
                    (peer_id, attempt_generation, saved_at_s, logical_bytes)
                 VALUES (?1, ?2, ?3, ?4)",
                params![attempt.peer_id, attempt.generation, now, snapshot.charge],
            )?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO peer_browse_snapshot_files
                     (peer_id, ordinal, directory, file_hash, display_name, size_bytes, search_text)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                let mut insert_metadata = tx.prepare(
                    "INSERT INTO peer_browse_snapshot_metadata
                     (peer_id, ordinal, rating, artist, album, title, codec, length_seconds, bitrate_kbps)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                for (ordinal, file) in snapshot.rows.into_iter().enumerate() {
                    let ordinal = i64::try_from(ordinal)?;
                    insert.execute(params![
                        attempt.peer_id,
                        ordinal,
                        file.directory,
                        file.file_hash,
                        file.display_name,
                        file.size_bytes,
                        file.search_text.as_ref()
                    ])?;
                    if let Some(value) = file.metadata {
                        insert_metadata.execute(params![
                            attempt.peer_id,
                            ordinal,
                            value.rating,
                            value.artist,
                            value.album,
                            value.title,
                            value.codec,
                            value.length_seconds,
                            value.bitrate_kbps,
                        ])?;
                    }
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
        // WHY: page the original name/directory filter first so skipped files
        // never require a metadata lookup or influence the number of results.
        let mut query = tx.prepare(&format!(
            "SELECT f.directory, f.file_hash, f.display_name, f.size_bytes,
                    m.rating, m.artist, m.album, m.title, m.codec, m.length_seconds, m.bitrate_kbps
             FROM (
                 SELECT peer_id, ordinal, directory, file_hash, display_name, size_bytes
                 FROM peer_browse_snapshot_files
                 WHERE {predicate} ORDER BY ordinal LIMIT ?4 OFFSET ?5
             ) AS f
             LEFT JOIN peer_browse_snapshot_metadata m
               ON m.peer_id=f.peer_id AND m.ordinal=f.ordinal
             ORDER BY f.ordinal",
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
                        size_bytes: crate::sql_value::unsigned(row, 3)?,
                        metadata: PeerBrowseMetadata::from_row(row, 4)?,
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
mod retention_control;

#[cfg(test)]
mod metadata_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_a_friend_enforces_age_and_endpoint_caps_atomically() {
        let store = MetadataStore::in_memory().unwrap();
        let now = crate::store::unix_s();
        let friend = [2_u8; 16];
        let name = hex::encode(friend);
        let count = || {
            store
                .connection()
                .unwrap()
                .query_row("SELECT count(*) FROM known_peers", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        {
            let conn = store.connection().unwrap();
            conn.execute(
                "INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES(?1,'A',?2)",
                params![friend, now],
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE ports(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ports WHERE n < ?1)
                 INSERT INTO known_peers(user_hash,endpoint,direct_route,last_seen_at_s)
                 SELECT ?2, '192.0.2.1:' || n, 1, ?3 FROM ports",
                params![KNOWN_PEER_LIMIT, [1_u8;16], now],
            ).unwrap();
        }
        for (port, at) in [(4662, 1), (4663, now), (4664, now)] {
            store
                .observe_browse_peer(
                    friend,
                    SocketAddrV4::new("192.0.2.2".parse().unwrap(), port),
                    true,
                    at,
                )
                .unwrap();
        }
        assert_eq!(count(), KNOWN_PEER_LIMIT + 3);
        store
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TABLE eviction_fault (armed INTEGER);
             INSERT INTO eviction_fault VALUES(1);
             CREATE TEMP TRIGGER fail_eviction BEFORE DELETE ON known_peers
             WHEN EXISTS (SELECT 1 FROM eviction_fault)
             BEGIN SELECT RAISE(ABORT,'fixture'); END;",
            )
            .unwrap();
        assert!(store.delete_friend(&name).is_err());
        assert!(store.has_friend(&name).unwrap());
        assert_eq!(count(), KNOWN_PEER_LIMIT + 3);
        store
            .connection()
            .unwrap()
            .execute_batch("DELETE FROM eviction_fault")
            .unwrap();
        store.delete_friend(&name).unwrap();
        assert!(!store.has_friend(&name).unwrap());
        assert_eq!(count(), KNOWN_PEER_LIMIT);
        for id in [1, 2, KNOWN_PEER_LIMIT + 1] {
            assert!(store.known_peer(id, now).unwrap().is_none());
        }
        assert!(store.known_peer(3, now).unwrap().is_some());
    }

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
    fn over_budget_browse_snapshot_keeps_previous_saved_list_and_settles_complete() {
        let store = MetadataStore::in_memory().unwrap();
        let hash = [1; 16];
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let now = 1_000_000;
        let peer = store
            .observe_browse_peer(hash, endpoint, true, now)
            .unwrap();
        let start = |at| {
            store
                .begin_peer_browse(hash, endpoint, at, None)
                .unwrap()
                .unwrap()
        };
        let row = |display_name, directory| PeerBrowseSnapshotRow {
            directory,
            file_hash: [2; 16],
            display_name,
            size_bytes: 10,
            metadata: None,
        };
        store
            .finish_peer_browse(
                start(now),
                PeerBrowseStatus::Complete,
                now + 1,
                PeerBrowseSnapshot::prepare([row("previous.bin", None)]),
            )
            .unwrap();

        let display_name = "  Ｃafé,  🗃  ";
        let directory = "㍻ - ŁÓDŹ";
        let normalized = normalize_search_text(&format!("{display_name} {directory}"));
        assert_eq!(normalized, "café 平成 łódź");
        let budget = 64 + display_name.len() + directory.len() + normalized.len();
        let exact =
            PeerBrowseSnapshot::prepare_with_budget([row(display_name, Some(directory))], budget)
                .unwrap();
        assert_eq!(exact.rows[0].search_text.as_ref(), normalized.as_str());
        assert_eq!(exact.charge, budget as i64);
        assert!(
            PeerBrowseSnapshot::prepare_with_budget(
                [row(display_name, Some(directory))],
                budget - 1,
            )
            .is_none()
        );
        let mut pulled = 0;
        let candidates = std::iter::repeat_with(|| {
            pulled += 1;
            row(display_name, Some(directory))
        });
        let rejected = PeerBrowseSnapshot::prepare_with_budget(candidates, budget);
        assert!(rejected.is_none());
        assert_eq!(pulled, 2);
        store
            .finish_peer_browse(
                start(now + 2),
                PeerBrowseStatus::Complete,
                now + 3,
                rejected,
            )
            .unwrap();
        let current = store.known_peer(peer, now + 3).unwrap().unwrap();
        assert_eq!(current.browse_status, Some(PeerBrowseStatus::Complete));
        assert_eq!(current.last_browse_at_s, Some(now + 2));
        assert_eq!(current.saved_at_s, Some(now + 1));
        let saved = store
            .saved_peer_browse(peer, "", None, 0, 10)
            .unwrap()
            .unwrap();
        assert_eq!(saved.total, 1);
        assert_eq!(saved.files[0].display_name, "previous.bin");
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
        let snapshot = |name: &'static str| {
            PeerBrowseSnapshot::prepare([PeerBrowseSnapshotRow {
                directory: None,
                file_hash: [2; 16],
                display_name: name,
                size_bytes: 10,
                metadata: None,
            }])
        };
        store
            .finish_peer_browse(
                first,
                PeerBrowseStatus::Complete,
                now + 2,
                snapshot("first.bin"),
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
                snapshot("latest.bin"),
            )
            .unwrap();
        store
            .finish_peer_browse(
                third,
                PeerBrowseStatus::Complete,
                now + 7,
                snapshot("stale.bin"),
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
        let file = PeerBrowseSnapshotRow {
            directory: Some("Library"),
            file_hash: [2; 16],
            display_name: "Sample Title.bin",
            size_bytes: 10,
            metadata: None,
        };
        store
            .finish_peer_browse(
                attempt,
                PeerBrowseStatus::Complete,
                now,
                PeerBrowseSnapshot::prepare([file]),
            )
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
