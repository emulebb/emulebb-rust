use std::path::Path;

use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{
    NativePath,
    profile_model::{MetadataCategory, MetadataFriend, MetadataServer},
    store::{
        bool_to_i64, decode_fixed_hex, refresh_shared_root_eligibility, unix_s, upsert_local_path,
    },
};

// A root path and its root row are each unique. Scalar lookups keep the
// membership scan constrained to one root and ordered by the covering index.
// WHY: category paths refer to their latest root instance, not the first retired
// identity at that path. Explicit resource deletion uses an exact ID instead.
pub(crate) const CATEGORY_ROOT_HASH_PAGE_SQL: &str = "SELECT m.known_file_id,(SELECT k.ed2k_hash FROM known_files k WHERE k.id=m.known_file_id) FROM shared_file_memberships m INDEXED BY shared_file_memberships_root_content_idx WHERE m.root_id=(SELECT r.id FROM shared_directory_roots r JOIN local_paths p ON p.id=r.path_id WHERE p.platform=?1 AND p.native_path=?2 ORDER BY r.id DESC LIMIT 1) AND m.known_file_id>?3 GROUP BY m.known_file_id ORDER BY m.known_file_id LIMIT ?4";

/// Time spent acquiring the shared connection and executing a friend write.
#[derive(Debug, Clone, Copy)]
pub struct FriendWriteTiming {
    pub connection_wait: std::time::Duration,
    pub execution: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataCategoryDeletion {
    pub deleted: bool,
    pub affected_downloads: bool,
}

fn validate_category_paths(temp_dir: Option<&str>, destination_dir: Option<&str>) -> Result<()> {
    for path in [temp_dir, destination_dir].into_iter().flatten() {
        ensure!(
            NativePath::fits_storage_byte_limit(Path::new(path)),
            "category path exceeds {} native bytes",
            NativePath::STORAGE_BYTE_LIMIT
        );
    }
    Ok(())
}

fn reclaim_category_temp_path(tx: &rusqlite::Transaction<'_>, id: i64) -> Result<()> {
    // A fixed job, a historical sharing root or another durable owner keeps
    // this path through its foreign key. Session verification also pins the ID.
    match tx.execute(
        "DELETE FROM local_paths WHERE id=?1
         AND NOT EXISTS (SELECT 1 FROM temp.session_verified_local_paths WHERE path_id=?1)",
        [id],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn seed_host_storage_defaults(
    tx: &rusqlite::Transaction<'_>,
    storage: &crate::InitialProfileStorage,
) -> Result<()> {
    ensure!(
        storage.incoming_dir.is_absolute()
            && storage.temp_dir.is_absolute()
            && storage.shared_dir.is_absolute(),
        "host folders must be absolute"
    );
    crate::validate_settings_storage_paths(
        Path::new(""),
        &storage.incoming_dir,
        &storage.temp_dir,
    )?;
    let now = unix_s();
    let path_id = upsert_local_path(tx, &storage.shared_dir)?;
    tx.execute(
            "INSERT INTO shared_directory_roots(path_id, monitor_owned, shareable, accessible, enabled, created_at_s, deleted_at_s)
             VALUES (?1, 0, 1, 1, 1, ?2, NULL)",
            params![path_id, now],
        )?;
    tx.execute(
            "INSERT INTO shared_directory_root_origins(root_id, origin, monitor_owned, shareable, accessible)
             VALUES ((SELECT id FROM shared_directory_roots WHERE path_id = ?1), 'explicit', 0, 1, 1)",
            params![path_id],
        )?;
    Ok(())
}

impl super::MetadataStore {
    pub fn load_kad_bootstrap_endpoints(&self) -> Result<Vec<String>> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT endpoint
            FROM kad_bootstrap_endpoints
            ORDER BY position
            "#,
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn replace_kad_bootstrap_endpoints(&self, endpoints: &[String]) -> Result<()> {
        let now = unix_s();
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM kad_bootstrap_endpoints", [])?;
        for (position, endpoint) in endpoints.iter().enumerate() {
            ensure!(
                !endpoint.trim().is_empty(),
                "Kad bootstrap endpoint must not be empty"
            );
            tx.execute(
                r#"
                INSERT INTO kad_bootstrap_endpoints(position, endpoint, updated_at_s)
                VALUES (?1, ?2, ?3)
                "#,
                params![i64::try_from(position)?, endpoint, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_categories(&self) -> Result<Vec<MetadataCategory>> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            "SELECT c.id,c.name,t.display_path,d.display_path,c.comment FROM categories c \
             LEFT JOIN local_paths t ON t.id=c.temp_path_id \
             LEFT JOIN local_paths d ON d.id=c.destination_path_id ORDER BY c.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MetadataCategory {
                id: row.get(0)?,
                name: row.get(1)?,
                temp_dir: row.get(2)?,
                destination_dir: row.get(3)?,
                comment: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Allocate an immutable ID and persist the category in one transaction.
    pub fn create_category(
        &self,
        name: &str,
        temp_dir: Option<&str>,
        destination_dir: Option<&str>,
        comment: &str,
        incoming: &Path,
    ) -> Result<MetadataCategory> {
        ensure!(valid_category_name(name), "invalid category name");
        validate_category_paths(temp_dir, destination_dir)?;
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let temp_id = temp_dir
            .map(|path| upsert_local_path(&tx, Path::new(path)))
            .transpose()?;
        let destination_id = destination_dir
            .map(|path| upsert_local_path(&tx, Path::new(path)))
            .transpose()?;
        tx.execute("INSERT INTO categories(name,temp_path_id,destination_path_id,comment) VALUES (?1,?2,?3,?4)", params![name, temp_id, destination_id, comment])?;
        let id = tx.last_insert_rowid();
        ensure!(id > 0, "category ID exhausted");
        if destination_id.is_some() {
            sync_category_roots(&tx, incoming)?;
        }
        tx.commit()?;
        Ok(MetadataCategory {
            id,
            name: name.to_owned(),
            temp_dir: temp_dir.map(str::to_owned),
            destination_dir: destination_dir.map(str::to_owned),
            comment: comment.to_owned(),
        })
    }

    pub fn update_category(&self, category: &MetadataCategory, incoming: &Path) -> Result<bool> {
        ensure!(
            category.id > 0 && valid_category_name(&category.name),
            "invalid category"
        );
        validate_category_paths(
            category.temp_dir.as_deref(),
            category.destination_dir.as_deref(),
        )?;
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some((previous_temp, previous_destination)): Option<(Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT temp_path_id, destination_path_id FROM categories WHERE id=?1",
                [category.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        else {
            return Ok(false);
        };
        let temp_id = category
            .temp_dir
            .as_deref()
            .map(|path| upsert_local_path(&tx, Path::new(path)))
            .transpose()?;
        let destination_id = category
            .destination_dir
            .as_deref()
            .map(|path| upsert_local_path(&tx, Path::new(path)))
            .transpose()?;
        let changed = tx.execute(
            "UPDATE categories SET temp_path_id=?1,destination_path_id=?2,comment=?3 WHERE id=?4",
            params![temp_id, destination_id, category.comment, category.id],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        if previous_destination != destination_id {
            sync_category_roots(&tx, incoming)?;
        }
        if let Some(previous_temp) = previous_temp.filter(|id| Some(*id) != temp_id) {
            reclaim_category_temp_path(&tx, previous_temp)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Delete the category and clear its assignments atomically. Report whether
    /// the deletion changed a visible download's category.
    pub fn delete_category(&self, id: i64, incoming: &Path) -> Result<MetadataCategoryDeletion> {
        ensure!(id > 0, "invalid category ID");
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected_downloads: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM download_jobs INDEXED BY download_jobs_category_page_idx
                WHERE category_id=?1 AND removed_at_s IS NULL
             )",
            [id],
            |row| row.get(0),
        )?;
        tx.execute(
            "UPDATE download_jobs SET category_id=NULL WHERE category_id=?1",
            [id],
        )?;
        let Some((previous_temp, previous_destination)): Option<(Option<i64>, Option<i64>)> = tx
            .query_row(
                "DELETE FROM categories WHERE id=?1 RETURNING temp_path_id, destination_path_id",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        else {
            return Ok(MetadataCategoryDeletion {
                deleted: false,
                affected_downloads: false,
            });
        };
        if previous_destination.is_some() {
            sync_category_roots(&tx, incoming)?;
        }
        if let Some(previous_temp) = previous_temp {
            reclaim_category_temp_path(&tx, previous_temp)?;
        }
        tx.commit()?;
        Ok(MetadataCategoryDeletion {
            deleted: true,
            affected_downloads,
        })
    }

    /// Traverse one root's membership keys without collecting the affected library.
    pub fn category_root_hash_page(
        &self,
        root: &Path,
        after_known_file_id: i64,
        limit: usize,
    ) -> Result<Vec<(i64, [u8; 16])>> {
        ensure!(
            (1..=128).contains(&limit) && after_known_file_id >= 0,
            "invalid category root page"
        );
        let native = crate::NativePath::from(root);
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(CATEGORY_ROOT_HASH_PAGE_SQL)?;
        let mut rows = stmt.query(params![
            crate::NativePath::platform(),
            native.storage_bytes(),
            after_known_file_id,
            i64::try_from(limit)?
        ])?;
        let mut page = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let hash: Vec<u8> = row.get(1)?;
            let hash: [u8; 16] = hash
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid content hash"))?;
            page.push((row.get(0)?, hash));
        }
        Ok(page)
    }

    pub fn load_friends(&self) -> Result<Vec<MetadataFriend>> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT lower(hex(user_hash)), name, last_address, last_port, first_seen_at_s, last_seen_at_s
            FROM friends
            WHERE deleted_at_s IS NULL
            ORDER BY name, user_hash
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MetadataFriend {
                user_hash: row.get(0)?,
                name: row.get(1)?,
                last_address: row.get(2)?,
                last_port: row.get::<_, u16>(3)?,
                first_seen_s: row.get(4)?,
                last_seen_s: row.get(5)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn upsert_friend(&self, friend: &MetadataFriend) -> Result<()> {
        self.upsert_friend_timed(friend).map(|_| ())
    }

    /// Write a friend and report connection wait and statement/commit time.
    pub fn upsert_friend_timed(&self, friend: &MetadataFriend) -> Result<FriendWriteTiming> {
        self.upsert_friend_with_browse_key(friend, None)
    }

    /// Record a friend and, when supplied by the operator, its browse key fingerprint.
    pub fn upsert_friend_with_browse_key(
        &self,
        friend: &MetadataFriend,
        browse_key_sha256: Option<[u8; 32]>,
    ) -> Result<FriendWriteTiming> {
        let now = unix_s();
        let user_hash = decode_fixed_hex(&friend.user_hash, 16, "friend user hash")?;
        let waiting = std::time::Instant::now();
        let conn = self.connection()?;
        let connection_wait = waiting.elapsed();
        let execution = std::time::Instant::now();
        conn.execute(
            r#"
            INSERT INTO friends(user_hash, name, last_address, last_port, first_seen_at_s,
                last_seen_at_s, deleted_at_s, browse_key_sha256)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)
            ON CONFLICT(user_hash) DO UPDATE SET
                name = excluded.name,
                last_address = excluded.last_address,
                last_port = excluded.last_port,
                last_seen_at_s = excluded.last_seen_at_s,
                browse_key_sha256 = coalesce(excluded.browse_key_sha256, friends.browse_key_sha256),
                deleted_at_s = NULL
            "#,
            params![
                user_hash,
                friend.name,
                friend.last_address,
                i64::from(friend.last_port),
                if friend.first_seen_s > 0 {
                    friend.first_seen_s
                } else {
                    now
                },
                friend.last_seen_s,
                browse_key_sha256.as_ref().map(|value| value.as_slice()),
            ],
        )?;
        Ok(FriendWriteTiming {
            connection_wait,
            execution: execution.elapsed(),
        })
    }

    /// Check one friend without materializing an unbounded collection.
    pub fn has_friend(&self, user_hash: &str) -> Result<bool> {
        let user_hash = decode_fixed_hex(user_hash, 16, "friend user hash")?;
        self.connection()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM friends WHERE user_hash = ?1 AND deleted_at_s IS NULL)",
            [user_hash],
            |row| row.get(0),
        ).map_err(Into::into)
    }

    pub fn has_friend_browse_key(
        &self,
        user_hash: &[u8; 16],
        fingerprint: &[u8; 32],
    ) -> Result<bool> {
        self.connection()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM friends WHERE user_hash=?1 AND deleted_at_s IS NULL
             AND browse_key_sha256=?2)",
                params![user_hash.as_slice(), fingerprint.as_slice()],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// Compare one durable friend against a candidate without loading its strings.
    pub fn friend_matches(
        &self,
        user_hash: &str,
        name: &str,
        address: Option<&str>,
        port: u16,
        last_seen_s: Option<i64>,
    ) -> Result<bool> {
        let user_hash = decode_fixed_hex(user_hash, 16, "friend user hash")?;
        self.connection()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM friends WHERE user_hash = ?1 AND deleted_at_s IS NULL AND name = ?2 AND last_address IS ?3 AND last_port = ?4 AND last_seen_at_s IS ?5)",
            params![user_hash, name, address, i64::from(port), last_seen_s],
            |row| row.get(0),
        ).map_err(Into::into)
    }

    pub fn delete_friend(&self, user_hash: &str) -> Result<()> {
        self.delete_friend_timed(user_hash).map(|_| ())
    }

    /// Delete a friend and report connection wait and statement/commit time.
    pub fn delete_friend_timed(&self, user_hash: &str) -> Result<FriendWriteTiming> {
        let user_hash = decode_fixed_hex(user_hash, 16, "friend user hash")?;
        let waiting = std::time::Instant::now();
        let mut conn = self.connection()?;
        let connection_wait = waiting.elapsed();
        let execution = std::time::Instant::now();
        let tx = conn.transaction()?;
        let now = unix_s();
        if tx.execute(
            "UPDATE friends SET deleted_at_s = ?1, browse_key_sha256 = NULL
             WHERE user_hash = ?2 AND deleted_at_s IS NULL",
            params![now, user_hash],
        )? != 0
        {
            crate::peer_browse_store::prune_known_peers(&tx, now)?;
        }
        tx.commit()?;
        Ok(FriendWriteTiming {
            connection_wait,
            execution: execution.elapsed(),
        })
    }

    pub fn load_servers(&self) -> Result<Vec<MetadataServer>> {
        let conn = self.connection()?;
        let sql = format!(
            "SELECT {} FROM servers WHERE deleted_at_s IS NULL ORDER BY address,port",
            crate::server_query::SERVER_COLUMNS
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map([], |row| crate::server_query::server_from_row(row, 0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Upsert a live endpoint and return its stable ID only after commit.
    pub fn upsert_server(&self, server: &MetadataServer) -> Result<i64> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = upsert_server_in_transaction(&tx, server)?;
        Self::mark_discovery_initialized(&tx, crate::DiscoveryDomain::Servers)?;
        tx.commit()?;
        Ok(id)
    }

    /// Initialize servers only if no other operation has claimed the list.
    /// Returns false when an operator or another initializer won the race.
    pub fn initialize_servers_if_pending(&self, servers: &[MetadataServer]) -> Result<bool> {
        ensure!(
            !servers.is_empty(),
            "server bootstrap list must not be empty"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::discovery_status_on(&tx, crate::DiscoveryDomain::Servers)?
            == crate::DiscoveryInitializationStatus::Initialized
        {
            return Ok(false);
        }
        for server in servers {
            upsert_server_in_transaction(&tx, server)?;
        }
        Self::mark_discovery_initialized(&tx, crate::DiscoveryDomain::Servers)?;
        tx.commit()?;
        Ok(true)
    }
}

pub(super) fn upsert_server_in_transaction(
    tx: &rusqlite::Transaction<'_>,
    server: &MetadataServer,
) -> Result<i64> {
    let now = unix_s();
    let id: i64 = tx.query_row(
            r#"
            INSERT INTO servers(
                address, port, name, description, dynamic_host, auxiliary_ports,
                server_priority, static_server,
                enabled, failed_count, ping_ms, users, files, max_users, low_id_users,
                soft_files, hard_files,
                version, obfuscation_tcp_port, obfuscation_udp_port, udp_flags, udp_key,
                udp_key_ip, first_seen_at_s, last_seen_at_s, deleted_at_s
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?24, NULL)
            ON CONFLICT(address, port) WHERE deleted_at_s IS NULL DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                dynamic_host = excluded.dynamic_host,
                auxiliary_ports = excluded.auxiliary_ports,
                server_priority = excluded.server_priority,
                static_server = excluded.static_server,
                enabled = excluded.enabled,
                failed_count = excluded.failed_count,
                ping_ms = excluded.ping_ms,
                users = excluded.users,
                files = excluded.files,
                max_users = excluded.max_users,
                low_id_users = excluded.low_id_users,
                soft_files = excluded.soft_files,
                hard_files = excluded.hard_files,
                version = excluded.version,
                obfuscation_tcp_port = excluded.obfuscation_tcp_port,
                obfuscation_udp_port = excluded.obfuscation_udp_port,
                udp_flags = excluded.udp_flags,
                udp_key = excluded.udp_key,
                udp_key_ip = excluded.udp_key_ip,
                last_seen_at_s = excluded.last_seen_at_s
            RETURNING id
            "#,
            params![
                server.address,
                i64::from(server.port),
                server.name,
                server.description,
                server.dynamic_host,
                encode_auxiliary_ports(&server.auxiliary_ports),
                server.server_priority,
                bool_to_i64(server.static_server),
                bool_to_i64(server.enabled),
                i64::from(server.failed_count),
                server.ping_ms.map(i64::from),
                i64::try_from(server.users)?,
                i64::try_from(server.files)?,
                i64::try_from(server.max_users)?,
                i64::try_from(server.low_id_users)?,
                i64::try_from(server.soft_files)?,
                i64::try_from(server.hard_files)?,
                server.version,
                server.obfuscation_tcp_port.map(i64::from),
                server.obfuscation_udp_port.map(i64::from),
                server.udp_flags.map(i64::from),
                server.udp_key.map(i64::from),
                server.udp_key_ip.map(i64::from),
                now,
            ],
            |row| row.get(0),
        )?;
    ensure!(id > 0, "server ID exhausted");
    Ok(id)
}

/// Rebuild implicit root origins within the category transaction, using only SQL
/// rows. A new root remains unavailable until the existing health owner verifies it.
fn sync_category_roots(tx: &rusqlite::Transaction<'_>, incoming: &Path) -> Result<()> {
    let incoming_id = upsert_local_path(tx, incoming)?;
    let now = unix_s();
    tx.execute(
        "DELETE FROM shared_directory_root_origins WHERE origin='implicit'",
        [],
    )?;
    tx.execute("INSERT INTO shared_directory_roots(path_id,monitor_owned,shareable,accessible,enabled,created_at_s,deleted_at_s) SELECT path_id,0,1,0,1,?2,NULL FROM (SELECT ?1 AS path_id UNION SELECT destination_path_id FROM categories WHERE destination_path_id IS NOT NULL) WHERE true ON CONFLICT(path_id) WHERE deleted_at_s IS NULL DO NOTHING", params![incoming_id, now])?;
    tx.execute("INSERT INTO shared_directory_root_origins(root_id,origin,monitor_owned,shareable,accessible) SELECT r.id,'implicit',0,1,r.accessible FROM shared_directory_roots r WHERE r.deleted_at_s IS NULL AND (r.path_id=?1 OR r.path_id IN (SELECT destination_path_id FROM categories WHERE destination_path_id IS NOT NULL))", [incoming_id])?;
    refresh_shared_root_eligibility(tx, now)?;
    Ok(())
}

impl super::MetadataStore {
    /// Refresh mandatory roots from the category rows in this same transaction.
    pub fn sync_profile_category_roots(&self, incoming: &Path) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        sync_category_roots(&tx, incoming)?;
        tx.commit()?;
        Ok(())
    }
}

/// Category and tag names share this ASCII grammar.
#[must_use]
pub fn valid_category_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

#[cfg(test)]
mod category_name_tests {
    use super::valid_category_name;

    #[test]
    fn accepts_only_the_current_ascii_category_grammar() {
        for name in ["A", "9", "Media-2026", &"a".repeat(64)] {
            assert!(valid_category_name(name), "{name:?}");
        }
        for name in [
            "",
            "-A",
            "A B",
            " A",
            "A ",
            "A_B",
            "A.B",
            "ä",
            &"a".repeat(65),
        ] {
            assert!(!valid_category_name(name), "{name:?}");
        }
    }

    #[test]
    fn schema_rejects_embedded_nul_in_category_name() {
        let store = crate::MetadataStore::in_memory().unwrap();
        let result = store.connection().unwrap().execute(
            "INSERT INTO categories(name,comment) VALUES ('Alpha' || char(0) || 'invalid','')",
            [],
        );
        assert!(result.is_err());
    }
}

fn encode_auxiliary_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn decode_auxiliary_ports(value: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for value in value.split(',') {
        if let Ok(port) = value.parse::<u16>()
            && port != 0
            && seen.insert(port)
        {
            ports.push(port);
        }
    }
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_writes_reject_oversized_native_paths_before_upserting() {
        let store = crate::MetadataStore::in_memory().unwrap();
        let incoming = Path::new("incoming");
        let oversized = "x".repeat(NativePath::STORAGE_BYTE_LIMIT + 1);
        let initial_path_count: i64 = store
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM local_paths", [], |row| row.get(0))
            .unwrap();
        assert!(
            store
                .create_category(
                    "Rejected",
                    Some("unwritten"),
                    Some(&oversized),
                    "",
                    incoming
                )
                .is_err()
        );
        let category = store
            .create_category("Media", None, None, "", incoming)
            .unwrap();
        let mut rejected = category.clone();
        rejected.temp_dir = Some(oversized);
        rejected.destination_dir = Some("unwritten".to_owned());
        assert!(store.update_category(&rejected, incoming).is_err());
        assert_eq!(store.load_categories().unwrap(), [category]);
        let path_count: i64 = store
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM local_paths", [], |row| row.get(0))
            .unwrap();
        assert_eq!(path_count, initial_path_count);
    }

    #[test]
    fn category_path_edits_and_deletion_reclaim_only_unowned_temp_paths() {
        let store = crate::MetadataStore::in_memory().unwrap();
        let base = std::env::temp_dir().join("category-path-reclamation");
        let incoming = base.join("incoming");
        let original_temp = base.join("original-temp");
        let fixed_temp = base.join("fixed-temp");
        let shared_temp = base.join("shared-temp");
        let verified_temp = base.join("verified-temp");
        let old_destination = base.join("old-destination");
        let new_destination = base.join("new-destination");
        let path_id = |path: &Path| {
            store
                .connection()
                .unwrap()
                .query_row(
                    "SELECT id FROM local_paths WHERE platform=?1 AND native_path=?2",
                    params![
                        NativePath::platform(),
                        NativePath::from(path).storage_bytes()
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .unwrap()
        };

        let mut category = store
            .create_category(
                "Media",
                original_temp.to_str(),
                old_destination.to_str(),
                "",
                &incoming,
            )
            .unwrap();
        let old_destination_id = path_id(&old_destination).unwrap();
        let old_root_id = store
            .library_root_page(0, 100)
            .unwrap()
            .items
            .into_iter()
            .find(|root| root.path == old_destination)
            .unwrap()
            .id;

        let unwritten_temp = base.join("absent-temp");
        let unwritten_destination = base.join("absent-destination");
        let missing = MetadataCategory {
            id: i64::MAX,
            temp_dir: Some(unwritten_temp.to_str().unwrap().to_owned()),
            destination_dir: Some(unwritten_destination.to_str().unwrap().to_owned()),
            ..category.clone()
        };
        assert!(!store.update_category(&missing, &incoming).unwrap());
        assert!(path_id(&unwritten_temp).is_none());
        assert!(path_id(&unwritten_destination).is_none());

        category.temp_dir = Some(fixed_temp.to_str().unwrap().to_owned());
        category.destination_dir = Some(new_destination.to_str().unwrap().to_owned());
        assert!(store.update_category(&category, &incoming).unwrap());
        assert!(path_id(&original_temp).is_none());
        let retired_root_path = store.connection().unwrap().query_row(
            "SELECT path_id FROM shared_directory_roots WHERE id=?1 AND deleted_at_s IS NOT NULL",
            [old_root_id],
            |row| row.get::<_, i64>(0),
        ).unwrap();
        assert_eq!(retired_root_path, old_destination_id);
        assert_eq!(path_id(&old_destination), Some(old_destination_id));
        let new_destination_id = path_id(&new_destination).unwrap();

        let download = store
            .admit_download_job(&crate::DownloadJobRequest {
                file_hash: "42".repeat(16),
                display_name: "sample.bin".into(),
                expected_size_bytes: Some(16),
                category_id: Some(category.id),
                intent: crate::DownloadIntent::Started,
                piece_size: 16,
            })
            .unwrap()
            .job;
        let download = store
            .start_download_job(download.token, &base)
            .unwrap()
            .unwrap();
        let fixed_temp_id = path_id(&fixed_temp).unwrap();
        assert_eq!(
            download.selected_temp.as_deref(),
            Some(fixed_temp.as_path())
        );

        let other = store
            .create_category("Other", shared_temp.to_str(), None, "", &incoming)
            .unwrap();
        let shared_temp_id = path_id(&shared_temp).unwrap();
        category.temp_dir = Some(shared_temp.to_str().unwrap().to_owned());
        assert!(store.update_category(&category, &incoming).unwrap());
        assert_eq!(path_id(&fixed_temp), Some(fixed_temp_id));
        category.temp_dir = Some(verified_temp.to_str().unwrap().to_owned());
        assert!(store.update_category(&category, &incoming).unwrap());
        assert_eq!(path_id(&shared_temp), Some(shared_temp_id));
        let verified_temp_id = path_id(&verified_temp).unwrap();
        store.connection().unwrap().execute(
            "INSERT INTO temp.session_verified_local_paths(path_id, verified_fingerprint) VALUES(?1, x'00')",
            [verified_temp_id],
        ).unwrap();

        assert_eq!(
            store.delete_category(category.id, &incoming).unwrap(),
            MetadataCategoryDeletion {
                deleted: true,
                affected_downloads: true,
            }
        );
        assert_eq!(path_id(&verified_temp), Some(verified_temp_id));
        assert_eq!(path_id(&new_destination), Some(new_destination_id));
        let current = store.download_job(download.token.job_id).unwrap().unwrap();
        assert_eq!(current.token, download.token);
        assert_eq!(current.category_id, None);
        assert_eq!(current.selected_temp, download.selected_temp);
        assert_eq!(current.storage, download.storage);
        assert!(store.delete_category(other.id, &incoming).unwrap().deleted);
        assert!(path_id(&shared_temp).is_none());
    }

    #[test]
    fn profile_state_roundtrips() {
        let store = super::super::MetadataStore::in_memory().unwrap();

        store
            .replace_kad_bootstrap_endpoints(&[
                "192.0.2.10:4672".to_string(),
                "192.0.2.11:4672".to_string(),
            ])
            .unwrap();
        assert_eq!(
            store.load_kad_bootstrap_endpoints().unwrap(),
            vec!["192.0.2.10:4672".to_string(), "192.0.2.11:4672".to_string()]
        );

        let category = store
            .create_category("Samples", None, None, "Synthetic", Path::new("incoming"))
            .unwrap();
        assert_eq!(store.load_categories().unwrap()[0], category);
        assert_eq!(
            store
                .delete_category(category.id, Path::new("incoming"))
                .unwrap(),
            MetadataCategoryDeletion {
                deleted: true,
                affected_downloads: false,
            }
        );
        assert_eq!(
            store
                .delete_category(category.id, Path::new("incoming"))
                .unwrap(),
            MetadataCategoryDeletion {
                deleted: false,
                affected_downloads: false,
            }
        );
        assert!(store.load_categories().unwrap().is_empty());

        store
            .upsert_friend(&MetadataFriend {
                user_hash: "00112233445566778899aabbccddeeff".to_string(),
                name: "Peer".to_string(),
                last_address: Some("192.0.2.44".to_string()),
                last_port: 4662,
                first_seen_s: 1,
                last_seen_s: Some(2),
            })
            .unwrap();
        assert_eq!(store.load_friends().unwrap()[0].last_port, 4662);
        store
            .delete_friend("00112233445566778899aabbccddeeff")
            .unwrap();
        assert!(store.load_friends().unwrap().is_empty());
    }

    #[test]
    fn server_state_roundtrip() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        store
            .upsert_server(&MetadataServer {
                address: "192.0.2.10".to_string(),
                port: 4661,
                name: "Test Server".to_string(),
                description: "Synthetic".to_string(),
                dynamic_host: "server.example".to_string(),
                auxiliary_ports: vec![4662, 4663],
                server_priority: "high".to_string(),
                static_server: true,
                enabled: true,
                failed_count: 2,
                ping_ms: Some(50),
                users: 10,
                files: 20,
                max_users: 25,
                low_id_users: 5,
                soft_files: 30,
                hard_files: 40,
                version: "17.15".to_string(),
                obfuscation_tcp_port: Some(4665),
                obfuscation_udp_port: Some(4675),
                udp_flags: Some(0x331),
                udp_key: Some(0x1122_3344),
                udp_key_ip: Some(u32::from_le_bytes([198, 51, 100, 9])),
            })
            .unwrap();
        store
            .upsert_server(&MetadataServer {
                address: "192.0.2.10".to_string(),
                port: 4661,
                name: "Test Server".to_string(),
                description: "Synthetic".to_string(),
                dynamic_host: "server.example".to_string(),
                auxiliary_ports: vec![4662, 4663],
                server_priority: "high".to_string(),
                static_server: true,
                enabled: false,
                failed_count: 2,
                ping_ms: Some(50),
                users: 10,
                files: 20,
                max_users: 25,
                low_id_users: 5,
                soft_files: 30,
                hard_files: 40,
                version: "17.15".to_string(),
                obfuscation_tcp_port: Some(4665),
                obfuscation_udp_port: Some(4675),
                udp_flags: Some(0x331),
                udp_key: Some(0x1122_3344),
                udp_key_ip: Some(u32::from_le_bytes([198, 51, 100, 9])),
            })
            .unwrap();
        let servers = store.load_servers().unwrap();
        assert_eq!(servers.len(), 1);
        assert!(!servers[0].enabled);
        assert_eq!(servers[0].name, "Test Server");
        assert_eq!(servers[0].dynamic_host, "server.example");
        assert_eq!(servers[0].auxiliary_ports, vec![4662, 4663]);
        assert_eq!(servers[0].endpoint(), "192.0.2.10:4661");
        assert_eq!(servers[0].max_users, 25);
        assert_eq!(servers[0].low_id_users, 5);
        assert_eq!(servers[0].obfuscation_tcp_port, Some(4665));
        assert_eq!(servers[0].obfuscation_udp_port, Some(4675));
        assert_eq!(servers[0].udp_flags, Some(0x331));
        assert_eq!(servers[0].udp_key, Some(0x1122_3344));
        assert_eq!(
            servers[0].udp_key_ip,
            Some(u32::from_le_bytes([198, 51, 100, 9]))
        );
    }

    #[test]
    fn server_bootstrap_rolls_back_and_respects_initialized_empty_list() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        let server = MetadataServer {
            address: "192.0.2.10".into(),
            port: 4661,
            name: "Sample".into(),
            description: String::new(),
            dynamic_host: String::new(),
            auxiliary_ports: vec![],
            server_priority: "normal".into(),
            static_server: false,
            enabled: true,
            failed_count: 0,
            ping_ms: None,
            users: 0,
            files: 0,
            max_users: 0,
            low_id_users: 0,
            soft_files: 0,
            hard_files: 0,
            version: String::new(),
            obfuscation_tcp_port: None,
            obfuscation_udp_port: None,
            udp_flags: None,
            udp_key: None,
            udp_key_ip: None,
        };
        {
            let conn = store.connection().unwrap();
            conn.execute_batch("CREATE TEMP TRIGGER fail_server_status BEFORE UPDATE ON discovery_initialization BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
        }
        assert!(
            store
                .initialize_servers_if_pending(std::slice::from_ref(&server))
                .is_err()
        );
        assert!(store.load_servers().unwrap().is_empty());
        assert_eq!(
            store
                .discovery_initialization_status(crate::DiscoveryDomain::Servers)
                .unwrap(),
            crate::DiscoveryInitializationStatus::Pending
        );
        let store = super::super::MetadataStore::in_memory().unwrap();
        {
            let mut conn = store.connection().unwrap();
            let tx = conn.transaction().unwrap();
            super::super::MetadataStore::mark_discovery_initialized(
                &tx,
                crate::DiscoveryDomain::Servers,
            )
            .unwrap();
            tx.commit().unwrap();
        }
        assert!(!store.initialize_servers_if_pending(&[server]).unwrap());
        assert!(store.load_servers().unwrap().is_empty());
    }

    #[test]
    fn categories_keep_ids_and_clear_only_deleted_assignments() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        let first = store
            .create_category("First", None, None, "", Path::new("incoming"))
            .unwrap();
        let second = store
            .create_category("Media", None, None, "", Path::new("incoming"))
            .unwrap();
        let third = store
            .create_category("Third", None, None, "", Path::new("incoming"))
            .unwrap();
        assert!(
            store
                .create_category("MEDIA", None, None, "", Path::new("incoming"))
                .is_err()
        );
        store
            .upsert_transfer_manifest(&test_transfer_manifest(&store, 1, Some(second.id)))
            .unwrap();
        store
            .upsert_transfer_manifest(&test_transfer_manifest(&store, 2, Some(third.id)))
            .unwrap();
        assert_eq!(
            store
                .delete_category(second.id, Path::new("incoming"))
                .unwrap(),
            MetadataCategoryDeletion {
                deleted: true,
                affected_downloads: true,
            }
        );
        assert_eq!(
            store
                .download_job_manifest(
                    store
                        .latest_download_job(&"01".repeat(16))
                        .unwrap()
                        .unwrap()
                        .token
                        .job_id
                )
                .unwrap()
                .unwrap()
                .category_id,
            None
        );
        assert_eq!(
            store
                .download_job_manifest(
                    store
                        .latest_download_job(&"02".repeat(16))
                        .unwrap()
                        .unwrap()
                        .token
                        .job_id
                )
                .unwrap()
                .unwrap()
                .category_id,
            Some(third.id)
        );
        let next = store
            .create_category("Next", None, None, "", Path::new("incoming"))
            .unwrap();
        assert!(next.id > third.id);
        assert_eq!(
            store
                .load_categories()
                .unwrap()
                .iter()
                .map(|c| c.id)
                .collect::<Vec<_>>(),
            vec![first.id, third.id, next.id]
        );
    }

    #[test]
    fn delayed_root_sync_uses_committed_category_rows() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        let incoming = std::path::PathBuf::from("incoming");
        let mut category = store
            .create_category("Media", None, Some("old-root"), "", &incoming)
            .unwrap();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        let (resume, resume_rx) = std::sync::mpsc::channel();
        let worker = {
            let store = store.clone();
            let incoming = incoming.clone();
            std::thread::spawn(move || {
                ready.send(()).unwrap();
                resume_rx.recv().unwrap();
                store.sync_profile_category_roots(&incoming).unwrap();
            })
        };
        ready_rx.recv().unwrap();
        category.destination_dir = Some("new-root".into());
        store.update_category(&category, &incoming).unwrap();
        resume.send(()).unwrap();
        worker.join().unwrap();
        let roots = store.implicit_shared_directory_roots().unwrap();
        assert!(roots.iter().any(|root| root.path == Path::new("new-root")));
        assert!(!roots.iter().any(|root| root.path == Path::new("old-root")));
        assert!(
            roots
                .iter()
                .find(|root| root.path == Path::new("new-root"))
                .is_some_and(|root| !root.accessible)
        );
    }

    #[test]
    fn category_allocator_does_not_reuse_deleted_committed_ids_after_reopen() {
        let root = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
            .join("tmp/category-metadata-tests")
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("metadata.sqlite");
        let store = super::super::MetadataStore::open(&path).unwrap();
        let first = store.create_category("One", None, None, "", &root).unwrap();
        let second = store.create_category("Two", None, None, "", &root).unwrap();
        assert!(store.delete_category(second.id, &root).unwrap().deleted);
        drop(store);
        let store = super::super::MetadataStore::open(&path).unwrap();
        let third = store
            .create_category("Three", None, None, "", &root)
            .unwrap();
        assert!(third.id > second.id && second.id > first.id);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_transfer_progress_cannot_restore_deleted_category() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        let category = store
            .create_category("Retired", None, None, "", Path::new("incoming"))
            .unwrap();
        let stale = test_transfer_manifest(&store, 4, Some(category.id));
        store.upsert_transfer_manifest(&stale).unwrap();
        assert!(
            store
                .delete_category(category.id, Path::new("incoming"))
                .unwrap()
                .deleted
        );
        let stored = store
            .upsert_transfer_manifest_reconciled(&stale, Ok)
            .unwrap();
        assert_eq!(stored.category_id, None);
        assert_eq!(
            store
                .download_job_manifest(stale.token.job_id)
                .unwrap()
                .unwrap()
                .category_id,
            None
        );
    }

    #[test]
    fn category_delete_rolls_back_assignment_when_delete_fails() {
        let store = super::super::MetadataStore::in_memory().unwrap();
        let category = store
            .create_category("Keep", None, None, "", Path::new("incoming"))
            .unwrap();
        store
            .upsert_transfer_manifest(&test_transfer_manifest(&store, 3, Some(category.id)))
            .unwrap();
        {
            let conn = store.connection().unwrap();
            conn.execute_batch("CREATE TEMP TRIGGER fail_category_delete BEFORE DELETE ON categories BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        }
        assert!(
            store
                .delete_category(category.id, Path::new("incoming"))
                .is_err()
        );
        assert_eq!(store.load_categories().unwrap()[0].id, category.id);
        assert_eq!(
            store
                .download_job_manifest(
                    store
                        .latest_download_job(&"03".repeat(16))
                        .unwrap()
                        .unwrap()
                        .token
                        .job_id
                )
                .unwrap()
                .unwrap()
                .category_id,
            Some(category.id)
        );
    }

    fn test_transfer_manifest(
        store: &crate::MetadataStore,
        byte: u8,
        category_id: Option<i64>,
    ) -> crate::MetadataTransferManifest {
        crate::MetadataTransferManifest {
            token: store
                .admit_download_job(&crate::DownloadJobRequest {
                    file_hash: format!("{byte:02x}").repeat(16),
                    display_name: format!("{byte:02x}.bin"),
                    expected_size_bytes: Some(10),
                    category_id,
                    intent: crate::DownloadIntent::Stopped,
                    piece_size: 10,
                })
                .unwrap()
                .job
                .token,
            file_hash: format!("{byte:02x}").repeat(16),
            display_name: format!("{byte:02x}.bin"),
            expected_size_bytes: Some(10),
            piece_size: 10,
            completed: false,
            final_rehash_pending: false,
            md4_hashset_acquired: false,
            md4_hashset: Vec::new(),
            aich_hashset_acquired: false,
            aich_root: None,
            aich_root_origin: None,
            aich_trust_generation: 0,
            aich_hashset: Vec::new(),
            verified_ranges: Vec::new(),
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
            category_id,
            intent: crate::DownloadIntent::Stopped,
            transfer_row_removed: false,
            delivery_state: crate::MetadataTransferDeliveryState::Pending,
            delivery_ownership: crate::MetadataTransferDeliveryOwnership::None,
            delivered_path: None,
            source_fingerprint: None,
            payload_fingerprint: None,
            pieces: Vec::new(),
        }
    }
}
