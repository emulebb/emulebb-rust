use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    kad_publish_model::{
        KAD_KEYWORD_LOAD_DEFERRAL_LIMIT, MetadataKadKeywordLoadDeferral, MetadataKadKeywordPublish,
        MetadataKadNotePublish, MetadataKadOutboundKeyword, MetadataKadOutboundPublish,
        MetadataKadOutboundPublishKey, MetadataKadOutboundPublishSchedule, MetadataKadPublishCache,
        MetadataKadPublishChange, MetadataKadPublishFamily, MetadataKadPublishKey,
        MetadataKadSourcePublish, MetadataKadSourceReachability, MetadataKadSourceRoute,
    },
    store::decode_fixed_hex,
};

const KAD_PUBLISH_RECONCILIATION_PAGE_ROWS: usize = 64;

impl MetadataKadPublishFamily {
    fn reconciliation_parts(self) -> (&'static str, i64) {
        match self {
            Self::Keyword => ("kad_keyword_publishes", 0),
            Self::Source => ("kad_source_publishes", 1),
            Self::Note => ("kad_note_publishes", 2),
        }
    }
}

fn read_source_route(row: &rusqlite::Row<'_>) -> Result<Option<MetadataKadSourceRoute>> {
    let reachability = match row.get_ref(4)?.as_str_or_null()? {
        None => return Ok(None),
        Some("open") => MetadataKadSourceReachability::Open,
        Some("direct_udp") => MetadataKadSourceReachability::DirectUdpCallback,
        Some("buddy") => MetadataKadSourceReachability::BuddyRelay {
            buddy_ip: row.get::<_, u32>(8)?.into(),
            buddy_kad_port: row.get(9)?,
        },
        Some(_) => anyhow::bail!("invalid Kad source route"),
    };
    Ok(Some(MetadataKadSourceRoute {
        public_ip: row.get::<_, Option<u32>>(5)?.map(Into::into),
        tcp_port: row.get(6)?,
        udp_port: row.get(7)?,
        reachability,
    }))
}

impl super::MetadataStore {
    pub fn replace_kad_publish_cache(&self, cache: &MetadataKadPublishCache) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let snapshots = [
            crate::snapshot::SnapshotTable::begin(
                &tx,
                "kad_keyword_publishes",
                &["target_node_id", "ed2k_hash", "size_bytes"],
            )?,
            crate::snapshot::SnapshotTable::begin(
                &tx,
                "kad_source_publishes",
                &[
                    "target_node_id",
                    "source_ip",
                    "source_tcp_port",
                    "source_udp_port",
                ],
            )?,
            crate::snapshot::SnapshotTable::begin(
                &tx,
                "kad_note_publishes",
                &["target_node_id", "publisher_id", "publisher_ip"],
            )?,
        ];

        for publish in &cache.keyword_publishes {
            let file_hash = decode_fixed_hex(&publish.file_hash, 16, "Kad keyword file hash")?;
            let known_file_id = known_file_id_by_hash(&tx, &file_hash)?;
            tx.execute(
                r#"
                INSERT INTO temp.incoming_kad_keyword_publishes(
                    target_node_id, ed2k_hash, known_file_id, raw_tags, load, valid, observed_at_s, size_bytes, publisher_observations
                )
                VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)
                "#,
                params![
                    decode_fixed_hex(&publish.target_node_id, 16, "Kad keyword target node ID")?,
                    file_hash,
                    known_file_id,
                    publish.raw_tags,
                    publish.load.map(i64::from),
                    publish.observed_at_s,
                    publish.size_bytes.to_be_bytes().as_slice(),
                    publish.publisher_observations,
                ],
            )?;
        }

        for publish in &cache.source_publishes {
            let file_hash = decode_fixed_hex(&publish.file_hash, 16, "Kad source file hash")?;
            tx.execute(
                r#"
                INSERT INTO temp.incoming_kad_source_publishes(
                    target_node_id, publisher_id, ed2k_hash, source_ip, source_tcp_port,
                    source_udp_port, raw_tags, load, valid, observed_at_s
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)
                "#,
                params![
                    decode_fixed_hex(&publish.target_node_id, 16, "Kad source target node ID")?,
                    decode_fixed_hex(&publish.publisher_id, 16, "Kad source publisher ID")?,
                    file_hash,
                    publish.source_ip,
                    i64::from(publish.source_tcp_port),
                    i64::from(publish.source_udp_port),
                    publish.raw_tags,
                    publish.load.map(i64::from),
                    publish.observed_at_s,
                ],
            )?;
        }

        for publish in &cache.note_publishes {
            tx.execute(
                r#"
                INSERT INTO temp.incoming_kad_note_publishes(
                    target_node_id, publisher_id, publisher_ip, ed2k_hash, raw_tags, load, valid,
                    observed_at_s
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)
                "#,
                params![
                    decode_fixed_hex(&publish.target_node_id, 16, "Kad note target node ID")?,
                    decode_fixed_hex(&publish.publisher_id, 16, "Kad note publisher ID")?,
                    publish.publisher_ip,
                    optional_fixed_hex(publish.file_hash.as_deref(), 16, "Kad note file hash")?,
                    publish.raw_tags,
                    publish.load.map(i64::from),
                    publish.observed_at_s,
                ],
            )?;
        }

        for snapshot in snapshots {
            snapshot.finish(&tx, None)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply the changes in order in one transaction. A rolled-back batch can be retried.
    pub fn apply_kad_publish_cache_delta(
        &self,
        changes: &[MetadataKadPublishChange],
    ) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        for change in changes {
            match change {
                MetadataKadPublishChange::UpsertKeyword(publish) => {
                    upsert_kad_keyword_publish(&tx, publish)?;
                }
                MetadataKadPublishChange::UpsertSource(publish) => {
                    upsert_kad_source_publish(&tx, publish)?;
                }
                MetadataKadPublishChange::UpsertNote(publish) => {
                    upsert_kad_note_publish(&tx, publish)?;
                }
                MetadataKadPublishChange::Delete(key) => {
                    delete_kad_publish(&tx, key)?;
                }
                MetadataKadPublishChange::ReplaceSource { previous, publish } => {
                    let MetadataKadPublishKey::Source {
                        target_node_id,
                        source_ip,
                        source_tcp_port,
                        source_udp_port,
                    } = previous
                    else {
                        anyhow::bail!("source replacement requires a source publication key");
                    };
                    if !target_node_id
                        .trim()
                        .eq_ignore_ascii_case(publish.target_node_id.trim())
                        || source_ip != &publish.source_ip
                        || *source_tcp_port != publish.source_tcp_port
                        || *source_udp_port != publish.source_udp_port
                    {
                        delete_kad_publish(&tx, previous)?;
                    }
                    upsert_kad_source_publish(&tx, publish)?;
                }
                MetadataKadPublishChange::ReplaceNote { previous, publish } => {
                    let MetadataKadPublishKey::Note {
                        target_node_id,
                        publisher_id,
                        publisher_ip,
                    } = previous
                    else {
                        anyhow::bail!("note replacement requires a note publication key");
                    };
                    if !target_node_id
                        .trim()
                        .eq_ignore_ascii_case(publish.target_node_id.trim())
                        || !publisher_id
                            .trim()
                            .eq_ignore_ascii_case(publish.publisher_id.trim())
                        || publisher_ip != &publish.publisher_ip
                    {
                        delete_kad_publish(&tx, previous)?;
                    }
                    upsert_kad_note_publish(&tx, publish)?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Start or restart reconciliation on this store's SQLite connection.
    pub fn begin_kad_publish_reconciliation(&self) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS kad_publish_reconciliation_seen (
                family INTEGER NOT NULL,
                row_id INTEGER NOT NULL,
                PRIMARY KEY (family, row_id)
             ) STRICT, WITHOUT ROWID;
             DELETE FROM temp.kad_publish_reconciliation_seen;
             INSERT INTO temp.kad_publish_reconciliation_seen (family, row_id) VALUES (-1, 0);",
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Upsert a page and mark the resulting rows in the same transaction.
    pub fn write_kad_publish_reconciliation_page(
        &self,
        changes: &[MetadataKadPublishChange],
    ) -> Result<()> {
        anyhow::ensure!(
            changes.len() <= KAD_PUBLISH_RECONCILIATION_PAGE_ROWS,
            "Kad publish reconciliation page exceeds {KAD_PUBLISH_RECONCILIATION_PAGE_ROWS} rows"
        );
        if changes.is_empty() {
            return Ok(());
        }
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        ensure_kad_publish_reconciliation_active(&tx)?;
        {
            let mut mark = tx.prepare_cached(
                "INSERT INTO temp.kad_publish_reconciliation_seen (family, row_id)
                 VALUES (?1, ?2) ON CONFLICT(family, row_id) DO NOTHING",
            )?;
            for change in changes {
                let (family, row_id) = upsert_kad_publish_reconciliation_row(&tx, change)?;
                let (_, family_id) = family.reconciliation_parts();
                mark.execute(params![family_id, row_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Prune one row-ID page. Start at `i64::MIN` and continue while a cursor is returned.
    pub fn prune_kad_publish_reconciliation_page(
        &self,
        family: MetadataKadPublishFamily,
        after_id: i64,
    ) -> Result<Option<i64>> {
        let (table, family_id) = family.reconciliation_parts();
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        ensure_kad_publish_reconciliation_active(&tx)?;
        let (count, last_id) = {
            let mut select = tx.prepare_cached(&format!(
                "SELECT id FROM main.{table} WHERE id > ?1 ORDER BY id LIMIT ?2"
            ))?;
            let mut rows = select.query(params![
                after_id,
                i64::try_from(KAD_PUBLISH_RECONCILIATION_PAGE_ROWS)?,
            ])?;
            let mut count = 0;
            let mut last_id = after_id;
            while let Some(row) = rows.next()? {
                count += 1;
                last_id = row.get(0)?;
            }
            (count, last_id)
        };
        tx.prepare_cached(&format!(
            "DELETE FROM main.{table} WHERE id > ?1 AND id <= ?2
             AND NOT EXISTS (
                SELECT 1 FROM temp.kad_publish_reconciliation_seen
                WHERE family = ?3 AND row_id = {table}.id
             )"
        ))?
        .execute(params![after_id, last_id, family_id])?;
        tx.commit()?;
        Ok((count == KAD_PUBLISH_RECONCILIATION_PAGE_ROWS).then_some(last_id))
    }

    /// Discard the marks after reconciliation finishes.
    pub fn finish_kad_publish_reconciliation(&self) -> Result<()> {
        self.connection()?
            .execute("DELETE FROM temp.kad_publish_reconciliation_seen", [])?;
        Ok(())
    }

    pub fn load_kad_publish_cache(&self) -> Result<MetadataKadPublishCache> {
        let conn = self.connection()?;
        Ok(MetadataKadPublishCache {
            keyword_publishes: load_keyword_publishes(&conn)?,
            source_publishes: load_source_publishes(&conn)?,
            note_publishes: load_note_publishes(&conn)?,
        })
    }

    pub fn upsert_kad_outbound_publish(
        &self,
        publish: &MetadataKadOutboundPublish,
        updated_at_s: i64,
    ) -> Result<()> {
        let file_hash = decode_fixed_hex(&publish.file_hash, 16, "Kad outbound file hash")?;
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(UPSERT_OUTBOUND_CLOCK)?;
        upsert_outbound_clock(
            &mut stmt,
            &file_hash,
            &publish.key,
            publish.published_at_s,
            updated_at_s,
            publish.source_route,
        )
    }

    /// Persist all clocks for one keyword admission in a single transaction.
    pub fn upsert_kad_keyword_batch(
        &self,
        file_hashes: &[String],
        keyword: &MetadataKadOutboundKeyword,
        published_at_s: i64,
        updated_at_s: i64,
    ) -> Result<()> {
        self.write_kad_keyword_batch(file_hashes, keyword, Some((published_at_s, updated_at_s)))
    }

    /// Roll back a keyword admission without clearing any sibling clocks.
    pub fn delete_kad_keyword_batch(
        &self,
        file_hashes: &[String],
        keyword: &MetadataKadOutboundKeyword,
    ) -> Result<()> {
        self.write_kad_keyword_batch(file_hashes, keyword, None)
    }

    fn write_kad_keyword_batch(
        &self,
        file_hashes: &[String],
        keyword: &MetadataKadOutboundKeyword,
        clock: Option<(i64, i64)>,
    ) -> Result<()> {
        anyhow::ensure!(
            file_hashes.len() <= KAD_KEYWORD_BATCH_LIMIT,
            "Kad keyword admission exceeds {KAD_KEYWORD_BATCH_LIMIT} files"
        );
        if file_hashes.is_empty() {
            return Ok(());
        }
        let hashes = file_hashes
            .iter()
            .map(|hash| decode_fixed_hex(hash, 16, "Kad outbound file hash"))
            .collect::<Result<Vec<_>>>()?;
        let key = MetadataKadOutboundPublishKey::Keyword(keyword.clone());
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        if let Some((published, updated)) = clock {
            let mut stmt = tx.prepare_cached(UPSERT_OUTBOUND_CLOCK)?;
            for hash in hashes {
                upsert_outbound_clock(&mut stmt, &hash, &key, published, updated, None)?;
            }
        } else {
            let (kind, term) = key.storage_parts();
            let mut stmt = tx.prepare_cached(DELETE_OUTBOUND_CLOCK)?;
            for hash in hashes {
                stmt.execute(params![hash, kind, term])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Clear one persisted publication clock without changing sibling keys.
    pub fn delete_kad_outbound_publish(
        &self,
        file_hash: &str,
        key: &MetadataKadOutboundPublishKey,
    ) -> Result<()> {
        let file_hash = decode_fixed_hex(file_hash, 16, "Kad outbound file hash")?;
        let conn = self.connection()?;
        delete_kad_outbound_publish_in(&conn, &file_hash, key)
    }

    pub fn load_kad_outbound_publish_schedule(&self) -> Result<MetadataKadOutboundPublishSchedule> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT lower(hex(ed2k_hash)), publish_kind, keyword, published_at_s,
                   source_route, source_ip, source_tcp_port, source_udp_port, buddy_ip, buddy_kad_port
            FROM kad_outbound_publish_schedule
            ORDER BY ed2k_hash, publish_kind, keyword
            "#,
        )?;
        let mut rows = stmt.query([])?;
        let mut publishes = Vec::new();
        while let Some(row) = rows.next()? {
            let key = MetadataKadOutboundPublishKey::from_storage_parts(
                row.get_ref(1)?.as_str()?,
                row.get(2)?,
            )
            .context("invalid Kad outbound publish key")?;
            publishes.push(MetadataKadOutboundPublish {
                file_hash: row.get(0)?,
                key,
                published_at_s: row.get(3)?,
                source_route: read_source_route(row)?,
            });
        }
        Ok(MetadataKadOutboundPublishSchedule { publishes })
    }

    /// Record a live keyword target deadline and retain the later deadline on a collision.
    pub fn record_kad_keyword_load_deferral(
        &self,
        deferral: MetadataKadKeywordLoadDeferral,
        now_s: i64,
    ) -> Result<()> {
        self.record_kad_keyword_load_deferral_bounded(
            deferral,
            now_s,
            KAD_KEYWORD_LOAD_DEFERRAL_LIMIT,
        )
    }

    fn record_kad_keyword_load_deferral_bounded(
        &self,
        deferral: MetadataKadKeywordLoadDeferral,
        now_s: i64,
        limit: usize,
    ) -> Result<()> {
        if deferral.deferred_until_s <= now_s {
            return Ok(());
        }
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        prune_kad_keyword_load_deferrals_in(&tx, now_s)?;
        let target = &deferral.target_node_id[..];
        let until = deferral.deferred_until_s;
        if tx.execute(
            "UPDATE kad_keyword_load_deferrals SET deferred_until_s = max(deferred_until_s, ?2)
             WHERE target_node_id = ?1",
            params![target, until],
        )? != 0
        {
            return tx.commit().map_err(Into::into);
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM kad_keyword_load_deferrals",
            [],
            |row| row.get(0),
        )?;
        if count >= i64::try_from(limit)? {
            let evicted = tx.execute(
                "DELETE FROM kad_keyword_load_deferrals WHERE target_node_id = (
                     SELECT target_node_id FROM kad_keyword_load_deferrals
                     WHERE (deferred_until_s, target_node_id) < (?2, ?1)
                     ORDER BY deferred_until_s, target_node_id LIMIT 1
                 )",
                params![target, until],
            )?;
            if evicted == 0 {
                return tx.commit().map_err(Into::into);
            }
        }
        tx.execute(
            "INSERT INTO kad_keyword_load_deferrals(target_node_id, deferred_until_s)
             VALUES (?1, ?2)",
            params![target, until],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Restore only live deadlines, removing expired rows before returning.
    pub fn load_kad_keyword_load_deferrals(
        &self,
        now_s: i64,
    ) -> Result<Vec<MetadataKadKeywordLoadDeferral>> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        prune_kad_keyword_load_deferrals_in(&tx, now_s)?;
        let deferrals = {
            let mut stmt = tx.prepare(
                "SELECT target_node_id, deferred_until_s FROM kad_keyword_load_deferrals
                 ORDER BY deferred_until_s DESC, target_node_id DESC LIMIT ?1",
            )?;
            let rows =
                stmt.query_map([i64::try_from(KAD_KEYWORD_LOAD_DEFERRAL_LIMIT)?], |row| {
                    Ok(MetadataKadKeywordLoadDeferral {
                        target_node_id: row.get(0)?,
                        deferred_until_s: row.get(1)?,
                    })
                })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        Ok(deferrals)
    }

    pub fn prune_kad_keyword_load_deferrals(&self, now_s: i64) -> Result<()> {
        let conn = self.connection()?;
        prune_kad_keyword_load_deferrals_in(&conn, now_s)
    }
}

fn prune_kad_keyword_load_deferrals_in(conn: &Connection, now_s: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM kad_keyword_load_deferrals WHERE deferred_until_s <= ?1",
        [now_s],
    )?;
    Ok(())
}

// One outbound keyword search carries at most three packets of 50 files.
const KAD_KEYWORD_BATCH_LIMIT: usize = 150;
const UPSERT_OUTBOUND_CLOCK: &str = r#"
INSERT INTO kad_outbound_publish_schedule(
    ed2k_hash, publish_kind, keyword, published_at_s, updated_at_s,
    source_route, source_ip, source_tcp_port, source_udp_port, buddy_ip, buddy_kad_port
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
ON CONFLICT(ed2k_hash, publish_kind, keyword) DO UPDATE SET
    published_at_s = excluded.published_at_s,
    updated_at_s = excluded.updated_at_s,
    source_route = excluded.source_route,
    source_ip = excluded.source_ip,
    source_tcp_port = excluded.source_tcp_port,
    source_udp_port = excluded.source_udp_port,
    buddy_ip = excluded.buddy_ip,
    buddy_kad_port = excluded.buddy_kad_port
"#;
const DELETE_OUTBOUND_CLOCK: &str = "DELETE FROM kad_outbound_publish_schedule
    WHERE ed2k_hash = ?1 AND publish_kind = ?2 AND keyword = ?3";

fn upsert_outbound_clock(
    stmt: &mut rusqlite::Statement<'_>,
    file_hash: &[u8],
    key: &MetadataKadOutboundPublishKey,
    published_at_s: i64,
    updated_at_s: i64,
    route: Option<MetadataKadSourceRoute>,
) -> Result<()> {
    let (kind, keyword) = key.storage_parts();
    let (mode, buddy_ip, buddy_port) = match route.map(|r| r.reachability) {
        None => (None, None, None),
        Some(MetadataKadSourceReachability::Open) => (Some("open"), None, None),
        Some(MetadataKadSourceReachability::DirectUdpCallback) => (Some("direct_udp"), None, None),
        Some(MetadataKadSourceReachability::BuddyRelay {
            buddy_ip,
            buddy_kad_port,
        }) => (
            Some("buddy"),
            Some(u32::from(buddy_ip)),
            Some(buddy_kad_port),
        ),
    };
    stmt.execute(params![
        file_hash,
        kind,
        keyword,
        published_at_s,
        updated_at_s,
        mode,
        route.and_then(|r| r.public_ip).map(u32::from),
        route.map(|r| r.tcp_port),
        route.map(|r| r.udp_port),
        buddy_ip,
        buddy_port,
    ])?;
    Ok(())
}

pub(crate) fn delete_kad_outbound_publish_in(
    conn: &Connection,
    file_hash: &[u8],
    key: &MetadataKadOutboundPublishKey,
) -> Result<()> {
    let (kind, keyword) = key.storage_parts();
    conn.prepare_cached(DELETE_OUTBOUND_CLOCK)?
        .execute(params![file_hash, kind, keyword])?;
    Ok(())
}

fn ensure_kad_publish_reconciliation_active(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    // WHY: An unstarted or finished pass must not prune against an empty set.
    let active = tx
        .prepare_cached(
            "SELECT EXISTS (
                SELECT 1 FROM temp.kad_publish_reconciliation_seen WHERE family = -1 AND row_id = 0
             )",
        )?
        .query_row([], |row| row.get::<_, bool>(0))?;
    anyhow::ensure!(active, "Kad publish reconciliation is not active");
    Ok(())
}

fn upsert_kad_publish_reconciliation_row(
    tx: &rusqlite::Transaction<'_>,
    change: &MetadataKadPublishChange,
) -> Result<(MetadataKadPublishFamily, i64)> {
    // WHY: An unchanged upsert need not write anything. Look up its real row ID
    // by the same physical key so it is still marked for this reconciliation.
    let (family, id) = match change {
        MetadataKadPublishChange::UpsertKeyword(publish) => {
            upsert_kad_keyword_publish(tx, publish)?;
            let id = tx
                .prepare_cached(
                    "SELECT id FROM kad_keyword_publishes
                     WHERE target_node_id = ?1 AND ed2k_hash = ?2 AND size_bytes = ?3",
                )?
                .query_row(
                    params![
                        decode_fixed_hex(
                            &publish.target_node_id,
                            16,
                            "Kad keyword target node ID"
                        )?,
                        decode_fixed_hex(&publish.file_hash, 16, "Kad keyword file hash")?,
                        publish.size_bytes.to_be_bytes().as_slice(),
                    ],
                    |row| row.get(0),
                )?;
            (MetadataKadPublishFamily::Keyword, id)
        }
        MetadataKadPublishChange::UpsertSource(publish) => {
            upsert_kad_source_publish(tx, publish)?;
            let id = tx
                .prepare_cached(
                    "SELECT id FROM kad_source_publishes
                     WHERE target_node_id = ?1 AND source_ip = ?2
                       AND source_tcp_port = ?3 AND source_udp_port = ?4",
                )?
                .query_row(
                    params![
                        decode_fixed_hex(&publish.target_node_id, 16, "Kad source target node ID")?,
                        publish.source_ip,
                        i64::from(publish.source_tcp_port),
                        i64::from(publish.source_udp_port),
                    ],
                    |row| row.get(0),
                )?;
            (MetadataKadPublishFamily::Source, id)
        }
        MetadataKadPublishChange::UpsertNote(publish) => {
            upsert_kad_note_publish(tx, publish)?;
            let id = tx
                .prepare_cached(
                    "SELECT id FROM kad_note_publishes
                     WHERE target_node_id = ?1 AND publisher_id = ?2 AND publisher_ip = ?3",
                )?
                .query_row(
                    params![
                        decode_fixed_hex(&publish.target_node_id, 16, "Kad note target node ID")?,
                        decode_fixed_hex(&publish.publisher_id, 16, "Kad note publisher ID")?,
                        publish.publisher_ip,
                    ],
                    |row| row.get(0),
                )?;
            (MetadataKadPublishFamily::Note, id)
        }
        _ => anyhow::bail!("Kad publish reconciliation pages only accept upserts"),
    };
    Ok((family, id))
}

fn upsert_kad_keyword_publish(
    tx: &rusqlite::Transaction<'_>,
    publish: &MetadataKadKeywordPublish,
) -> Result<()> {
    let file_hash = decode_fixed_hex(&publish.file_hash, 16, "Kad keyword file hash")?;
    let known_file_id = known_file_id_by_hash(tx, &file_hash)?;
    tx.prepare_cached(
        r#"
        INSERT INTO kad_keyword_publishes(
            target_node_id, ed2k_hash, known_file_id, raw_tags, load, valid,
            observed_at_s, size_bytes, publisher_observations
        )
        VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)
        ON CONFLICT(target_node_id, ed2k_hash, size_bytes) DO UPDATE SET
            known_file_id = excluded.known_file_id,
            raw_tags = excluded.raw_tags,
            load = excluded.load,
            valid = excluded.valid,
            observed_at_s = excluded.observed_at_s,
            publisher_observations = excluded.publisher_observations
        WHERE known_file_id IS NOT excluded.known_file_id
           OR raw_tags IS NOT excluded.raw_tags
           OR load IS NOT excluded.load
           OR valid IS NOT excluded.valid
           OR observed_at_s IS NOT excluded.observed_at_s
           OR publisher_observations IS NOT excluded.publisher_observations
        "#,
    )?
    .execute(params![
        decode_fixed_hex(&publish.target_node_id, 16, "Kad keyword target node ID")?,
        file_hash,
        known_file_id,
        publish.raw_tags,
        publish.load.map(i64::from),
        publish.observed_at_s,
        publish.size_bytes.to_be_bytes().as_slice(),
        publish.publisher_observations,
    ])?;
    Ok(())
}

fn upsert_kad_source_publish(
    tx: &rusqlite::Transaction<'_>,
    publish: &MetadataKadSourcePublish,
) -> Result<()> {
    tx.prepare_cached(
        r#"
        INSERT INTO kad_source_publishes(
            target_node_id, publisher_id, ed2k_hash, source_ip, source_tcp_port,
            source_udp_port, raw_tags, load, valid, observed_at_s
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)
        ON CONFLICT(target_node_id, source_ip, source_tcp_port, source_udp_port) DO UPDATE SET
            publisher_id = excluded.publisher_id,
            ed2k_hash = excluded.ed2k_hash,
            raw_tags = excluded.raw_tags,
            load = excluded.load,
            valid = excluded.valid,
            observed_at_s = excluded.observed_at_s
        WHERE publisher_id IS NOT excluded.publisher_id
           OR ed2k_hash IS NOT excluded.ed2k_hash
           OR raw_tags IS NOT excluded.raw_tags
           OR load IS NOT excluded.load
           OR valid IS NOT excluded.valid
           OR observed_at_s IS NOT excluded.observed_at_s
        "#,
    )?
    .execute(params![
        decode_fixed_hex(&publish.target_node_id, 16, "Kad source target node ID")?,
        decode_fixed_hex(&publish.publisher_id, 16, "Kad source publisher ID")?,
        decode_fixed_hex(&publish.file_hash, 16, "Kad source file hash")?,
        publish.source_ip,
        i64::from(publish.source_tcp_port),
        i64::from(publish.source_udp_port),
        publish.raw_tags,
        publish.load.map(i64::from),
        publish.observed_at_s,
    ])?;
    Ok(())
}

fn upsert_kad_note_publish(
    tx: &rusqlite::Transaction<'_>,
    publish: &MetadataKadNotePublish,
) -> Result<()> {
    tx.prepare_cached(
        r#"
        INSERT INTO kad_note_publishes(
            target_node_id, publisher_id, publisher_ip, ed2k_hash, raw_tags, load, valid,
            observed_at_s
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)
        ON CONFLICT(target_node_id, publisher_id, publisher_ip) DO UPDATE SET
            ed2k_hash = excluded.ed2k_hash,
            raw_tags = excluded.raw_tags,
            load = excluded.load,
            valid = excluded.valid,
            observed_at_s = excluded.observed_at_s
        WHERE ed2k_hash IS NOT excluded.ed2k_hash
           OR raw_tags IS NOT excluded.raw_tags
           OR load IS NOT excluded.load
           OR valid IS NOT excluded.valid
           OR observed_at_s IS NOT excluded.observed_at_s
        "#,
    )?
    .execute(params![
        decode_fixed_hex(&publish.target_node_id, 16, "Kad note target node ID")?,
        decode_fixed_hex(&publish.publisher_id, 16, "Kad note publisher ID")?,
        publish.publisher_ip,
        optional_fixed_hex(publish.file_hash.as_deref(), 16, "Kad note file hash")?,
        publish.raw_tags,
        publish.load.map(i64::from),
        publish.observed_at_s,
    ])?;
    Ok(())
}

fn delete_kad_publish(tx: &rusqlite::Transaction<'_>, key: &MetadataKadPublishKey) -> Result<()> {
    match key {
        MetadataKadPublishKey::Keyword {
            target_node_id,
            file_hash,
            size_bytes,
        } => {
            tx.prepare_cached(
                "DELETE FROM kad_keyword_publishes
                 WHERE target_node_id = ?1 AND ed2k_hash = ?2 AND size_bytes = ?3",
            )?
            .execute(params![
                decode_fixed_hex(target_node_id, 16, "Kad keyword target node ID")?,
                decode_fixed_hex(file_hash, 16, "Kad keyword file hash")?,
                size_bytes.to_be_bytes().as_slice(),
            ])?;
        }
        MetadataKadPublishKey::Source {
            target_node_id,
            source_ip,
            source_tcp_port,
            source_udp_port,
        } => {
            tx.prepare_cached(
                "DELETE FROM kad_source_publishes
                 WHERE target_node_id = ?1 AND source_ip = ?2
                   AND source_tcp_port = ?3 AND source_udp_port = ?4",
            )?
            .execute(params![
                decode_fixed_hex(target_node_id, 16, "Kad source target node ID")?,
                source_ip,
                i64::from(*source_tcp_port),
                i64::from(*source_udp_port),
            ])?;
        }
        MetadataKadPublishKey::Note {
            target_node_id,
            publisher_id,
            publisher_ip,
        } => {
            tx.prepare_cached(
                "DELETE FROM kad_note_publishes
                 WHERE target_node_id = ?1 AND publisher_id = ?2 AND publisher_ip = ?3",
            )?
            .execute(params![
                decode_fixed_hex(target_node_id, 16, "Kad note target node ID")?,
                decode_fixed_hex(publisher_id, 16, "Kad note publisher ID")?,
                publisher_ip,
            ])?;
        }
    }
    Ok(())
}

fn known_file_id_by_hash(tx: &rusqlite::Transaction<'_>, file_hash: &[u8]) -> Result<Option<i64>> {
    tx.query_row(
        "SELECT id FROM known_files WHERE ed2k_hash = ?1",
        params![file_hash],
        |row| row.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn load_keyword_publishes(conn: &rusqlite::Connection) -> Result<Vec<MetadataKadKeywordPublish>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT lower(hex(target_node_id)), lower(hex(ed2k_hash)), raw_tags, load, observed_at_s, size_bytes, publisher_observations
        FROM kad_keyword_publishes
        WHERE valid = 1
        ORDER BY observed_at_s, id
        "#,
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(MetadataKadKeywordPublish {
            size_bytes: u64::from_be_bytes(row.get::<_, [u8; 8]>(5)?),
            target_node_id: row.get(0)?,
            file_hash: row.get(1)?,
            raw_tags: row.get(2)?,
            load: row.get::<_, Option<u8>>(3)?,
            observed_at_s: row.get(4)?,
            publisher_observations: row.get(6)?,
        })
    })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn load_source_publishes(conn: &rusqlite::Connection) -> Result<Vec<MetadataKadSourcePublish>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT lower(hex(target_node_id)), lower(hex(publisher_id)), lower(hex(ed2k_hash)),
               source_ip, source_tcp_port, source_udp_port, raw_tags, load, observed_at_s
        FROM kad_source_publishes
        WHERE valid = 1
        ORDER BY observed_at_s, id
        "#,
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(MetadataKadSourcePublish {
            target_node_id: row.get(0)?,
            publisher_id: row.get(1)?,
            file_hash: row.get(2)?,
            source_ip: row.get(3)?,
            source_tcp_port: row.get::<_, u16>(4)?,
            source_udp_port: row.get::<_, u16>(5)?,
            raw_tags: row.get(6)?,
            load: row.get::<_, Option<u8>>(7)?,
            observed_at_s: row.get(8)?,
        })
    })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn load_note_publishes(conn: &rusqlite::Connection) -> Result<Vec<MetadataKadNotePublish>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT lower(hex(target_node_id)), lower(hex(publisher_id)), publisher_ip,
               CASE WHEN ed2k_hash IS NULL THEN NULL ELSE lower(hex(ed2k_hash)) END,
               raw_tags, load, observed_at_s
        FROM kad_note_publishes
        WHERE valid = 1
        ORDER BY observed_at_s, id
        "#,
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(MetadataKadNotePublish {
            target_node_id: row.get(0)?,
            publisher_id: row.get(1)?,
            publisher_ip: row.get(2)?,
            file_hash: row.get(3)?,
            raw_tags: row.get(4)?,
            load: row.get::<_, Option<u8>>(5)?,
            observed_at_s: row.get(6)?,
        })
    })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn optional_fixed_hex(
    value: Option<&str>,
    byte_len: usize,
    label: &str,
) -> Result<Option<Vec<u8>>> {
    value
        .filter(|value| !value.trim().is_empty())
        .map(|value| decode_fixed_hex(value, byte_len, label))
        .transpose()
}

#[cfg(test)]
mod delta_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MetadataStore;

    #[test]
    fn kad_publish_cache_roundtrips_all_families() {
        let store = MetadataStore::in_memory().unwrap();
        let cache = MetadataKadPublishCache {
            keyword_publishes: vec![MetadataKadKeywordPublish {
                size_bytes: 0,
                target_node_id: "00112233445566778899aabbccddeeff".to_string(),
                file_hash: "11112222333344445555666677778888".to_string(),
                raw_tags: b"keyword-tags".to_vec(),
                publisher_observations: vec![1, 2, 3],
                load: Some(2),
                observed_at_s: 10,
            }],
            source_publishes: vec![MetadataKadSourcePublish {
                target_node_id: "22222222333333334444444455555555".to_string(),
                publisher_id: "aaaaaaaaaaaabbbbbbbbbbbbcccccccc".to_string(),
                file_hash: "99999999888888887777777766666666".to_string(),
                source_ip: "192.0.2.44".to_string(),
                source_tcp_port: 4662,
                source_udp_port: 4672,
                raw_tags: b"source-tags".to_vec(),
                load: Some(3),
                observed_at_s: 20,
            }],
            note_publishes: vec![MetadataKadNotePublish {
                target_node_id: "33333333444444445555555566666666".to_string(),
                publisher_id: "bbbbbbbbbbbbccccccccccccdddddddd".to_string(),
                publisher_ip: "192.0.2.45".to_string(),
                file_hash: Some("1234567890abcdef1234567890abcdef".to_string()),
                raw_tags: "Zażółć note".as_bytes().to_vec(),
                load: Some(4),
                observed_at_s: 30,
            }],
        };

        store.replace_kad_publish_cache(&cache).unwrap();

        store.connection().unwrap().execute_batch(
            "CREATE TEMP TRIGGER keep_keyword BEFORE DELETE ON main.kad_keyword_publishes BEGIN SELECT RAISE(ABORT,'unchanged keyword deleted'); END;
             CREATE TEMP TRIGGER keep_source BEFORE DELETE ON main.kad_source_publishes BEGIN SELECT RAISE(ABORT,'unchanged source deleted'); END;
             CREATE TEMP TRIGGER keep_note BEFORE DELETE ON main.kad_note_publishes BEGIN SELECT RAISE(ABORT,'unchanged note deleted'); END;"
        ).unwrap();
        store.replace_kad_publish_cache(&cache).unwrap();

        assert_eq!(store.load_kad_publish_cache().unwrap(), cache);
    }

    #[test]
    fn replacing_kad_publish_cache_deletes_stale_rows() {
        let store = MetadataStore::in_memory().unwrap();
        store
            .replace_kad_publish_cache(&MetadataKadPublishCache {
                keyword_publishes: vec![MetadataKadKeywordPublish {
                    size_bytes: 0,
                    target_node_id: "00112233445566778899aabbccddeeff".to_string(),
                    file_hash: "11112222333344445555666677778888".to_string(),
                    raw_tags: Vec::new(),
                    publisher_observations: Vec::new(),
                    load: None,
                    observed_at_s: 1,
                }],
                source_publishes: Vec::new(),
                note_publishes: Vec::new(),
            })
            .unwrap();
        store
            .replace_kad_publish_cache(&MetadataKadPublishCache::default())
            .unwrap();

        assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 0);
    }

    #[test]
    fn kad_outbound_publish_schedule_upserts_and_loads() {
        let store = MetadataStore::in_memory().unwrap();
        let keyword = MetadataKadOutboundPublishKey::Keyword(
            MetadataKadOutboundKeyword::new("ubuntu").unwrap(),
        );
        store
            .upsert_kad_outbound_publish(
                &MetadataKadOutboundPublish {
                    file_hash: "11112222333344445555666677778888".to_string(),
                    key: keyword.clone(),
                    published_at_s: 10,
                    source_route: None,
                },
                11,
            )
            .unwrap();
        store
            .upsert_kad_outbound_publish(
                &MetadataKadOutboundPublish {
                    file_hash: "11112222333344445555666677778888".to_string(),
                    key: keyword.clone(),
                    published_at_s: 20,
                    source_route: None,
                },
                21,
            )
            .unwrap();
        store
            .upsert_kad_outbound_publish(
                &MetadataKadOutboundPublish {
                    file_hash: "99992222333344445555666677778888".to_string(),
                    key: MetadataKadOutboundPublishKey::Source,
                    published_at_s: 30,
                    source_route: None,
                },
                31,
            )
            .unwrap();

        assert_eq!(
            store.load_kad_outbound_publish_schedule().unwrap(),
            MetadataKadOutboundPublishSchedule {
                publishes: vec![
                    MetadataKadOutboundPublish {
                        file_hash: "11112222333344445555666677778888".to_string(),
                        key: keyword,
                        published_at_s: 20,
                        source_route: None,
                    },
                    MetadataKadOutboundPublish {
                        file_hash: "99992222333344445555666677778888".to_string(),
                        key: MetadataKadOutboundPublishKey::Source,
                        published_at_s: 30,
                        source_route: None,
                    },
                ],
            }
        );
    }

    #[test]
    fn kad_keyword_batch_validates_and_roundtrips_a_full_admission() -> Result<()> {
        let store = MetadataStore::in_memory()?;
        let word = MetadataKadOutboundKeyword::new("archive").unwrap();
        let hashes: Vec<_> = (1..=151).map(|i| format!("{i:032x}")).collect();
        let full = &hashes[..150];
        store.upsert_kad_keyword_batch(full, &word, 10, 11)?;
        store.upsert_kad_keyword_batch(full, &word, 20, 21)?;
        store.upsert_kad_keyword_batch(&[], &word, 30, 31)?;
        store.delete_kad_keyword_batch(&[], &word)?;
        let invalid = [hashes[0].clone(), "invalid".to_owned()];
        for rejected in [hashes.as_slice(), invalid.as_slice()] {
            assert!(
                store
                    .upsert_kad_keyword_batch(rejected, &word, 30, 31)
                    .is_err()
            );
            assert!(store.delete_kad_keyword_batch(rejected, &word).is_err());
        }
        let rows = store.load_kad_outbound_publish_schedule()?.publishes;
        let key = MetadataKadOutboundPublishKey::Keyword(word.clone());
        assert_eq!(rows.len(), full.len());
        for (row, hash) in rows.iter().zip(full) {
            assert_eq!(&row.file_hash, hash);
            assert_eq!(row.key, key);
            assert_eq!(row.published_at_s, 20);
            assert_eq!(row.source_route, None);
        }
        store.delete_kad_keyword_batch(full, &word)?;
        assert!(
            store
                .load_kad_outbound_publish_schedule()?
                .publishes
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn kad_keyword_batch_rolls_back_midway_on_insert_and_delete() -> Result<()> {
        let store = MetadataStore::in_memory()?;
        let word = MetadataKadOutboundKeyword::new("archive").unwrap();
        let sibling = MetadataKadOutboundKeyword::new("sample").unwrap();
        let hashes: Vec<_> = (1..=3).map(|i| format!("{i:032x}")).collect();
        store.upsert_kad_keyword_batch(&hashes, &sibling, 1, 2)?;
        store.upsert_kad_outbound_publish(
            &MetadataKadOutboundPublish {
                file_hash: hashes[0].clone(),
                key: MetadataKadOutboundPublishKey::Source,
                published_at_s: 3,
                source_route: None,
            },
            4,
        )?;
        let siblings = store.load_kad_outbound_publish_schedule()?;
        store.connection()?.execute_batch(
            "CREATE TEMP TRIGGER reject_insert BEFORE INSERT ON main.kad_outbound_publish_schedule
             WHEN NEW.ed2k_hash = X'00000000000000000000000000000002' AND NEW.published_at_s = 10
             BEGIN SELECT RAISE(ABORT, 'second insert'); END;",
        )?;
        let error = store
            .upsert_kad_keyword_batch(&hashes, &word, 10, 11)
            .unwrap_err();
        assert!(error.to_string().contains("second insert"));
        assert_eq!(store.load_kad_outbound_publish_schedule()?, siblings);

        store.connection()?.execute_batch(
            "CREATE TEMP TRIGGER reject_delete BEFORE DELETE ON main.kad_outbound_publish_schedule
             WHEN OLD.ed2k_hash = X'00000000000000000000000000000002' AND OLD.published_at_s = 11
             BEGIN SELECT RAISE(ABORT, 'second delete'); END;",
        )?;
        store.upsert_kad_keyword_batch(&hashes, &word, 11, 12)?;
        let admitted = store.load_kad_outbound_publish_schedule()?;
        let error = store.delete_kad_keyword_batch(&hashes, &word).unwrap_err();
        assert!(error.to_string().contains("second delete"));
        assert_eq!(store.load_kad_outbound_publish_schedule()?, admitted);
        // A subsequent successful admission replaces the faulted clock.
        store.upsert_kad_keyword_batch(&hashes, &word, 12, 13)?;
        store.delete_kad_keyword_batch(&hashes, &word)?;
        assert_eq!(store.load_kad_outbound_publish_schedule()?, siblings);
        Ok(())
    }

    #[test]
    fn source_snapshot_is_replaced_with_its_clock_and_rejected_for_other_kinds() {
        use MetadataKadSourceReachability::{BuddyRelay, DirectUdpCallback, Open};
        let store = MetadataStore::in_memory().unwrap();
        let mut clock = MetadataKadOutboundPublish {
            file_hash: "99992222333344445555666677778888".to_string(),
            key: MetadataKadOutboundPublishKey::Source,
            published_at_s: 10,
            source_route: None,
        };
        let buddy = BuddyRelay {
            buddy_ip: "203.0.113.7".parse().unwrap(),
            buddy_kad_port: 4680,
        };
        for reachability in [buddy, DirectUdpCallback, Open] {
            clock.source_route = Some(MetadataKadSourceRoute {
                public_ip: (reachability != Open).then_some("192.0.2.50".parse().unwrap()),
                tcp_port: 4662,
                udp_port: 53001,
                reachability,
            });
            clock.published_at_s += 1;
            store.upsert_kad_outbound_publish(&clock, 20).unwrap();
            let loaded = store.load_kad_outbound_publish_schedule().unwrap();
            assert_eq!(loaded.publishes.as_slice(), std::slice::from_ref(&clock));
        }
        clock.key = MetadataKadOutboundPublishKey::Notes;
        assert!(store.upsert_kad_outbound_publish(&clock, 21).is_err());
        let db = store.connection().unwrap();
        for invalid in [
            "source_tcp_port = 0",
            "source_udp_port = 65536",
            "source_route = 'buddy'",
            "buddy_ip = 1",
            "source_route = NULL",
        ] {
            assert!(
                db.execute(
                    &format!("UPDATE kad_outbound_publish_schedule SET {invalid}"),
                    []
                )
                .is_err()
            );
        }
    }

    #[test]
    fn kad_outbound_publish_schedule_sql_and_rust_agree_on_key_shape() {
        let store = MetadataStore::in_memory().unwrap();
        let connection = store.connection().unwrap();
        let hash = [0x32_u8; 16];
        for text in ["", " ", "\0", "\0edge", "café"] {
            let keyword = MetadataKadOutboundKeyword::new(text);
            assert_eq!(
                keyword.as_ref().map(MetadataKadOutboundKeyword::as_str),
                (!text.is_empty()).then_some(text)
            );
            for (kind, accepted) in [
                ("keyword", keyword.is_some()),
                ("source", text.is_empty()),
                ("notes", text.is_empty()),
                ("invalid", false),
            ] {
                let result = connection.execute(
                    "INSERT INTO kad_outbound_publish_schedule
                     (ed2k_hash, publish_kind, keyword, published_at_s, updated_at_s)
                     VALUES (?1, ?2, ?3, 10, 10)",
                    params![&hash[..], kind, text],
                );
                if accepted {
                    assert_eq!(result.unwrap(), 1, "{kind} with {text:?}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(rusqlite::Error::SqliteFailure(error, _))
                                if error.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
                        ),
                        "{kind} with {text:?}"
                    );
                }
            }
        }
        drop(connection);
        let persisted = store.load_kad_outbound_publish_schedule().unwrap();
        let keywords: Vec<_> = persisted
            .publishes
            .iter()
            .filter_map(|publish| match &publish.key {
                MetadataKadOutboundPublishKey::Keyword(keyword) => Some(keyword.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(keywords, ["\0", "\0edge", " ", "café"]);
        assert_eq!(persisted.publishes.len(), 6);
    }

    #[test]
    fn kad_keyword_load_deferrals_keep_the_longest_deadlines_within_capacity() {
        let store = MetadataStore::in_memory().unwrap();
        let deadline = |target, ends| MetadataKadKeywordLoadDeferral {
            target_node_id: [target; 16],
            deferred_until_s: ends,
        };
        let write = |target, ends| {
            store
                .record_kad_keyword_load_deferral_bounded(deadline(target, ends), 10, 2)
                .unwrap();
        };
        write(1, 20);
        write(2, 30);
        write(3, 15);
        assert_eq!(
            store.load_kad_keyword_load_deferrals(10).unwrap(),
            [deadline(2, 30), deadline(1, 20)],
        );
        write(3, 20);
        write(3, 25);
        write(3, 11);
        write(4, 10); // equality has already expired
        assert_eq!(
            store.load_kad_keyword_load_deferrals(10).unwrap(),
            [deadline(2, 30), deadline(3, 25)],
        );
        store.prune_kad_keyword_load_deferrals(25).unwrap();
        assert_eq!(
            store.load_kad_keyword_load_deferrals(10).unwrap(),
            [deadline(2, 30)]
        );
        assert!(
            store
                .load_kad_keyword_load_deferrals(30)
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .load_kad_keyword_load_deferrals(10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn kad_keyword_load_deferrals_sql_requires_canonical_target_and_expiry() {
        let store = MetadataStore::in_memory().unwrap();
        let connection = store.connection().unwrap();
        for (target, expiry) in [(&[0_u8; 15][..], 100), (&[0_u8; 16][..], 0)] {
            assert!(connection.execute(
                "INSERT INTO kad_keyword_load_deferrals(target_node_id, deferred_until_s) VALUES (?1, ?2)",
                params![target, expiry],
            ).is_err());
        }
    }
}
