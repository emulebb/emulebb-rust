//! Durable root-loss state and scan admission, independent of filesystem I/O.

use std::path::Path;

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use crate::{MetadataStore, NativePath};

/// Evidence captured before walking a root. The scan must use the same ignore
/// policy and cannot publish membership after a newer watcher loss or withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataRootScanWatermark {
    pub(crate) root_id: i64,
    pub(crate) watch_loss_revision: i64,
    pub(crate) scan_revision: i64,
    pub(crate) admission_revision: i64,
    pub(crate) ignore_rules_revision: u64,
}

/// The root's admission, loss or scan revision changed during the walk.
#[derive(Debug)]
pub struct RootScanSuperseded;
impl std::fmt::Display for RootScanSuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a newer root change or completed scan superseded this scan")
    }
}
impl std::error::Error for RootScanSuperseded {}

impl MetadataRootScanWatermark {
    pub fn ignore_rules_revision(&self) -> u64 {
        self.ignore_rules_revision
    }
}

#[cfg(test)]
mod tests;

impl MetadataStore {
    /// Read the active root incarnation and its committed scan revision.
    /// Calendar time is presentation only: scans can complete in the same second.
    pub fn shared_root_scan_completion(&self, root: &Path) -> Result<Option<(i64, i64)>> {
        let native = NativePath::from(root);
        self.connection()?
            .query_row(
                "SELECT r.id,r.scan_revision FROM shared_directory_roots r
             JOIN local_paths p ON p.id=r.path_id
             WHERE p.platform=?1 AND p.native_path=?2 AND r.enabled=1 AND r.deleted_at_s IS NULL",
                params![NativePath::platform(), native.storage_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Capture the root identity, loss, scan and admission revisions before walking it.
    pub fn shared_root_scan_watermark(&self, root: &Path) -> Result<MetadataRootScanWatermark> {
        let native = NativePath::from(root);
        let conn = self.connection()?;
        let ignore_rules_revision = self.shared_ignore_rules_revision();
        Ok(conn.query_row(
            "SELECT r.id,r.watch_loss_revision,r.scan_revision,r.admission_revision FROM shared_directory_roots r
             JOIN local_paths p ON p.id=r.path_id
             WHERE p.platform=?1 AND p.native_path=?2 AND r.enabled=1 AND r.deleted_at_s IS NULL",
            params![NativePath::platform(), native.storage_bytes()],
            |row| {
                Ok(MetadataRootScanWatermark {
                    root_id: row.get(0)?,
                    watch_loss_revision: row.get(1)?,
                    scan_revision: row.get(2)?,
                    admission_revision: row.get(3)?,
                    ignore_rules_revision,
                })
            },
        )?)
    }

    /// Capture only an active, enabled watch whose durable loss needs repair.
    pub fn watched_root_recovery_watermark(
        &self,
        id: i64,
        root: &Path,
    ) -> Result<MetadataRootScanWatermark> {
        let conn = self.connection()?;
        watched_root_recovery_watermark_on_connection(
            &conn,
            id,
            root,
            self.shared_ignore_rules_revision(),
        )
    }

    /// Record one coalesced loss episode for an active immutable root ID.
    /// Missing or retired roots stay retired; no path-based replacement is used.
    pub fn mark_library_root_scan_required(&self, id: i64) -> Result<bool> {
        Ok(self.connection()?.execute(
            "UPDATE shared_directory_roots SET scan_required=1,
             watch_loss_revision=CASE WHEN watch_loss_revision<9223372036854775807
                THEN watch_loss_revision+1 ELSE watch_loss_revision END
             WHERE id=?1 AND enabled=1 AND deleted_at_s IS NULL",
            [id],
        )? == 1)
    }
}

pub(crate) fn watched_root_recovery_watermark_on_connection(
    conn: &rusqlite::Connection,
    id: i64,
    root: &Path,
    ignore_rules_revision: u64,
) -> Result<MetadataRootScanWatermark> {
    let native = NativePath::from(root);
    conn.query_row(
        "SELECT r.watch_loss_revision,r.scan_revision,r.admission_revision FROM shared_directory_roots r
         JOIN local_paths p ON p.id=r.path_id
         WHERE r.id=?1 AND p.platform=?2 AND p.native_path=?3
           AND r.enabled=1 AND r.deleted_at_s IS NULL AND r.watch_enabled=1
           AND r.scan_required=1 AND r.watch_loss_revision<9223372036854775807",
        params![id, NativePath::platform(), native.storage_bytes()],
        |row| {
            Ok(MetadataRootScanWatermark {
                root_id: id,
                watch_loss_revision: row.get(0)?,
                scan_revision: row.get(1)?,
                admission_revision: row.get(2)?,
                ignore_rules_revision,
            })
        },
    )
    .map_err(Into::into)
}
