//! Typed custom overrides and checked saved-revision CAS.
use anyhow::{Context, Result, ensure};
use emulebb_settings::product::{
    SavedSettings, SettingKey, SettingsEdit, SettingsError, SettingsRevision, ValidationCode,
    ValidationIssue,
};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{fmt, path::Path, sync::Arc};

use crate::NativePath;

/// Validate the actual native transfer directories without touching the filesystem.
pub fn validate_settings_storage_paths(
    profile: &Path,
    incoming: &Path,
    temp: &Path,
) -> Result<(), SettingsError> {
    let mut issues = Vec::new();
    for (key, value) in [
        ("storage.incomingDirectory", incoming),
        ("storage.tempDirectory", temp),
    ] {
        if !NativePath::fits_storage_byte_limit(&NativePath::resolve_profile_relative(
            profile, value,
        )) {
            issues.push(ValidationIssue {
                key: SettingKey::parse(key)?,
                code: ValidationCode::InvalidValue,
                message: "Resolved storage directory exceeds 65,536 native bytes.",
            });
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(SettingsError::Validation(issues))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataAppSettings {
    pub revision: SettingsRevision,
    pub saved: SavedSettings,
}

/// A validated edit and its exact persisted bytes, bound to its source store.
pub struct PreparedAppSettings {
    store: crate::MetadataStore,
    expected: SettingsRevision,
    snapshot: MetadataAppSettings,
    document: String,
    clear_nat_port_hints: bool,
}

impl PreparedAppSettings {
    pub fn snapshot(&self) -> &MetadataAppSettings {
        &self.snapshot
    }

    /// A successful commit invalidates port snapshots from the running network.
    pub fn clears_nat_port_hints(&self) -> bool {
        self.clear_nat_port_hints
    }
}

#[derive(Debug)]
pub enum MetadataSettingsWriteError {
    Conflict { actual: SettingsRevision },
    CommitUncertain(rusqlite::Error),
}
impl fmt::Display for MetadataSettingsWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {..}=>f.write_str("Saved settings changed; read the latest revision."),
            Self::CommitUncertain(_)=>f.write_str("Settings commit outcome is uncertain; reload authoritative state before another write."),
        }
    }
}
impl std::error::Error for MetadataSettingsWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CommitUncertain(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) fn seed(conn: &Connection, saved: &SavedSettings) -> Result<()> {
    let document = String::from_utf8(saved.resolved()?.to_overrides_json_bytes()?)?;
    conn.execute(
        "INSERT INTO app_settings(id,revision,overrides_json) VALUES(1,?1,?2)",
        params![SettingsRevision::INITIAL.get(), document],
    )?;
    Ok(())
}

fn read(conn: &Connection) -> Result<MetadataAppSettings> {
    let mut snapshot = read_document(conn)?;
    snapshot.saved = snapshot
        .saved
        .resolved()
        .context("invalid resolved settings document")?;
    Ok(snapshot)
}

pub(crate) fn remembers_kad_buddies(conn: &Connection) -> Result<bool> {
    Ok(read_document(conn)?
        .saved
        .network
        .remember_kad_buddies
        .value)
}

pub(crate) fn permits_nat_port_hints(conn: &Connection) -> Result<bool> {
    let saved = read_document(conn)?.saved;
    let network = &saved.network;
    Ok(network.nat.enabled.value
        && !network.p2p.forwarded_port_source.value.is_external()
        && network.nat.external_ip_override.value.is_none()
        && network.p2p.tcp_port.value != network.p2p.udp_port.value
        && !saved.security.vpn_guard.mode.value.is_blocking())
}

fn nat_hint_settings_changed(before: &SavedSettings, after: &SavedSettings) -> bool {
    before.network.p2p != after.network.p2p
        || before.network.nat != after.network.nat
        || before.security.vpn_guard != after.security.vpn_guard
        || before.network.ed2k_enabled != after.network.ed2k_enabled
        || before.network.kad_enabled != after.network.kad_enabled
        || before.network.public_stun != after.network.public_stun
}

fn read_document(conn: &Connection) -> Result<MetadataAppSettings> {
    let (revision, document) = conn.query_row(
        "SELECT revision,overrides_json FROM app_settings WHERE id=1",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
    )?;
    Ok(MetadataAppSettings {
        revision: SettingsRevision::from_i64(revision)?,
        saved: SavedSettings::decode_overrides(document.as_bytes())
            .context("invalid saved settings overrides")?,
    })
}

impl crate::MetadataStore {
    /// Capture document and revision in one statement. Default resolution is
    /// read-only: it neither rewrites the document nor advances its revision.
    /// Missing or invalid documents are errors, never defaults or repaired rows.
    pub fn load_app_settings(&self) -> Result<MetadataAppSettings> {
        read(&*self.connection()?)
    }

    /// Runtime callers use the shared persistence owner and a captured CAS
    /// token. Ok means the candidate and its next revision committed together.
    pub fn compare_and_set_app_settings(
        &self,
        expected: SettingsRevision,
        edit: &SettingsEdit,
        profile: &Path,
    ) -> Result<MetadataAppSettings> {
        let prepared = self.prepare_app_settings(expected, edit, profile)?;
        self.commit_app_settings(&prepared)?;
        Ok(prepared.snapshot)
    }

    /// Capture the candidate before runtime application and reply preflight.
    pub fn prepare_app_settings(
        &self,
        expected: SettingsRevision,
        edit: &SettingsEdit,
        profile: &Path,
    ) -> Result<PreparedAppSettings> {
        self.prepare_app_settings_edit(Some(expected), edit, profile)
    }

    /// Offline callers must already own the stopped profile's exclusive lease.
    /// The caller supplies no CAS token; concurrent external changes still fail
    /// explicitly rather than triggering a hidden read/modify/write retry.
    pub fn edit_app_settings(
        &self,
        edit: &SettingsEdit,
        profile: &Path,
    ) -> Result<MetadataAppSettings> {
        let prepared = self.prepare_app_settings_edit(None, edit, profile)?;
        self.commit_app_settings(&prepared)?;
        Ok(prepared.snapshot)
    }

    fn prepare_app_settings_edit(
        &self,
        expected: Option<SettingsRevision>,
        edit: &SettingsEdit,
        profile: &Path,
    ) -> Result<PreparedAppSettings> {
        // The overrides must be typed, but the current resolved
        // values need not already validate: an explicit edit can restore them.
        let current = read_document(&*self.connection()?)?;
        if expected.is_some_and(|expected| expected != current.revision) {
            return Err(MetadataSettingsWriteError::Conflict {
                actual: current.revision,
            }
            .into());
        }
        let saved = current.saved.edited(edit)?;
        let document = String::from_utf8(saved.to_overrides_json_bytes()?)?;
        validate_settings_storage_paths(
            profile,
            &saved.storage.incoming_directory.value,
            &saved.storage.temp_directory.value,
        )?;
        let revision = current.revision.checked_next()?;
        Ok(PreparedAppSettings {
            store: self.clone(),
            expected: current.revision,
            clear_nat_port_hints: nat_hint_settings_changed(&current.saved, &saved),
            snapshot: MetadataAppSettings { revision, saved },
            document,
        })
    }

    /// Commit the preflighted bytes only while their source revision still matches.
    pub fn commit_app_settings(&self, prepared: &PreparedAppSettings) -> Result<()> {
        ensure!(
            Arc::ptr_eq(&self.conn, &prepared.store.conn),
            "prepared settings belong to a different metadata store"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE app_settings SET revision=?2,overrides_json=?3 WHERE id=1 AND revision=?1",
            params![
                prepared.expected.get(),
                prepared.snapshot.revision.get(),
                prepared.document
            ],
        )?;
        if changed == 0 {
            let actual = SettingsRevision::from_i64(tx.query_row(
                "SELECT revision FROM app_settings WHERE id=1",
                [],
                |row| row.get(0),
            )?)?;
            return Err(MetadataSettingsWriteError::Conflict { actual }.into());
        }
        // The preference and removal of any saved candidates must have the
        // same commit outcome. Current sockets and in-memory hints are separate.
        if !prepared.snapshot.saved.network.remember_kad_buddies.value {
            tx.execute("DELETE FROM kad_buddy_candidates", [])?;
        }
        if prepared.clear_nat_port_hints {
            tx.execute("DELETE FROM nat_port_hints", [])?;
        }
        // A COMMIT error must not become a promise that no durable write took
        // place. The runtime owner will handle this typed uncertainty explicitly.
        tx.commit()
            .map_err(MetadataSettingsWriteError::CommitUncertain)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
