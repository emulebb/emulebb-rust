//! Upgrade owned, stable profiles before loading either persistence contract.

use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use emulebb_ed2k::ed2k_transfer::sync_directory;
use emulebb_metadata::{MetadataStore, SCHEMA_ID, SCHEMA_VERSION, validate_settings_storage_paths};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, backup::Backup};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    BUILD_CHANNEL, DaemonBootstrapSettings, PROFILE_METADATA_FILE, PROFILE_SETTINGS_FILE,
    ProfileLease, host_bootstrap, runtime_settings::load_settings,
};

mod migrations;

const PENDING: &str = ".emulebb-profile-upgrade.json";
const MAX_RECORD_BYTES: u64 = 4096;

struct Migration {
    from: i64,
    database: fn(&Transaction<'_>) -> Result<()>,
    bootstrap: Option<fn(&mut toml::Table) -> Result<()>>,
}

#[derive(Debug, Clone, Copy)]
struct Compatibility {
    stable_schema: i64,
    stable_backup: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    id: Uuid,
    source: i64,
    target: i64,
    stable_backup: Option<Uuid>,
    channel: String,
}

pub(super) struct Prepared {
    enroll_stable: bool,
    pending: Option<Pending>,
}

impl Prepared {
    pub(super) fn finish(self, profile: &Path) -> Result<()> {
        if let Some(pending) = self.pending {
            fs::remove_file(profile.join(PENDING)).context("could not complete profile upgrade")?;
            sync_directory(profile)?;
            eprintln!(
                "Upgraded profile to schema {}. Recovery backup: {}",
                pending.target,
                backup_directory(profile, pending.id).display()
            );
            // The independently usable source backup remains after activation.
            let stage = upgrade_directory(profile, pending.id).join("stage");
            for file in [PROFILE_METADATA_FILE, PROFILE_SETTINGS_FILE] {
                if let Err(error) = fs::remove_file(stage.join(file)) {
                    tracing::warn!(%error, "could not remove completed profile upgrade stage file");
                }
            }
            if let Err(error) = fs::remove_dir(stage) {
                tracing::warn!(%error, "could not remove completed profile upgrade stage directory");
            }
        } else if self.enroll_stable {
            let database = open_existing(profile)?;
            database.execute(
                "INSERT INTO profile_compatibility (id, stable_schema) VALUES (1, ?1)
                 ON CONFLICT(id) DO NOTHING",
                [SCHEMA_VERSION],
            )?;
        }
        Ok(())
    }
}

pub(super) fn prepare(lease: &ProfileLease) -> Result<Prepared> {
    prepare_owned(
        lease.directory(),
        BUILD_CHANNEL,
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
}

pub(super) fn prepare_bootstrap_write(lease: &ProfileLease) -> Result<()> {
    let prepared = prepare(lease)?;
    // Android saves bootstrap settings before starting the daemon. Finish any
    // migration before replacing the settings that belong in its source backup.
    // A settings-only write leaves a fresh database uninitialized.
    if prepared.pending.is_some() {
        prepared.finish(lease.directory())?;
    }
    Ok(())
}

pub(super) fn check_offline(lease: &ProfileLease) -> Result<()> {
    let profile = lease.directory();
    ensure!(
        read_record::<Pending>(profile, PENDING)?.is_none(),
        "a profile upgrade is pending; start the build that began the upgrade to finish it"
    );
    if matches!(BUILD_CHANNEL, "stable" | "nightly")
        && let Some(database) = existing_database(profile)?
    {
        if BUILD_CHANNEL == "stable" {
            let backup = read_compatibility(&database)?.and_then(|state| state.stable_backup);
            check_channel(profile, BUILD_CHANNEL, backup)?;
        }
        if let Some(version) = existing_schema_version(&database)? {
            check_supported_schema(version, migrations::MIN_SUPPORTED_SCHEMA)?;
            // Opening the regular metadata store can change SQLite's journal
            // mode. Require startup to back up and upgrade the profile first.
            ensure!(
                version == SCHEMA_VERSION,
                "profile schema {version} needs an upgrade to {SCHEMA_VERSION}; start this build before using offline settings"
            );
        }
    }
    Ok(())
}

fn prepare_owned(
    profile: &Path,
    channel: &str,
    floor: i64,
    migrations: &[Migration],
) -> Result<Prepared> {
    if let Some(pending) = read_record::<Pending>(profile, PENDING)? {
        check_target(profile, channel, &pending)?;
        activate(profile, &pending).with_context(|| recovery_message(profile, pending.id))?;
        return Ok(Prepared {
            enroll_stable: false,
            pending: Some(pending),
        });
    }
    let no_upgrade = Prepared {
        enroll_stable: channel == "stable",
        pending: None,
    };
    if !matches!(channel, "stable" | "nightly") {
        return Ok(no_upgrade);
    }
    let Some(database) = existing_database(profile)? else {
        return Ok(no_upgrade);
    };
    let Some(version) = existing_schema_version(&database)? else {
        return Ok(no_upgrade);
    };
    let state = read_compatibility(&database)?;
    check_channel(
        profile,
        channel,
        state.and_then(|state| state.stable_backup),
    )?;
    if version == SCHEMA_VERSION {
        return Ok(Prepared {
            enroll_stable: state.is_none() && channel == "stable",
            pending: None,
        });
    }
    let steps = upgrade_path(version, floor, migrations)?;
    let id = Uuid::new_v4();
    let compatibility = if channel == "stable" {
        Some(Compatibility {
            stable_schema: SCHEMA_VERSION,
            stable_backup: None,
        })
    } else {
        // An ordinary recovery backup is still taken when the profile has
        // never been opened by Stable.
        state.map(|stable| Compatibility {
            stable_backup: stable.stable_backup.or(Some(id)),
            ..stable
        })
    };
    let pending = Pending {
        id,
        source: version,
        target: SCHEMA_VERSION,
        stable_backup: compatibility.and_then(|stable| stable.stable_backup),
        channel: channel.to_owned(),
    };
    prepare_files(profile, &database, compatibility, &pending, &steps)?;
    drop(database);
    activate(profile, &pending).with_context(|| recovery_message(profile, id))?;
    Ok(Prepared {
        enroll_stable: false,
        pending: Some(pending),
    })
}

fn check_channel(profile: &Path, channel: &str, stable_backup: Option<Uuid>) -> Result<()> {
    if channel == "stable"
        && let Some(id) = stable_backup
    {
        bail!(
            "this profile was upgraded by a nightly; restore the pre-nightly stable backup from {}",
            backup_directory(profile, id).display()
        );
    }
    Ok(())
}

fn check_target(profile: &Path, channel: &str, pending: &Pending) -> Result<()> {
    check_channel(profile, channel, pending.stable_backup)?;
    ensure!(
        channel == pending.channel && pending.target == SCHEMA_VERSION,
        "a profile upgrade to schema {} is pending; {}",
        pending.target,
        recovery_message(profile, pending.id)
    );
    Ok(())
}

fn check_supported_schema(from: i64, floor: i64) -> Result<()> {
    ensure!(
        (floor..=SCHEMA_VERSION).contains(&from),
        "no supported profile upgrade from schema {from}; supported schemas are {floor} through {SCHEMA_VERSION}"
    );
    Ok(())
}

fn upgrade_path(mut from: i64, floor: i64, migrations: &[Migration]) -> Result<Vec<&Migration>> {
    check_supported_schema(from, floor)?;
    let mut path = Vec::new();
    while from != SCHEMA_VERSION {
        let step = migrations
            .iter()
            .find(|step| step.from == from)
            .with_context(|| {
                format!("no supported profile upgrade from schema {from} to {SCHEMA_VERSION}")
            })?;
        path.push(step);
        from += 1;
    }
    Ok(path)
}

fn prepare_files(
    profile: &Path,
    source: &Connection,
    compatibility: Option<Compatibility>,
    pending: &Pending,
    steps: &[&Migration],
) -> Result<()> {
    let name = format!(".emulebb-upgrade-{}", pending.id);
    let work = tempfile::Builder::new()
        .prefix(&name)
        .rand_bytes(0)
        .tempdir_in(profile)?;
    let backup = work.path().join("backup");
    let stage = work.path().join("stage");
    fs::create_dir(&backup)?;
    fs::create_dir(&stage)?;
    let settings_path = profile.join(PROFILE_SETTINGS_FILE);
    let bootstrap = match fs::symlink_metadata(&settings_path) {
        Ok(_) => {
            crate::validate_profile_settings_permissions(&settings_path)?;
            Some(
                fs::read_to_string(settings_path)
                    .context("could not read profile bootstrap for backup")?,
            )
        }
        // Offline settings can initialize SQLite before the first daemon start.
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("could not inspect profile bootstrap"),
    };
    let backup_db = backup.join(PROFILE_METADATA_FILE);
    let mut backup_connection = Connection::open(&backup_db)?;
    copy_database(source, &mut backup_connection).context("could not back up profile database")?;
    verify_integrity(&backup_connection)?;
    if let Some(text) = &bootstrap {
        host_bootstrap::publish(&backup, text, host_bootstrap::Publication::Create)?;
    }
    OpenOptions::new()
        .write(true)
        .open(&backup_db)?
        .sync_all()?;

    let stage_db = stage.join(PROFILE_METADATA_FILE);
    let mut target = Connection::open(&stage_db)?;
    copy_database(&backup_connection, &mut target).context("could not stage database upgrade")?;
    drop(backup_connection);
    sync_directory(&backup)?;
    target.pragma_update(None, "foreign_keys", "ON")?;
    let transaction = target.transaction()?;
    let mut table: Option<toml::Table> = bootstrap.as_deref().map(parse_bootstrap).transpose()?;
    let mut changed_bootstrap = false;
    for step in steps {
        (step.database)(&transaction)
            .with_context(|| format!("migration from profile schema {} failed", step.from))?;
        if let (Some(update), Some(table)) = (step.bootstrap, &mut table) {
            update(table).context("could not migrate bootstrap settings")?;
            changed_bootstrap = true;
        }
        let updated = transaction.execute(
            "UPDATE metadata_schema SET schema_version = ?1 WHERE schema_id = ?2 AND schema_version = ?3",
            (step.from + 1, SCHEMA_ID, step.from),
        )?;
        ensure!(
            updated == 1,
            "profile migration changed its source schema marker"
        );
    }
    if let Some(compatibility) = compatibility {
        transaction.execute(
            "INSERT INTO profile_compatibility (id, stable_schema, nightly_backup_id) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET stable_schema = excluded.stable_schema,
                                           nightly_backup_id = excluded.nightly_backup_id",
            (compatibility.stable_schema, compatibility.stable_backup.map(|id| id.to_string())),
        )?;
    }
    transaction.commit()?;
    verify_integrity(&target)?;
    let bootstrap = match table.filter(|_| changed_bootstrap) {
        Some(table) => toml::to_string(&table)?,
        None => bootstrap.unwrap_or_else(|| crate::DEFAULT_BOOTSTRAP_SETTINGS.to_owned()),
    };
    let bootstrap_settings: DaemonBootstrapSettings = parse_bootstrap(&bootstrap)?;
    host_bootstrap::validate(&bootstrap_settings.rest)?;
    host_bootstrap::publish(&stage, &bootstrap, host_bootstrap::Publication::Create)?;
    let store = MetadataStore::from_connection(target)
        .context("upgraded database failed current-schema validation")?;
    let settings = load_settings(&store)?;
    validate_settings_storage_paths(profile, &settings.incoming_dir, &settings.temp_dir)?;
    settings.nat.validate()?;
    drop(store);
    OpenOptions::new().write(true).open(&stage_db)?.sync_all()?;
    sync_directory(&stage)?;
    sync_directory(work.path())?;
    // WHY: after publication the next startup can replay both staged files.
    // Retain the stage even if journal publication returns an indeterminate error.
    let _retained_directory = work.keep();
    write_record(profile, PENDING, pending)
}

fn activate(profile: &Path, pending: &Pending) -> Result<()> {
    let stage = upgrade_directory(profile, pending.id).join("stage");
    let source = connect_read_only(&stage.join(PROFILE_METADATA_FILE))?;
    ensure!(
        schema_version(&source)? == pending.target,
        "staged upgrade schema does not match its journal"
    );
    let bootstrap = fs::read_to_string(stage.join(PROFILE_SETTINGS_FILE))?;
    let settings: DaemonBootstrapSettings = parse_bootstrap(&bootstrap)?;
    host_bootstrap::validate(&settings.rest)?;
    let mut destination = open_existing(profile)?;
    let version = schema_version(&destination)?;
    ensure!(
        version == pending.source || version == pending.target,
        "live profile schema does not match the pending upgrade"
    );
    ensure!(
        profile_identity(&source)? == profile_identity(&destination)?,
        "staged upgrade belongs to a different profile"
    );
    // WHY: SQLite activates the complete staged database transactionally even
    // when the live database has a WAL left by an earlier process.
    destination.pragma_update(None, "synchronous", "FULL")?;
    copy_database(&source, &mut destination)?;
    host_bootstrap::publish(profile, &bootstrap, host_bootstrap::Publication::Replace)
}

fn connect_read_only(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
}

fn open_existing(profile: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        profile.join(PROFILE_METADATA_FILE),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
}

fn existing_database(profile: &Path) -> Result<Option<Connection>> {
    let path = profile.join(PROFILE_METADATA_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "profile database must be a regular file"
            );
            Ok(Some(connect_read_only(&path)?))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("could not inspect profile database"),
    }
}

fn has_table(connection: &Connection, name: &str) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )
}

fn existing_schema_version(connection: &Connection) -> Result<Option<i64>> {
    if has_table(connection, "metadata_schema")? {
        return Ok(Some(schema_version(connection)?));
    }
    let has_objects = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%')",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    ensure!(
        !has_objects,
        "profile database is missing its schema version"
    );
    Ok(None)
}

fn read_compatibility(connection: &Connection) -> Result<Option<Compatibility>> {
    if !has_table(connection, "profile_compatibility")? {
        return Ok(None);
    }
    let row: Option<(i64, Option<String>)> = connection
        .query_row(
            "SELECT stable_schema, nightly_backup_id FROM profile_compatibility WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(stable_schema, backup_id)| {
        Ok(Compatibility {
            stable_schema,
            stable_backup: backup_id
                .as_deref()
                .map(Uuid::parse_str)
                .transpose()
                .context("invalid stable profile backup identifier")?,
        })
    })
    .transpose()
}

fn copy_database(source: &Connection, target: &mut Connection) -> Result<()> {
    use rusqlite::backup::StepResult;

    // The profile lease excludes daemon writers. A foreign SQLite lock must
    // fail the upgrade instead of spinning forever in the backup loop.
    let backup = Backup::new(source, target)?;
    ensure!(
        matches!(backup.step(-1)?, StepResult::Done),
        "database snapshot did not complete; close external database readers or writers and retry"
    );
    Ok(())
}

fn schema_version(connection: &Connection) -> Result<i64> {
    connection
        .query_row(
            "SELECT schema_version FROM metadata_schema WHERE schema_id = ?1",
            [SCHEMA_ID],
            |row| row.get(0),
        )
        .context("profile database is missing its schema version")
}

fn profile_identity(connection: &Connection) -> Result<String> {
    connection
        .query_row("SELECT uuid FROM profile WHERE id = 1", [], |row| {
            row.get(0)
        })
        .context("profile database is missing its identity")
}

fn verify_integrity(connection: &Connection) -> Result<()> {
    let integrity: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    ensure!(
        integrity == "ok",
        "profile database failed the SQLite integrity check"
    );
    let mut foreign_keys = connection.prepare("PRAGMA foreign_key_check")?;
    ensure!(
        !foreign_keys.exists([])?,
        "profile database contains invalid foreign keys"
    );
    Ok(())
}

fn parse_bootstrap<T: DeserializeOwned>(text: &str) -> Result<T> {
    // TOML parser source excerpts can contain the API key.
    toml::from_str(text).map_err(|error: toml::de::Error| {
        anyhow::anyhow!("invalid profile bootstrap: {}", error.message())
    })
}

fn read_record<T: DeserializeOwned>(profile: &Path, filename: &str) -> Result<Option<T>> {
    let path = profile.join(filename);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("could not inspect {filename}")),
    };
    ensure!(metadata.is_file(), "{filename} must be a regular file");
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RECORD_BYTES,
        "{filename} exceeds the record size limit"
    );
    Ok(Some(
        serde_json::from_slice(&bytes).with_context(|| format!("cannot read {filename}"))?,
    ))
}

fn write_record(profile: &Path, filename: &str, record: &impl Serialize) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(profile)?;
    serde_json::to_writer(&mut file, record)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(profile.join(filename))
        .map_err(|error| error.error)?;
    sync_directory(profile).context("could not synchronize the profile upgrade journal")
}

fn upgrade_directory(profile: &Path, id: Uuid) -> PathBuf {
    profile.join(format!(".emulebb-upgrade-{id}"))
}

fn backup_directory(profile: &Path, id: Uuid) -> PathBuf {
    upgrade_directory(profile, id).join("backup")
}

fn recovery_message(profile: &Path, id: Uuid) -> String {
    format!(
        "could not finish profile upgrade; retry with the upgrade build or restore the backup from {}",
        backup_directory(profile, id).display()
    )
}

#[cfg(test)]
mod tests;
