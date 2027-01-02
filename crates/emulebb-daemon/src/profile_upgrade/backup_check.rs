//! Inspect one native backup under its original profile lease. Never call
//! startup, recovery or a normal SQLite open, even for the current profile.

use super::*;
use crate::profile_ownership::{PROFILE_LEASE_FILE, direct_entry};

const MAX_BOOTSTRAP_BYTES: u64 = 1024 * 1024;

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound)
}

fn snapshot(directory: &Path, label: &str) -> Result<(Connection, fs::Metadata)> {
    let path = directory.join(PROFILE_METADATA_FILE);
    let metadata = direct_entry(&path).map_err(|_| {
        anyhow::anyhow!("Cannot inspect the {label} database. Use ordinary, readable files in the original stopped profile.")
    })?;
    ensure!(
        metadata.is_file(),
        "The {label} database must be a regular file."
    );
    // Read-only SQLite alone may create WAL shared memory. Immutable mode
    // bypasses journal recovery, so never infer state in the presence of a
    // sidecar. Only use it under the lease, with no external writers.
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure!(
            absent(&directory.join(format!("{PROFILE_METADATA_FILE}{suffix}"))),
            "Cannot establish the {label} snapshot. A SQLite sidecar exists or cannot be ruled out. Keep the database and sidecars together and do not delete them."
        );
    }
    let mut url = reqwest::Url::from_file_path(&path)
        .map_err(|_| anyhow::anyhow!("Cannot represent the {label} database as a local file."))?;
    ensure!(
        url.host().is_none(),
        "Cannot inspect a nonlocal SQLite file URI."
    );
    url.set_query(Some("mode=ro&immutable=1"));
    let db = Connection::open_with_flags(
        url.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| {
        anyhow::anyhow!("Cannot open the {label} database read-only. Check file access.")
    })?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-2048;")
        .map_err(|_| anyhow::anyhow!("Cannot read the {label} database."))?;
    Ok((db, metadata))
}

fn identity(db: &Connection) -> Result<Uuid> {
    // Limit scalar reads after integrity validation. The stored identity is
    // one textual UUID, even when other tables have large valid payload rows.
    db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024)?;
    ensure!(
        has_table(db, "profile")? && schema_version(db)? > 0,
        "missing native profile"
    );
    let value = Uuid::parse_str(&profile_identity(db)?)?;
    ensure!(!value.is_nil(), "missing identity");
    Ok(value)
}

fn bootstrap(backup: &Path) -> Result<&'static str> {
    let path = backup.join(PROFILE_SETTINGS_FILE);
    if absent(&path) {
        return Ok("absent (allowed for profiles created before first startup)");
    }
    let file = direct_entry(&path)
        .map_err(|_| anyhow::anyhow!("Cannot inspect backup bootstrap. Use a regular file."))?;
    ensure!(file.is_file(), "Backup bootstrap must be a regular file.");
    crate::validate_profile_settings_permissions(&path).map_err(|_| {
        anyhow::anyhow!(
            "Cannot verify owner-only backup bootstrap permissions. Keep the API key private."
        )
    })?;
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_BOOTSTRAP_BYTES + 1).read_to_string(&mut text))
        .map_err(|_| anyhow::anyhow!("Cannot read backup bootstrap as UTF-8."))?;
    ensure!(
        text.len() as u64 <= MAX_BOOTSTRAP_BYTES,
        "Cannot check a backup bootstrap larger than 1 MiB."
    );
    // A parser message may contain the input value, including credentials.
    validate_bootstrap(&text).map_err(|_| {
        anyhow::anyhow!("Invalid backup bootstrap. Preserve the original files and check the matching earlier build.")
    })?;
    Ok("present and valid")
}

fn modified_hint(file: &fs::Metadata) -> String {
    file.modified()
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .map(|age| {
            format!(
                "{} seconds ago (file timestamp only, copies can change it)",
                age.as_secs()
            )
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Validate a selected native upgrade backup before manual rollback.
/// This command requires the original, stopped profile. It cannot establish
/// payload integrity, backup creation time or the exact earlier build.
pub fn check_upgrade_backup(profile: &Path, id: Uuid) -> Result<String> {
    let lease = ProfileLease::inspect(profile)?;
    let profile = lease.directory();
    let backup = backup_directory(profile, id);
    for path in [upgrade_directory(profile, id), backup.clone()] {
        ensure!(
            direct_entry(&path).is_ok_and(|entry| entry.is_dir()),
            "Cannot find a direct native backup directory. Copy only the UUID from .emulebb-upgrade-<UUID>/backup in this profile. Links are not supported."
        );
    }
    ensure!(
        absent(&backup.join(PROFILE_LEASE_FILE)) && absent(&backup.join(PENDING)),
        "Cannot verify a backup that may itself be a working profile. Select an untouched native backup."
    );
    let (db, file) = snapshot(&backup, "backup")?;
    let version = schema_version(&db).map_err(|_| {
        anyhow::anyhow!("Unreadable database or missing native backup schema marker.")
    })?;
    ensure!(version > 0, "Invalid backup schema marker.");
    let floor = migrations::MIN_SUPPORTED_SCHEMA;
    ensure!(
        (floor..=SCHEMA_VERSION).contains(&version),
        "Unsupported backup schema {version}. This checker supports {floor} through {SCHEMA_VERSION}. Keep the files and locate the matching earlier binary."
    );
    for name in [
        "metadata_schema",
        "profile",
        "app_settings",
        "download_jobs",
        "known_files",
    ] {
        ensure!(
            has_table(&db, name).is_ok_and(|found| found),
            "Invalid or unreadable backup. Required native tables are missing or inaccessible."
        );
    }
    verify_integrity(&db).map_err(|_| {
        anyhow::anyhow!("Backup database failed SQLite quick_check or foreign_key_check. Keep all files and try another backup.")
    })?;
    let saved = identity(&db)
        .map_err(|_| anyhow::anyhow!("Invalid or missing backup profile identity."))?;
    let prior = read_compatibility(&db)
        .map_err(|_| anyhow::anyhow!("Invalid backup compatibility record."))?;
    let bootstrap = bootstrap(&backup)?;
    let (current, _) = snapshot(profile, "current profile")
        .context("Cannot verify which profile owns this backup")?;
    let current_identity = identity(&current).map_err(|_| {
        anyhow::anyhow!(
            "Cannot verify the current profile identity. Leave the original profile in place."
        )
    })?;
    ensure!(
        saved == current_identity,
        "Backup belongs to a different profile. Select a backup of this profile before manual rollback."
    );
    let binary = if prior.is_some_and(|state| state.stable_backup.is_some()) {
        "matching earlier Nightly binary. To return to Stable, check the original pre-Nightly backup separately"
    } else {
        "matching earlier binary"
    };
    Ok(format!(
        "Backup schema {version}. SQLite quick_check and foreign_key_check passed. Profile identity matches.\n\
         Bootstrap {bootstrap}.\n\
         Database file modified {}. Exact backup age and build are unknown.\n\
         Manual rollback requires the {binary}. Preserve the stopped profile first.\n\
         Saved settings and transfer progress revert to the backup. Payload integrity was not checked. Keep external files in place.",
        modified_hint(&file)
    ))
}
