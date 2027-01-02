#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
#[cfg(not(feature = "persistence-qualification"))]
use emulebb_daemon::run_with_process_signals;
use emulebb_daemon::{
    BUILD_VERSION, DaemonProfile, ProcessSignals, apply_profile_import, build_version_description,
    logging,
};
#[cfg(feature = "persistence-qualification")]
use emulebb_daemon::{PersistenceQualification, run_with_persistence_qualification_and_signals};

#[derive(Debug, Parser)]
#[command(
    name = "emulebb-rust",
    version = BUILD_VERSION,
    long_version = build_version_description(),
    about = "Rust headless eMuleBB client"
)]
struct Cli {
    #[arg(
        long,
        help = "Profile directory. Startup defaults to the executable directory. Required before settings, import or check-backup. Relative paths use the caller's working directory."
    )]
    profile: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
enum CliCommand {
    #[command(hide = true)]
    BuildInfo,
    #[command(
        about = "Check a native upgrade backup offline without restoring or changing files",
        after_help = "Stop the daemon and all offline commands. Copy only the UUID from .emulebb-upgrade-<UUID>/backup in the original profile.\n  emulebb-rust --profile PATH check-backup UUID\nA passing check cannot verify external payloads. Manual rollback requires the matching earlier binary."
    )]
    CheckBackup {
        #[arg(
            value_name = "UUID",
            help = "ID of one upgrade backup under the selected profile"
        )]
        id: uuid::Uuid,
    },
    #[command(
        about = "Read or edit one saved application setting while the daemon is stopped",
        after_help = "  emulebb-rust --profile PATH settings get network.nickname"
    )]
    Settings {
        #[command(subcommand)]
        operation: SettingsCommand,
    },
    #[command(
        about = "Import supported external profile data while the daemon is stopped",
        after_help = "  emulebb-rust --profile PATH import profile EXPORT"
    )]
    Import {
        #[command(subcommand)]
        operation: ImportCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ImportCommand {
    #[command(hide = true)]
    PrepareProfile,
    #[command(
        about = "Import a portable stock eMule or eMuleBB MFC library archive (SQLite)",
        after_help = "  emulebb-rust --profile PATH import profile EXPORT"
    )]
    Profile {
        #[arg(value_name = "EXPORT", help = "Path to the portable SQLite archive")]
        manifest: PathBuf,
        #[arg(
            long,
            help = "Import only portable hashes and retain the selected profile's roots"
        )]
        hashes_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    #[command(about = "Print the resolved value of one saved setting")]
    Get { key: String },
    #[command(
        about = "Save one setting from text or a JSON array",
        after_help = "  emulebb-rust --profile PATH settings set network.nickname \"Sample Client\""
    )]
    Set { key: String, value: String },
    #[command(about = "Restore the default for one setting")]
    Reset { key: String },
}

#[tokio::main]
pub(crate) async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(&cli.command, Some(CliCommand::BuildInfo)) {
        // rusqlite queries the linked library, independent of the build headers.
        println!(
            "{}",
            serde_json::json!({ "sqliteRuntimeVersion": rusqlite::version() })
        );
        return Ok(());
    }
    if let Some(CliCommand::CheckBackup { id }) = &cli.command {
        let profile = cli
            .profile
            .as_deref()
            .context("--profile is required for check-backup")?;
        println!("{}", emulebb_daemon::check_upgrade_backup(profile, *id)?);
        return Ok(());
    }
    if let Some(CliCommand::Settings { operation }) = &cli.command {
        use emulebb_daemon::{OfflineSettingsOperation, run_offline_settings};
        let path = cli
            .profile
            .clone()
            .context("--profile is required for offline settings commands")?;
        let operation = match operation {
            SettingsCommand::Get { key } => OfflineSettingsOperation::Get { key: key.clone() },
            SettingsCommand::Set { key, value } => OfflineSettingsOperation::Set {
                key: key.clone(),
                value: value.clone(),
            },
            SettingsCommand::Reset { key } => OfflineSettingsOperation::Reset { key: key.clone() },
        };
        if let Some(value) = run_offline_settings(path, operation)? {
            println!("{value}");
        }
        return Ok(());
    }
    if let Some(CliCommand::Import { operation }) = cli.command {
        let profile_dir = cli
            .profile
            .context("--profile is required for offline profile operations")?;
        let profile = DaemonProfile::load_for_import(profile_dir)?;
        match operation {
            ImportCommand::PrepareProfile => println!(
                "{}",
                serde_json::json!({ "metadataSchemaVersion": emulebb_metadata::SCHEMA_VERSION })
            ),
            ImportCommand::Profile {
                manifest,
                hashes_only,
            } => {
                let summary = apply_profile_import(&profile, &manifest, hashes_only)?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
            }
        }
        return Ok(());
    }
    #[cfg(feature = "persistence-qualification")]
    let persistence_qualification = persistence_qualification_from_environment()?;
    let mut signals = ProcessSignals::register();
    let profile = DaemonProfile::load(cli.profile)?;
    // Keep profile ownership until the final diagnostic writer has drained too.
    let profile_lease = profile.profile_lease.clone();
    let logging_guard = logging::init(profile.profile_io_dir())?;
    #[cfg(not(feature = "persistence-qualification"))]
    let result = run_with_process_signals(profile, &mut signals).await;
    #[cfg(feature = "persistence-qualification")]
    let result = run_with_persistence_qualification_and_signals(
        profile,
        persistence_qualification,
        &mut signals,
    )
    .await;
    if let Err(error) = result.as_ref() {
        tracing::error!(error = ?error, "daemon terminated with an error");
    } else {
        tracing::info!("daemon shutdown completed");
    }
    #[cfg(feature = "packet-diagnostics")]
    let diagnostics = tokio::task::spawn_blocking(emulebb_diagnostics::shutdown_writer).await;
    logging_guard.shutdown().await;
    drop(profile_lease);
    // Keep console subscriptions through the final log and ownership drains.
    drop(signals);
    #[cfg(feature = "packet-diagnostics")]
    diagnostics.context("packet diagnostic writer shutdown task failed")??;
    result
}

#[cfg(feature = "persistence-qualification")]
fn persistence_qualification_from_environment() -> Result<PersistenceQualification> {
    const SELECTOR: &str = "EMULEBB_PERSISTENCE_QUALIFICATION";
    match std::env::var(SELECTOR) {
        Ok(value) => value
            .parse()
            .map_err(|error| anyhow::anyhow!("invalid {SELECTOR}: {error}")),
        Err(std::env::VarError::NotPresent) => Ok(PersistenceQualification::Adaptive),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{SELECTOR} must be valid Unicode"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn current_cli_shape_is_consistent_and_startup_has_one_profile_selector() {
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from(["emulebb-rust", "--profile", "profile"]).unwrap();
        assert_eq!(cli.profile, Some(PathBuf::from("profile")));
        assert!(cli.command.is_none());
        assert!(
            Cli::try_parse_from(["emulebb-rust"])
                .unwrap()
                .profile
                .is_none()
        );
    }

    #[test]
    fn public_cli_import_help_names_both_sources() {
        let help = Cli::try_parse_from(["emulebb-rust", "import", "--help"])
            .unwrap_err()
            .to_string();
        assert!(help.contains("stock eMule or eMuleBB MFC"));
        assert!(help.contains("--profile PATH import profile EXPORT"));
        assert!(!help.contains("prepare-profile"));
    }

    #[test]
    fn profile_import_uses_explicit_nested_resource_and_export_arguments() {
        let cli = Cli::try_parse_from([
            "emulebb-rust",
            "--profile",
            "profile",
            "import",
            "profile",
            "export.sqlite",
            "--hashes-only",
        ])
        .unwrap();
        assert!(
            matches!(cli.command,Some(CliCommand::Import {operation:ImportCommand::Profile {manifest,hashes_only:true}}) if manifest.as_os_str()=="export.sqlite")
        );
    }

    #[test]
    fn settings_commands_accept_one_key_and_one_plain_or_inline_list_value() {
        for value in ["Sample Client", r#"["pcp-natpmp","upnp"]"#] {
            let cli = Cli::try_parse_from([
                "emulebb-rust",
                "--profile",
                "profile",
                "settings",
                "set",
                "network.nickname",
                value,
            ])
            .unwrap();
            assert!(
                matches!(cli.command,Some(CliCommand::Settings {operation:SettingsCommand::Set {key,value:parsed}}) if key=="network.nickname" && parsed==value)
            );
        }
        for operation in ["get", "reset"] {
            let cli = Cli::try_parse_from([
                "emulebb-rust",
                "--profile",
                "profile",
                "settings",
                operation,
                "network.nickname",
            ])
            .unwrap();
            assert!(matches!(cli.command, Some(CliCommand::Settings { .. })));
        }
    }
}
