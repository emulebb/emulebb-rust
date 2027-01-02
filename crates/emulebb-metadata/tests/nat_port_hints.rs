use std::path::Path;

use anyhow::Result;
use emulebb_metadata::{MetadataStore, NatHintTransport, NatPortHint};
use emulebb_settings::product::{PartialValue, SettingsEdit, VpnMode};

const NOW: i64 = 100_000;
const TCP: NatPortHint = NatPortHint {
    transport: NatHintTransport::Tcp,
    scope: [1; 32],
    external_port: 41327,
    verified_at_s: NOW,
};
const UDP: NatPortHint = NatPortHint {
    transport: NatHintTransport::Udp,
    scope: [2; 32],
    external_port: 41328,
    verified_at_s: NOW - 1,
};

#[test]
fn nat_port_hints_replace_independent_transports_across_restart() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("metadata.db");
    let store = MetadataStore::open(&path)?;
    assert!(store.load_nat_port_hints(NOW)?.is_empty());
    store.replace_nat_port_hints(&[UDP, TCP])?;
    drop(store);
    let store = MetadataStore::open(&path)?;
    assert_eq!(store.load_nat_port_hints(NOW)?, [TCP, UDP]);
    let reassigned = NatPortHint {
        external_port: 65535,
        scope: [3; 32],
        ..UDP
    };
    store.replace_nat_port_hints(&[reassigned])?;
    drop(store);
    let store = MetadataStore::open(&path)?;
    assert_eq!(store.load_nat_port_hints(NOW)?, [reassigned]);
    store.replace_nat_port_hints(&[])?;
    assert!(store.load_nat_port_hints(NOW)?.is_empty());
    Ok(())
}

#[test]
fn nat_port_hints_discard_expired_and_future_rows_permanently() -> Result<()> {
    let store = MetadataStore::in_memory()?;
    store.replace_nat_port_hints(&[TCP, UDP])?;
    let deadline = NOW + 24 * 60 * 60;
    assert_eq!(store.load_nat_port_hints(deadline)?, [TCP]);
    assert!(store.load_nat_port_hints(deadline + 1)?.is_empty());
    assert!(store.load_nat_port_hints(NOW)?.is_empty());
    store.replace_nat_port_hints(&[TCP, UDP])?;
    assert_eq!(store.load_nat_port_hints(NOW - 1)?, [UDP]);
    assert_eq!(store.load_nat_port_hints(NOW)?, [UDP]);
    Ok(())
}

#[test]
fn nat_port_hints_reject_invalid_snapshots_without_losing_the_last_grant() -> Result<()> {
    let store = MetadataStore::in_memory()?;
    store.replace_nat_port_hints(&[TCP])?;
    for invalid in [
        UDP,
        NatPortHint {
            external_port: 0,
            ..TCP
        },
        NatPortHint {
            verified_at_s: -1,
            ..TCP
        },
    ] {
        assert!(store.replace_nat_port_hints(&[UDP, invalid]).is_err());
    }
    assert!(store.replace_nat_port_hints(&[TCP, UDP, TCP]).is_err());
    assert_eq!(store.load_nat_port_hints(NOW)?, [TCP]);
    Ok(())
}

fn seeded_with_fault(path: &Path, trigger: &str) -> Result<MetadataStore> {
    MetadataStore::open(path)?.replace_nat_port_hints(&[TCP])?;
    let conn = rusqlite::Connection::open(path)?;
    conn.execute_batch(trigger)?;
    MetadataStore::from_connection(conn)
}

#[test]
fn nat_port_hints_roll_back_a_failed_second_insert() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("metadata.db");
    let store = seeded_with_fault(
        &path,
        "CREATE TEMP TRIGGER reject_udp BEFORE INSERT ON nat_port_hints
         WHEN NEW.transport='udp' BEGIN SELECT RAISE(ABORT,'hold'); END;",
    )?;
    let next = NatPortHint {
        external_port: 41329,
        ..TCP
    };
    assert!(store.replace_nat_port_hints(&[next, UDP]).is_err());
    drop(store);
    assert_eq!(MetadataStore::open(&path)?.load_nat_port_hints(NOW)?, [TCP]);
    Ok(())
}

#[test]
fn nat_port_hints_clear_in_the_same_commit_as_listener_changes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("metadata.db");
    let store = seeded_with_fault(
        &path,
        "CREATE TEMP TRIGGER reject_clear BEFORE DELETE ON nat_port_hints
         BEGIN SELECT RAISE(ABORT,'hold'); END;",
    )?;
    let mut unrelated = SettingsEdit::default();
    unrelated.set.network.nickname = PartialValue::Set("Sample".to_owned());
    let saved = store.edit_app_settings(&unrelated, temp.path())?;
    let mut edit = SettingsEdit::default();
    edit.set.network.p2p.tcp_port = PartialValue::Set(4662);
    assert!(
        store
            .compare_and_set_app_settings(saved.revision, &edit, temp.path())
            .is_err()
    );
    drop(store);

    let store = MetadataStore::open(&path)?;
    assert_eq!(store.load_app_settings()?, saved);
    assert_eq!(store.load_nat_port_hints(NOW)?, [TCP]);
    store.compare_and_set_app_settings(saved.revision, &edit, temp.path())?;
    assert!(store.load_nat_port_hints(NOW)?.is_empty());
    Ok(())
}

#[test]
fn nat_port_hints_ignore_late_checkpoints_after_automatic_selection_is_disabled() -> Result<()> {
    let mut opt_out = SettingsEdit::default();
    opt_out.set.network.nat.enabled = PartialValue::Set(false);
    let mut shared = SettingsEdit::default();
    shared.set.network.p2p.tcp_port = PartialValue::Set(4662);
    shared.set.network.p2p.udp_port = PartialValue::Set(4662);
    let mut manual = SettingsEdit::default();
    manual.set.network.nat.external_ip_override = PartialValue::Set(Some([192, 0, 2, 1].into()));
    let mut guarded = SettingsEdit::default();
    guarded.set.network.p2p.bind_interface = PartialValue::Set(Some("sample".to_owned()));
    guarded.set.security.vpn_guard.mode = PartialValue::Set(VpnMode::Block);
    for edit in [opt_out, shared, manual, guarded] {
        let store = MetadataStore::in_memory()?;
        store.replace_nat_port_hints(&[TCP, UDP])?;
        store.edit_app_settings(&edit, Path::new("profile"))?;
        assert!(store.load_nat_port_hints(NOW)?.is_empty());
        store.replace_nat_port_hints(&[TCP, UDP])?;
        assert!(store.load_nat_port_hints(NOW)?.is_empty());
    }
    Ok(())
}
