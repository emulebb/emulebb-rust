use super::Migration;

// Version 158 accepts the optional network.autoSeedDiscovery override.
// Older profiles retain automatic first-run downloads for enabled networks.
// No settings row or edit revision needs to change.
pub(super) const STEP: Migration = Migration {
    from: 157,
    database: |_| Ok(()),
};
