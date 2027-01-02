use super::Migration;

// Version 159 accepts the live network.rememberKadBuddies override.
// Existing sparse documents use the original retention policy. Keep the
// profile identity, user revision and candidate rows unchanged on upgrade.
pub(super) const STEP: Migration = Migration {
    from: 158,
    database: |_| Ok(()),
};
