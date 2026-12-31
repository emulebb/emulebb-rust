use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 151,
    // Only custom leaves are stored. Absence selects configured ports.
    // Never copy transient VPN assignments into the profile.
    database: |_| Ok(()),
};
