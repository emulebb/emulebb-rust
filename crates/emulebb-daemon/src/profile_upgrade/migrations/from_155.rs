use super::Migration;

// The schema version also fences app_settings.overrides_json. Version 156
// accepts optional sharing.kadBuddyMaxSlots and kadPublishMaxPacketsPerSecond.
// No 155 override changes meaning. Leave both keys absent so defaults remain
// defaults, preserving explicit nulls and the settings edit revision.
pub(super) const STEP: Migration = Migration {
    from: 155,
    database: |_| Ok(()),
};
