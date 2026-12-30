use super::Migration;

// Schema 160 accepts the independent network.publicStun override. An absent
// key follows the target default without rewriting settings or their revision.
pub(super) const STEP: Migration = Migration {
    from: 159,
    database: |_| Ok(()),
};
