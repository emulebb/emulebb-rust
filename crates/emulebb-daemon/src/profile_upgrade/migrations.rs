//! Ordered one-revision migrations. The support floor is selected for release.

use super::Migration;

// Raising the floor retires whole source revisions. Remove their module
// declarations and registry entries together with the corresponding
// `schema_<revision>` persistence and import tests.
pub(super) const MIN_SUPPORTED_SCHEMA: i64 = 149;

mod from_149;

pub(super) const STEPS: &[Migration] = &[from_149::STEP];
