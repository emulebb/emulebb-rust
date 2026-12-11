//! Ordered one-revision migrations. The support floor is selected for release.

use super::Migration;

pub(super) const MIN_SUPPORTED_SCHEMA: i64 = 149;

mod from_149;

pub(super) const STEPS: &[Migration] = &[from_149::STEP];
