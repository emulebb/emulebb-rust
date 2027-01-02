//! Ordered one-revision migrations. The support floor is selected for release.

use super::Migration;

// Raising the floor retires whole source revisions. Remove their module
// declarations and registry entries together with the corresponding
// `schema_<revision>` persistence and import tests.
pub(super) const MIN_SUPPORTED_SCHEMA: i64 = 147;

mod from_147;
mod from_148;
mod from_149;
mod from_150;
mod from_151;
mod from_152;
mod from_153;
mod from_154;
mod from_155;
mod from_156;
mod from_157;
mod from_158;
mod from_159;
mod from_160;
mod from_161;

pub(super) const STEPS: &[Migration] = &[
    from_147::STEP,
    from_148::STEP,
    from_149::STEP,
    from_150::STEP,
    from_151::STEP,
    from_152::STEP,
    from_153::STEP,
    from_154::STEP,
    from_155::STEP,
    from_156::STEP,
    from_157::STEP,
    from_158::STEP,
    from_159::STEP,
    from_160::STEP,
    from_161::STEP,
];
