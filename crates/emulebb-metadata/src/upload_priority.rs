//! Canonical upload priority for library edits and durable content.

use std::str::FromStr;

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};
use serde::{Deserialize, Serialize};

/// One automatic or manual upload-priority mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "&'static str")]
pub enum UploadPriority {
    Auto,
    VeryLow,
    Low,
    Normal,
    High,
    Release,
}

impl UploadPriority {
    /// The complete native vocabulary in tier order after automatic mode.
    pub const ALL: [Self; 6] = [
        Self::Auto,
        Self::VeryLow,
        Self::Low,
        Self::Normal,
        Self::High,
        Self::Release,
    ];

    /// Shared SQLite and native REST token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::VeryLow => "verylow",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Release => "release",
        }
    }

    pub const fn is_automatic(self) -> bool {
        matches!(self, Self::Auto)
    }
}

impl FromStr for UploadPriority {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str() == value)
            .ok_or("invalid upload priority")
    }
}

impl TryFrom<String> for UploadPriority {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<UploadPriority> for &'static str {
    fn from(value: UploadPriority) -> Self {
        value.as_str()
    }
}

impl FromSql for UploadPriority {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        value
            .as_str()?
            .parse()
            .map_err(|error: &'static str| FromSqlError::Other(error.into()))
    }
}
