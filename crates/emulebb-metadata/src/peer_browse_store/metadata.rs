//! Descriptive claims attached to a single file in a remote peer's saved list.

use rusqlite::{Error, Row, types::Type};

/// A peer's own claims. A zero number or empty string represents an absent tag.
/// These values never become local library metadata or verified content evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerBrowseMetadata {
    /// Logical rating from 1 through 5 when present.
    pub rating: u8,
    pub artist: String,
    pub album: String,
    pub title: String,
    pub codec: String,
    pub length_seconds: u32,
    pub bitrate_kbps: u32,
}

impl PeerBrowseMetadata {
    /// Per-field UTF-8 byte limit shared by browse decoders and snapshot storage.
    pub const MAX_TEXT_BYTES: usize = 1024;

    fn text_fields(&self) -> [&String; 4] {
        [&self.artist, &self.album, &self.title, &self.codec]
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rating == 0
            && self.length_seconds == 0
            && self.bitrate_kbps == 0
            && self.text_fields().into_iter().all(String::is_empty)
    }

    /// Heap storage retained by the text buffers, excluding the struct itself.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.text_fields().into_iter().map(String::capacity).sum()
    }

    /// Charge a fixed side-row allowance plus persisted bytes, independent of
    /// the allocation strategy of the caller's borrowed strings.
    pub(super) fn snapshot_bytes(&self) -> Option<usize> {
        if self.rating > 5 {
            return None;
        }
        let mut charge = 64;
        for text in self.text_fields() {
            if text.len() > Self::MAX_TEXT_BYTES {
                return None;
            }
            charge += text.len();
        }
        Some(charge)
    }

    pub(super) fn from_row(row: &Row<'_>, first: usize) -> rusqlite::Result<Option<Box<Self>>> {
        // The left join yields NULL only when the snapshot had no metadata row.
        let Some(rating) = crate::sql_value::optional_unsigned::<u8>(row, first)? else {
            return Ok(None);
        };
        let read_text = |column: usize| -> rusqlite::Result<String> {
            let text = row.get_ref(column)?.as_str()?;
            if text.len() > Self::MAX_TEXT_BYTES {
                return Err(Error::FromSqlConversionFailure(
                    column,
                    Type::Text,
                    "saved peer metadata exceeds the text limit".into(),
                ));
            }
            Ok(text.to_owned())
        };
        let metadata = Self {
            rating,
            artist: read_text(first + 1)?,
            album: read_text(first + 2)?,
            title: read_text(first + 3)?,
            codec: read_text(first + 4)?,
            length_seconds: crate::sql_value::unsigned(row, first + 5)?,
            bitrate_kbps: crate::sql_value::unsigned(row, first + 6)?,
        };
        if rating > 5 || metadata.is_empty() {
            return Err(Error::FromSqlConversionFailure(
                first,
                Type::Integer,
                "invalid saved peer metadata".into(),
            ));
        }
        Ok(Some(Box::new(metadata)))
    }
}
