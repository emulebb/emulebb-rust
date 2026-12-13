//! Bounded tag resources; public identities are names, never SQL row IDs.
use crate::{EmulebbCore, LibraryReply, PersistenceError};
use anyhow::{Result, ensure};
use bytes::Bytes;
use serde::Serialize;

// Covers 200 ASCII names and the cursor, or 100 hash-specific outcomes.
pub(crate) const TAG_WIRE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub enum LibraryTagRequest {
    Create(String),
    Get(String),
    Delete(String),
    Page {
        hash: Option<String>,
        after: Option<String>,
        limit: usize,
    },
    Change {
        tag: String,
        hashes: Vec<String>,
        assigned: bool,
    },
}

impl LibraryTagRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        let name = |name: &str| -> Result<()> {
            if !crate::valid_category_name(name) {
                return Err(emulebb_metadata::LibraryTagError::InvalidName.into());
            }
            Ok(())
        };
        match self {
            Self::Create(value) | Self::Get(value) | Self::Delete(value) => name(value),
            Self::Page {
                hash: value,
                after,
                limit,
            } => {
                ensure!((1..=200).contains(limit), "tag page limit must be 1..200");
                if let Some(value) = value {
                    crate::library_policy::validate_hash(value)?;
                }
                if let Some(value) = after {
                    name(value)?;
                }
                Ok(())
            }
            Self::Change { tag, hashes, .. } => {
                name(tag)?;
                crate::library_policy::validate_hashes(hashes)?;
                Ok(())
            }
        }
    }

    pub(crate) fn writes(&self) -> bool {
        matches!(
            self,
            Self::Create(_) | Self::Delete(_) | Self::Change { .. }
        )
    }

    pub(crate) fn payload_bytes(&self) -> Option<usize> {
        match self {
            Self::Create(value) | Self::Get(value) | Self::Delete(value) => Some(value.capacity()),
            Self::Page { hash, after, .. } => hash
                .as_ref()
                .map_or(0, String::capacity)
                .checked_add(after.as_ref().map_or(0, String::capacity)),
            Self::Change { tag, hashes, .. } => hashes
                .capacity()
                .checked_mul(std::mem::size_of::<String>())?
                .checked_add(tag.capacity())?
                .checked_add(
                    hashes
                        .iter()
                        .try_fold(0usize, |sum, hash| sum.checked_add(hash.capacity()))?,
                ),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct LibraryTag {
    pub name: String,
}

#[derive(Debug)]
pub struct LibraryTagPage {
    pub tags: Vec<LibraryTag>,
    pub next_after: Option<String>,
    pub has_more: bool,
}

#[derive(Debug, Clone)]
pub enum LibraryTagChange {
    Changed,
    Unchanged,
    NotFound,
    Failed(PersistenceError),
}

#[derive(Debug)]
pub struct LibraryTagAssignment {
    pub hash: String,
    pub change: LibraryTagChange,
}

#[derive(Debug)]
pub enum LibraryTagValue {
    Tag(Option<LibraryTag>),
    Deleted(bool),
    Page(Option<LibraryTagPage>),
    Assignments(Vec<LibraryTagAssignment>),
}

/// Tag data and its pre-admitted response capacity.
pub struct LibraryTagReply {
    pub(crate) reply: LibraryReply<LibraryTagValue>,
    pub(crate) writing: bool,
}

impl LibraryTagReply {
    pub fn value(&self) -> &LibraryTagValue {
        self.reply.value()
    }

    pub fn into_json<T: Serialize>(
        self,
        project: impl FnOnce(LibraryTagValue) -> T,
    ) -> Result<Bytes, PersistenceError> {
        let failure = match (self.writing, self.reply.value()) {
            (true, LibraryTagValue::Tag(Some(_))) => PersistenceError::CommittedReplyTooLarge,
            (true, LibraryTagValue::Assignments(_)) => PersistenceError::CommitUnknown,
            _ => PersistenceError::Worker,
        };
        self.reply
            .into_reserved_json(TAG_WIRE_BYTES, project)
            .map_err(|_| failure)
    }
}

impl EmulebbCore {
    /// Validate before admission; the profile owner completes admitted SQL work.
    pub async fn library_tags(&self, request: &LibraryTagRequest) -> Result<LibraryTagReply> {
        request.validate()?;
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner.library_tags(request).await??)
    }
}
