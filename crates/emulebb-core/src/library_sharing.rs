//! Explicit complete-library sharing changes, ordered by the profile owner.
use crate::{EmulebbCore, LibraryReply, PersistenceError};
use anyhow::Result;
use bytes::Bytes;
use std::sync::Arc;

// At most 100 outcomes, each with a fixed-size hash and bounded error text.
pub(crate) const SHARING_WIRE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct LibrarySharingRequest {
    pub enabled: bool,
    pub hashes: Vec<String>,
}
impl LibrarySharingRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        crate::library_policy::validate_hashes(&self.hashes)
    }
    pub(crate) fn payload_bytes(&self) -> Option<usize> {
        self.hashes
            .capacity()
            .checked_mul(std::mem::size_of::<String>())?
            .checked_add(
                self.hashes
                    .iter()
                    .try_fold(0usize, |sum, hash| sum.checked_add(hash.capacity()))?,
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibraryFileChange {
    Changed,
    Unchanged,
    NotFound,
}

#[derive(Debug)]
pub struct LibrarySharingOutcome {
    pub hash: String,
    pub outcome: std::result::Result<LibraryFileChange, PersistenceError>,
}

/// An ordered batch receipt with response bytes admitted before any item runs.
pub struct LibrarySharingReply(pub(crate) LibraryReply<Vec<LibrarySharingOutcome>>);

impl LibrarySharingReply {
    pub fn value(&self) -> &[LibrarySharingOutcome] {
        self.0.value()
    }

    pub fn into_json<T: serde::Serialize>(
        self,
        project: impl FnOnce(Vec<LibrarySharingOutcome>) -> T,
    ) -> Result<Bytes, PersistenceError> {
        self.0
            .into_reserved_json(SHARING_WIRE_BYTES, project)
            // A lost batch receipt cannot describe which individual writes committed.
            .map_err(|_| PersistenceError::CommitUnknown)
    }
}

impl EmulebbCore {
    /// Validate before admission; admitted batches remain owned through commit,
    /// publication and all request-order outcomes after caller disconnect.
    pub async fn set_library_sharing(
        &self,
        request: &LibrarySharingRequest,
    ) -> Result<LibrarySharingReply> {
        request.validate()?;
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner
            .library_sharing(request, || Arc::clone(&self.ed2k_transfers))
            .await?)
    }
}
