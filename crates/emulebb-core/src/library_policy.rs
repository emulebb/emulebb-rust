//! Shared bounded library selections and retained public replies.
use crate::persistence_owner::{ByteLease, PersistenceError};
use anyhow::{Result, ensure};
use bytes::Bytes;
use emulebb_ed2k::ed2k_transfer::{LocalMutationError, encode_bounded_json};
use serde::Serialize;

pub(crate) const RESULT_BYTES: usize = 64 * 1024;

/// Decode the canonical lowercase MD4 identifier used by the native API.
pub fn parse_canonical_md4(input: &str) -> Option<[u8; 16]> {
    let mut bytes = [0; 16];
    if input.len() != bytes.len() * 2 {
        return None;
    }
    data_encoding::HEXLOWER
        .decode_mut(input.as_bytes(), &mut bytes)
        .ok()?;
    Some(bytes)
}

pub(crate) fn validate_hash(hash: &str) -> Result<()> {
    ensure!(
        parse_canonical_md4(hash).is_some(),
        "hash must be 32 lowercase hexadecimal characters"
    );
    Ok(())
}

pub(crate) fn validate_hashes(hashes: &[String]) -> Result<()> {
    ensure!(
        (1..=100).contains(&hashes.len()),
        "library changes require 1..100 hashes"
    );
    let mut seen = std::collections::HashSet::with_capacity(hashes.len());
    for hash in hashes {
        validate_hash(hash)?;
        ensure!(seen.insert(hash), "library changes require distinct hashes");
    }
    Ok(())
}

/// The profile owner keeps the result charged while it is retained.
pub struct LibraryReply<T> {
    pub(crate) value: T,
    pub(crate) lease: ByteLease,
}

impl<T> LibraryReply<T> {
    pub fn value(&self) -> &T {
        &self.value
    }

    /// Project a bounded response without releasing its retained owner charge.
    pub fn map<U>(self, project: impl FnOnce(T) -> U) -> LibraryReply<U> {
        LibraryReply {
            value: project(self.value),
            lease: self.lease,
        }
    }

    /// Retain separately admitted wire bytes until the last body clone drops.
    pub fn serialize_json_ref(&self, document: &impl Serialize) -> Result<Bytes, PersistenceError> {
        self.serialize_json_ref_with_limit(document, self.lease.output_limit())
    }

    /// Retain the wire bytes of a response with its own maximum encoded size.
    pub fn serialize_json_ref_with_limit(
        &self,
        document: &impl Serialize,
        limit: usize,
    ) -> Result<Bytes, PersistenceError> {
        let limit = limit.min(self.lease.output_limit());
        let (value, lease) = encode_bounded_json(document, limit, |bytes| {
            self.lease.reserve_output(bytes).map_err(Into::into)
        })
        .map_err(|error| {
            if let Some(error) = error.downcast_ref::<PersistenceError>() {
                return error.clone();
            }
            if matches!(
                error.downcast_ref::<LocalMutationError>(),
                Some(LocalMutationError::TooLarge)
            ) {
                return PersistenceError::TooLarge;
            }
            tracing::warn!(%error, "failed to encode a retained JSON response");
            PersistenceError::Storage("could not encode the response".into())
        })?;
        Ok(Bytes::from_owner(LibraryReply { value, lease }))
    }

    /// Encode within wire capacity reserved alongside the value at admission.
    pub(crate) fn into_reserved_json<U: Serialize>(
        self,
        wire_limit: usize,
        project: impl FnOnce(T) -> U,
    ) -> Result<Bytes, PersistenceError> {
        let Self { value, mut lease } = self;
        let document = project(value);
        let (value, ()) =
            encode_bounded_json(&document, wire_limit, |_| Ok(())).map_err(|error| {
                if matches!(
                    error.downcast_ref::<LocalMutationError>(),
                    Some(LocalMutationError::TooLarge)
                ) {
                    return PersistenceError::TooLarge;
                }
                tracing::warn!(%error, "could not encode the reserved mutation reply");
                PersistenceError::Worker
            })?;
        drop(document);
        lease.shrink_to(value.len())?;
        Ok(Bytes::from_owner(LibraryReply { value, lease }))
    }
}

impl AsRef<[u8]> for LibraryReply<Box<[u8]>> {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}
