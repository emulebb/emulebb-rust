//! Result backing retains the original registry charge through owned conversion.
use super::capacity::CapacityLease;

/// An admitted read result. Borrow its value or convert it while retaining the
/// same capacity charge; dropping it releases both backing and admission bytes.
#[derive(Debug)]
pub struct RetainedRead<T> {
    value: T,
    lease: CapacityLease,
}
impl<T> RetainedRead<T> {
    pub fn upload_permit(&self) -> Option<std::sync::Arc<super::capacity::UploadReadPermit>> {
        self.lease.upload_permit()
    }
    pub(super) fn new(value: T, lease: CapacityLease) -> Self {
        Self { value, lease }
    }
    /// Internal projections may move backing within the existing read workspace.
    /// Allocating encoders must separately admit their simultaneous output.
    pub(in crate::ed2k_transfer) fn map<U>(self, convert: impl FnOnce(T) -> U) -> RetainedRead<U> {
        RetainedRead {
            value: convert(self.value),
            lease: self.lease,
        }
    }
    /// Admit a consumer projection before constructing it. `bytes` must cover
    /// all retained output and simultaneous conversion scratch; moved source
    /// backing remains charged by both allowances until conversion finishes.
    /// Errors and unwinding release both allowances with their actual backing.
    pub fn try_project<U>(
        self,
        bytes: usize,
        convert: impl FnOnce(T) -> anyhow::Result<U>,
    ) -> anyhow::Result<RetainedRead<U>> {
        let output_lease = self.lease.reserve_result(bytes)?;
        let output = convert(self.value)?;
        drop(self.lease);
        Ok(RetainedRead::new(output, output_lease))
    }

    /// Retain input and separately admitted output through an asynchronous
    /// projection. Cancellation drops the projection's backing before its leases.
    pub async fn try_project_async<U, F>(
        self,
        bytes: usize,
        convert: impl FnOnce(T) -> F,
    ) -> anyhow::Result<RetainedRead<U>>
    where
        F: std::future::Future<Output = anyhow::Result<U>>,
    {
        let output_lease = self.lease.reserve_result(bytes)?;
        let output = convert(self.value).await?;
        drop(self.lease);
        Ok(RetainedRead::new(output, output_lease))
    }

    /// Encode JSON into separately admitted exact-size backing. Input and output
    /// share the existing registry budget while both are live. Saturation and
    /// serialization errors release all backing owned by this call.
    pub fn serialize_json(self) -> anyhow::Result<RetainedRead<Box<[u8]>>>
    where
        T: serde::Serialize,
    {
        let encoded = self.serialize_json_ref(&self.value)?;
        drop(self);
        Ok(encoded)
    }

    /// Encode borrowed response framing while retaining this input charge.
    /// The caller still owns the input; only the exact encoded backing receives
    /// another allowance. Newly allocated projection data needs its own charge.
    pub fn serialize_json_ref<U: serde::Serialize>(
        &self,
        value: &U,
    ) -> anyhow::Result<RetainedRead<Box<[u8]>>> {
        let (encoded, lease) = encode_bounded_json(value, self.lease.transient_limit(), |bytes| {
            self.lease.reserve_result(bytes)
        })?;
        Ok(RetainedRead::new(encoded, lease))
    }
}

impl RetainedRead<()> {
    /// Project with capacity reserved before an operation took effect. The
    /// reservation must cover the resulting backing and conversion scratch.
    pub fn project<T, U>(
        self,
        source: RetainedRead<T>,
        convert: impl FnOnce(T) -> U,
    ) -> RetainedRead<U> {
        let RetainedRead { value, lease } = source;
        let output = convert(value);
        drop(lease);
        RetainedRead::new(output, self.lease)
    }
}

impl AsRef<[u8]> for RetainedRead<Box<[u8]>> {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}

impl super::LocalMutationRegistry {
    pub(in crate::ed2k_transfer) async fn retain_upload_read<T, F>(
        &self,
        bytes: usize,
        read: impl FnOnce() -> F,
    ) -> anyhow::Result<RetainedRead<T>>
    where
        F: std::future::Future<Output = anyhow::Result<T>>,
    {
        let lease = {
            let state = self
                .state
                .lock()
                .map_err(|_| super::LocalMutationError::Unknown)?;
            anyhow::ensure!(!state.sealed, super::LocalMutationError::Closing);
            anyhow::ensure!(!state.faulted, super::LocalMutationError::Unknown);
            let permit = state.capacity.start_upload_read()?;
            state.capacity.reserve_upload(bytes, false, permit)?
        };
        let value = read().await?;
        Ok(RetainedRead::new(value, lease))
    }

    /// Admit an in-memory read before cloning its backing. This shares the
    /// existing byte budget and does not create a worker or filesystem slot.
    pub(in crate::ed2k_transfer) async fn retain_read<T, F>(
        &self,
        bytes: usize,
        read: impl FnOnce() -> F,
    ) -> anyhow::Result<RetainedRead<T>>
    where
        F: std::future::Future<Output = anyhow::Result<T>>,
    {
        let lease = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| super::LocalMutationError::Unknown)?;
            Self::reap(&mut state);
            anyhow::ensure!(!state.sealed, super::LocalMutationError::Closing);
            anyhow::ensure!(!state.faulted, super::LocalMutationError::Unknown);
            state.capacity.reserve(bytes, false, false)?
        };
        let value = read().await?;
        Ok(RetainedRead::new(value, lease))
    }
}

/// Size a stable JSON document and reserve its backing before allocating it.
/// The caller retains the reservation alongside the returned bytes.
pub fn encode_bounded_json<L>(
    value: &impl serde::Serialize,
    limit: usize,
    reserve: impl FnOnce(usize) -> anyhow::Result<L>,
) -> anyhow::Result<(Box<[u8]>, L)> {
    let length = bounded_json_len(value, limit)?;
    // Escaped text can expand sixfold. Reserve simultaneous output separately.
    let lease = reserve(length)?;
    let mut encoded = vec![0u8; length].into_boxed_slice();
    let mut remaining = encoded.as_mut();
    // A stateful serializer cannot grow this fixed slice beyond admission.
    serde_json::to_writer(&mut remaining, value)?;
    anyhow::ensure!(remaining.is_empty(), "read encoding length changed");
    Ok((encoded, lease))
}

/// Measure the JSON encoding without allocating its buffer, stopping at the limit.
pub fn bounded_json_len(value: &impl serde::Serialize, limit: usize) -> anyhow::Result<usize> {
    let mut length = EncodedLength {
        length: Some(0),
        limit,
    };
    let measured = serde_json::to_writer(&mut length, value);
    let length = length.length.ok_or(super::LocalMutationError::TooLarge)?;
    measured?;
    Ok(length)
}

struct EncodedLength {
    length: Option<usize>,
    limit: usize,
}
impl std::io::Write for EncodedLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.length = self.length.and_then(|length| {
            length
                .checked_add(bytes.len())
                .filter(|&length| length <= self.limit)
        });
        if self.length.is_none() {
            return Err(std::io::Error::other(super::LocalMutationError::TooLarge));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<T> std::ops::Deref for RetainedRead<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: serde::Serialize> serde::Serialize for RetainedRead<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value.serialize(serializer)
    }
}

impl<'a, T> IntoIterator for &'a RetainedRead<Vec<T>> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.value.iter()
    }
}

#[cfg(test)]
mod tests;
