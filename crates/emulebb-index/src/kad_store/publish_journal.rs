use std::{collections::VecDeque, sync::Arc};

use emulebb_metadata::MetadataKadPublishChange;

pub(super) const MAX_PENDING_ROWS: usize = 512;
const MAX_PENDING_BYTES: usize = 1024 * 1024;
pub(super) const MAX_BATCH_ROWS: usize = 64;
pub(super) const MAX_BATCH_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Default)]
pub(super) struct PublishJournal {
    pending: VecDeque<MetadataKadPublishChange>,
    bytes: usize,
    needs_reconciliation: bool,
}

impl PublishJournal {
    pub(super) fn request_reconciliation(&mut self) {
        self.pending.clear();
        self.bytes = 0;
        self.needs_reconciliation = true;
    }

    pub(super) fn take_reconciliation_request(&mut self) -> bool {
        std::mem::take(&mut self.needs_reconciliation)
    }

    pub(super) fn record(
        &mut self,
        change: impl FnOnce() -> anyhow::Result<MetadataKadPublishChange>,
    ) {
        if self.needs_reconciliation {
            return;
        }
        let Ok(change) = change() else {
            self.request_reconciliation();
            return;
        };
        let bytes = change.payload_bytes();
        if bytes > MAX_BATCH_BYTES
            || self.pending.len() >= MAX_PENDING_ROWS
            || self.bytes.saturating_add(bytes) > MAX_PENDING_BYTES
        {
            self.request_reconciliation();
            return;
        }
        self.bytes += bytes;
        self.pending.push_back(change);
    }

    pub(super) fn take_batch(&mut self) -> Option<Arc<[MetadataKadPublishChange]>> {
        if self.needs_reconciliation || self.pending.is_empty() {
            return None;
        }
        let mut bytes = 0;
        let count = self
            .pending
            .iter()
            .take(MAX_BATCH_ROWS)
            .take_while(|change| {
                bytes += change.payload_bytes();
                bytes <= MAX_BATCH_BYTES
            })
            .count();
        let batch = self.pending.drain(..count).collect::<Arc<[_]>>();
        self.bytes -= batch
            .iter()
            .map(MetadataKadPublishChange::payload_bytes)
            .sum::<usize>();
        Some(batch)
    }

    pub(super) fn restore_batch(&mut self, batch: &[MetadataKadPublishChange]) {
        if self.needs_reconciliation {
            return;
        }
        if self.pending.len().saturating_add(batch.len()) > MAX_PENDING_ROWS {
            self.request_reconciliation();
            return;
        }
        for change in batch.iter().rev() {
            let change = change.clone();
            self.bytes += change.payload_bytes();
            if self.bytes > MAX_PENDING_BYTES {
                self.request_reconciliation();
                return;
            }
            self.pending.push_front(change);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_metadata::MetadataKadPublishKey;

    fn deletion(size_bytes: u64) -> MetadataKadPublishChange {
        MetadataKadPublishChange::Delete(MetadataKadPublishKey::Keyword {
            target_node_id: "00".repeat(16),
            file_hash: "01".repeat(16),
            size_bytes,
        })
    }

    #[test]
    fn retry_prepends_the_failed_batch_and_bounds_its_size() {
        let mut journal = PublishJournal::default();
        for index in 0..=MAX_BATCH_ROWS as u64 {
            journal.record(|| Ok(deletion(index)));
        }
        let failed = journal.take_batch().unwrap();
        assert_eq!(failed.len(), MAX_BATCH_ROWS);
        journal.record(|| Ok(deletion(999)));
        journal.restore_batch(&failed);

        assert_eq!(journal.take_batch().unwrap().as_ref(), failed.as_ref());
        assert_eq!(
            journal.take_batch().unwrap().as_ref(),
            &[deletion(MAX_BATCH_ROWS as u64), deletion(999)]
        );
        assert!(journal.take_batch().is_none());
    }

    #[test]
    fn overflow_replaces_pending_rows_with_a_reconciliation_request() {
        let mut journal = PublishJournal::default();
        for index in 0..=MAX_PENDING_ROWS as u64 {
            journal.record(|| Ok(deletion(index)));
        }
        assert!(journal.take_batch().is_none());
        assert!(journal.take_reconciliation_request());
        assert!(journal.pending.is_empty());
        assert_eq!(journal.bytes, 0);
        journal.record(|| Ok(deletion(999)));
        assert_eq!(journal.take_batch().unwrap().as_ref(), &[deletion(999)]);
    }

    #[test]
    fn retry_charges_actual_cloned_capacity() {
        let mut journal = PublishJournal::default();
        let mut target_node_id = String::with_capacity(256);
        target_node_id.push_str(&"00".repeat(16));
        journal.record(|| {
            Ok(MetadataKadPublishChange::Delete(
                MetadataKadPublishKey::Keyword {
                    target_node_id,
                    file_hash: "01".repeat(16),
                    size_bytes: 1,
                },
            ))
        });
        let batch = journal.take_batch().unwrap();
        journal.restore_batch(&batch);
        assert_eq!(journal.take_batch().unwrap().as_ref(), batch.as_ref());
        assert_eq!(journal.bytes, 0);
    }
}
