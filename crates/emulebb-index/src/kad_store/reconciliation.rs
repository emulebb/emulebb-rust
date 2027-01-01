//! Capture ordered live-cache pages without retaining the cache lock across writes.

use std::sync::Arc;

use anyhow::{Result, ensure};
use emulebb_metadata::MetadataKadPublishChange;
use time::OffsetDateTime;

use super::{
    KadLocalStore, keyword, keyword_snapshot, metadata_keyword_publish, metadata_note_publish,
    metadata_source_publish,
    publish_journal::{MAX_BATCH_BYTES, MAX_BATCH_ROWS},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadPublishReconcileCursor {
    Keyword(Option<u64>),
    Source(Option<u64>),
    Note(Option<u64>),
}

#[derive(Clone, Copy)]
pub struct KadPublishReconcileBounds {
    cutoff: OffsetDateTime,
    keyword_position: u64,
    source_note_position: u64,
}

pub struct KadPublishReconcilePage {
    pub changes: Arc<[MetadataKadPublishChange]>,
    pub next: Option<KadPublishReconcileCursor>,
}

impl KadLocalStore {
    pub fn publish_reconciliation_bounds(
        &self,
        cutoff: OffsetDateTime,
    ) -> KadPublishReconcileBounds {
        KadPublishReconcileBounds {
            cutoff,
            keyword_position: self.keyword_entries.next_position(),
            source_note_position: self.next_publish_position,
        }
    }

    pub fn publish_reconciliation_page(
        &self,
        cursor: KadPublishReconcileCursor,
        bounds: KadPublishReconcileBounds,
    ) -> Result<KadPublishReconcilePage> {
        use KadPublishReconcileCursor::{Keyword, Note, Source};
        let cutoff = bounds.cutoff;
        match cursor {
            Keyword(after) => capture(
                self.keyword_entries
                    .after(after, bounds.keyword_position)
                    .map(|(key, entry)| {
                        let ttl = self.config.keyword_ttl;
                        let change = (!keyword::ttl_expired(entry.observed_at, ttl, cutoff))
                            .then(|| keyword_snapshot(entry, &self.keyword_tracker))
                            .and_then(|snapshot| {
                                keyword::with_live_publishers(snapshot, ttl, cutoff)
                            })
                            .map(|snapshot| {
                                metadata_keyword_publish(&snapshot)
                                    .map(MetadataKadPublishChange::UpsertKeyword)
                            });
                        (Keyword(Some(key)), change)
                    }),
                Some(Source(None)),
            ),
            Source(after) => capture(
                self.source_entries
                    .after(after, bounds.source_note_position)
                    .map(|(position, entry)| {
                        let change =
                            (entry.observed_at + self.config.source_ttl > cutoff).then(|| {
                                metadata_source_publish(&entry.into())
                                    .map(MetadataKadPublishChange::UpsertSource)
                            });
                        (Source(Some(position)), change)
                    }),
                Some(Note(None)),
            ),
            Note(after) => capture(
                self.notes_entries
                    .after(after, bounds.source_note_position)
                    .map(|(position, entry)| {
                        let change =
                            (entry.observed_at + self.config.notes_ttl > cutoff).then(|| {
                                metadata_note_publish(&entry.into())
                                    .map(MetadataKadPublishChange::UpsertNote)
                            });
                        (Note(Some(position)), change)
                    }),
                None,
            ),
        }
    }
}

fn capture(
    rows: impl Iterator<
        Item = (
            KadPublishReconcileCursor,
            Option<Result<MetadataKadPublishChange>>,
        ),
    >,
    following_family: Option<KadPublishReconcileCursor>,
) -> Result<KadPublishReconcilePage> {
    let mut changes = Vec::new();
    let mut bytes = 0;
    let mut last = None;
    let mut scanned = 0;
    for (position, change) in rows.take(MAX_BATCH_ROWS) {
        if let Some(change) = change.transpose()? {
            let charge = change.payload_bytes();
            ensure!(
                charge <= MAX_BATCH_BYTES,
                "Kad publish cache row exceeds a reconciliation page"
            );
            if bytes + charge > MAX_BATCH_BYTES {
                return Ok(KadPublishReconcilePage {
                    changes: changes.into(),
                    next: last,
                });
            }
            bytes += charge;
            changes.push(change);
        }
        last = Some(position);
        scanned += 1;
    }
    Ok(KadPublishReconcilePage {
        changes: changes.into(),
        next: if scanned == MAX_BATCH_ROWS {
            last
        } else {
            following_family
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KadLocalStoreConfig;
    use emulebb_kad_proto::NodeId;
    use std::net::Ipv4Addr;

    #[test]
    fn source_pages_keep_their_position_across_removal_and_refresh() {
        use KadPublishReconcileCursor::{Note, Source};
        use emulebb_kad_proto::{Tag, TagValue, tag_name};

        let now = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
        let mut store = KadLocalStore::new(KadLocalStoreConfig {
            enabled: true,
            ..Default::default()
        });
        let publish = |store: &mut KadLocalStore, index: u16, port, at| {
            let tags = [
                Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
                Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(1000 + index)),
            ];
            store
                .record_source_publish(
                    NodeId::from_bytes([1; 16]),
                    NodeId::from_bytes([2; 16]),
                    Ipv4Addr::new(192, 0, 2, 1),
                    port,
                    &tags,
                    at,
                )
                .reply_load()
                .unwrap();
        };
        let ttl = store.config.source_ttl;
        for index in 0..70u16 {
            let at = if index == 0 {
                now - ttl + std::time::Duration::from_secs(1)
            } else {
                now
            };
            publish(&mut store, index, 2000 + index, at);
        }
        let bounds = store.publish_reconciliation_bounds(now);
        let first_page = store
            .publish_reconciliation_page(Source(None), bounds)
            .unwrap();
        assert_eq!(first_page.changes.len(), 64);
        assert_eq!(first_page.next, Some(Source(Some(63))));

        // Expire the first entry, refresh position 65 and insert beyond the bound.
        let later = now + std::time::Duration::from_secs(1);
        publish(&mut store, 65, 4000, later);
        publish(&mut store, 100, 2100, later);
        assert_eq!(store.source_entry_count(), 70);
        let second_page = store
            .publish_reconciliation_page(first_page.next.unwrap(), bounds)
            .unwrap();
        let ports = second_page
            .changes
            .iter()
            .map(|change| {
                let MetadataKadPublishChange::UpsertSource(source) = change else {
                    panic!("expected a source publication");
                };
                (source.source_tcp_port, source.source_udp_port)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            ports,
            [
                (1064, 2064),
                (1065, 4000),
                (1066, 2066),
                (1067, 2067),
                (1068, 2068),
                (1069, 2069)
            ]
        );
        assert_eq!(second_page.next, Some(Note(None)));
    }
}
