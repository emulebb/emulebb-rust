//! Capture ordered live-cache pages without retaining the cache lock across writes.

use std::sync::Arc;

use anyhow::{Result, ensure};
use emulebb_metadata::MetadataKadPublishChange;
use time::OffsetDateTime;

use super::{
    KadLocalStore, keyword_snapshot, metadata_keyword_publish, metadata_note_publish,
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
                        let change =
                            (entry.observed_at + self.config.keyword_ttl > cutoff).then(|| {
                                let mut snapshot = keyword_snapshot(entry, &self.keyword_tracker);
                                snapshot.publisher_observations.retain(|publisher| {
                                    publisher.last_seen + self.config.keyword_ttl > cutoff
                                });
                                metadata_keyword_publish(&snapshot)
                                    .map(MetadataKadPublishChange::UpsertKeyword)
                            });
                        (Keyword(Some(key)), change)
                    }),
                Some(Source(None)),
            ),
            Source(after) => {
                let start = after.map_or(0, |position| {
                    self.source_entries
                        .partition_point(|entry| entry.position <= position)
                });
                capture(
                    self.source_entries[start..]
                        .iter()
                        .take_while(|entry| entry.position < bounds.source_note_position)
                        .map(|entry| {
                            let change = (entry.observed_at + self.config.source_ttl > cutoff)
                                .then(|| {
                                    metadata_source_publish(&entry.into())
                                        .map(MetadataKadPublishChange::UpsertSource)
                                });
                            (Source(Some(entry.position)), change)
                        }),
                    Some(Note(None)),
                )
            }
            Note(after) => {
                let start = after.map_or(0, |position| {
                    self.notes_entries
                        .partition_point(|entry| entry.position <= position)
                });
                capture(
                    self.notes_entries[start..]
                        .iter()
                        .take_while(|entry| entry.position < bounds.source_note_position)
                        .map(|entry| {
                            let change =
                                (entry.observed_at + self.config.notes_ttl > cutoff).then(|| {
                                    metadata_note_publish(&entry.into())
                                        .map(MetadataKadPublishChange::UpsertNote)
                                });
                            (Note(Some(entry.position)), change)
                        }),
                    None,
                )
            }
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
        use super::super::source::{StoredSourcePublish, upsert_source_entry};
        use KadPublishReconcileCursor::{Note, Source};

        let now = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
        let mut store = KadLocalStore::new(KadLocalStoreConfig {
            enabled: true,
            ..Default::default()
        });
        for index in 0..70u16 {
            let position = store.allocate_publish_position();
            store.source_entries.push(StoredSourcePublish {
                position,
                observed_at: now,
                target: NodeId::from_bytes([1; 16]),
                publisher_id: NodeId::from_bytes([2; 16]),
                source_ip: Ipv4Addr::new(192, 0, 2, 1),
                source_tcp_port: 1000 + index,
                source_udp_port: 2000 + index,
                tags: Vec::new(),
            });
        }
        let bounds = store.publish_reconciliation_bounds(now);
        let first_page = store
            .publish_reconciliation_page(Source(None), bounds)
            .unwrap();
        assert_eq!(first_page.changes.len(), 64);
        assert_eq!(first_page.next, Some(Source(Some(63))));

        // Removing a preceding entry shifts vector indexes but cannot move the cursor.
        store.source_entries.remove(0);
        let mut refreshed = store.source_entries[64].clone();
        refreshed.position = store.allocate_publish_position();
        refreshed.source_udp_port = 4000;
        upsert_source_entry(&mut store.source_entries, 100, 100, refreshed, |_, _| {});
        let mut inserted = store.source_entries.last().unwrap().clone();
        inserted.position = store.allocate_publish_position();
        inserted.source_tcp_port = 1100;
        inserted.source_udp_port = 2100;
        upsert_source_entry(&mut store.source_entries, 100, 100, inserted, |_, _| {});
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
