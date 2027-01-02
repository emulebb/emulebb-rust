use std::{
    collections::HashSet,
    io::{Cursor, Read},
    net::Ipv4Addr,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use binrw::{BinRead, BinWrite};
use emulebb_kad_proto::{Ed2kHash, NodeId, Tag};
use emulebb_metadata::{
    MetadataKadKeywordPublish, MetadataKadNotePublish, MetadataKadPublishCache,
    MetadataKadSourcePublish,
};
use time::OffsetDateTime;

// Stock bounds one publisher list at 100. A 1 KiB UTF-8 name covers normal
// filesystem components on all supported targets and bounds cache expansion.
pub(crate) const MAX_KEYWORD_PUBLISHERS: usize = 100;
pub(crate) const MAX_KEYWORD_FILENAME_BYTES: usize = 1024;
// Count, then IPv4, two timestamps, filename length and bytes, and a
// presence byte plus at most one 20-byte AICH root per observation.
const MAX_PUBLISHER_OBSERVATION_BYTES: usize =
    1 + MAX_KEYWORD_PUBLISHERS * (43 + MAX_KEYWORD_FILENAME_BYTES);

#[derive(Debug, Clone, PartialEq, Default)]
pub struct KadPublishCacheSnapshot {
    pub keyword_publishes: Vec<KadKeywordPublishSnapshot>,
    pub source_publishes: Vec<KadSourcePublishSnapshot>,
    pub note_publishes: Vec<KadNotePublishSnapshot>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KadKeywordPublishSnapshot {
    pub observed_at: OffsetDateTime,
    pub target: NodeId,
    pub file_hash: Ed2kHash,
    pub tags: Vec<Tag>,
    pub load: Option<u8>,
    pub publisher_observations: Vec<KadKeywordPublisherObservation>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KadKeywordPublisherObservation {
    pub publisher: Ipv4Addr,
    pub name: Option<Arc<str>>,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub aich_root: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KadSourcePublishSnapshot {
    pub observed_at: OffsetDateTime,
    pub target: NodeId,
    pub publisher_id: NodeId,
    pub source_ip: Ipv4Addr,
    pub source_tcp_port: u16,
    pub source_udp_port: u16,
    pub tags: Vec<Tag>,
    pub load: Option<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KadNotePublishSnapshot {
    pub observed_at: OffsetDateTime,
    pub target: NodeId,
    pub publisher_id: NodeId,
    pub publisher_ip: Ipv4Addr,
    pub tags: Vec<Tag>,
    pub load: Option<u8>,
}

pub fn metadata_from_publish_snapshot(
    snapshot: &KadPublishCacheSnapshot,
) -> Result<MetadataKadPublishCache> {
    Ok(MetadataKadPublishCache {
        keyword_publishes: snapshot
            .keyword_publishes
            .iter()
            .map(metadata_keyword_publish)
            .collect::<Result<Vec<_>>>()?,
        source_publishes: snapshot
            .source_publishes
            .iter()
            .map(metadata_source_publish)
            .collect::<Result<Vec<_>>>()?,
        note_publishes: snapshot
            .note_publishes
            .iter()
            .map(metadata_note_publish)
            .collect::<Result<Vec<_>>>()?,
    })
}

pub fn publish_snapshot_from_metadata(
    metadata: MetadataKadPublishCache,
) -> Result<KadPublishCacheSnapshot> {
    Ok(KadPublishCacheSnapshot {
        keyword_publishes: metadata
            .keyword_publishes
            .into_iter()
            .map(keyword_publish_from_metadata)
            .collect::<Result<Vec<_>>>()?,
        source_publishes: metadata
            .source_publishes
            .into_iter()
            .map(source_publish_from_metadata)
            .collect::<Result<Vec<_>>>()?,
        note_publishes: metadata
            .note_publishes
            .into_iter()
            .map(note_publish_from_metadata)
            .collect::<Result<Vec<_>>>()?,
    })
}

pub(crate) fn metadata_keyword_publish(
    publish: &KadKeywordPublishSnapshot,
) -> Result<MetadataKadKeywordPublish> {
    Ok(MetadataKadKeywordPublish {
        size_bytes: crate::kad_store::keyword_cache_size(&publish.tags),
        target_node_id: publish.target.to_string(),
        file_hash: publish.file_hash.to_string(),
        raw_tags: encode_tags(&publish.tags)?,
        publisher_observations: encode_publisher_observations(&publish.publisher_observations)?,
        load: publish.load,
        observed_at_s: publish.observed_at.unix_timestamp(),
    })
}

pub(crate) fn metadata_source_publish(
    publish: &KadSourcePublishSnapshot,
) -> Result<MetadataKadSourcePublish> {
    Ok(MetadataKadSourcePublish {
        target_node_id: publish.target.to_string(),
        publisher_id: publish.publisher_id.to_string(),
        file_hash: target_file_hash(publish.target).to_string(),
        source_ip: publish.source_ip.to_string(),
        source_tcp_port: publish.source_tcp_port,
        source_udp_port: publish.source_udp_port,
        raw_tags: encode_tags(&publish.tags)?,
        load: publish.load,
        observed_at_s: publish.observed_at.unix_timestamp(),
    })
}

pub(crate) fn metadata_note_publish(
    publish: &KadNotePublishSnapshot,
) -> Result<MetadataKadNotePublish> {
    Ok(MetadataKadNotePublish {
        target_node_id: publish.target.to_string(),
        publisher_id: publish.publisher_id.to_string(),
        publisher_ip: publish.publisher_ip.to_string(),
        file_hash: Some(target_file_hash(publish.target).to_string()),
        raw_tags: encode_tags(&publish.tags)?,
        load: publish.load,
        observed_at_s: publish.observed_at.unix_timestamp(),
    })
}

fn keyword_publish_from_metadata(
    publish: MetadataKadKeywordPublish,
) -> Result<KadKeywordPublishSnapshot> {
    let tags = decode_tags(&publish.raw_tags)?;
    ensure!(
        publish.size_bytes == crate::kad_store::keyword_cache_size(&tags),
        "stored keyword identity differs from its wire tags"
    );
    let publisher_observations = decode_publisher_observations(&publish.publisher_observations)?;
    let observed_at = timestamp_s(publish.observed_at_s, "Kad keyword observed_at_s")?;
    // SQLite stores the row clock in seconds, while votes retain nanoseconds.
    // Recover the fraction only for a matching second so a valid publisher
    // survives a restart until its exact expiry without extending older rows.
    let observed_at = publisher_observations
        .iter()
        .map(|vote| vote.last_seen)
        .max()
        .filter(|latest| latest.unix_timestamp() == publish.observed_at_s)
        .unwrap_or(observed_at);
    Ok(KadKeywordPublishSnapshot {
        observed_at,
        target: publish.target_node_id.parse()?,
        file_hash: publish.file_hash.parse()?,
        tags,
        load: publish.load,
        publisher_observations,
    })
}

fn encode_publisher_observations(
    observations: &[KadKeywordPublisherObservation],
) -> Result<Vec<u8>> {
    if observations.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(
        observations.len() <= MAX_KEYWORD_PUBLISHERS,
        "too many cached Kad publisher observations"
    );
    let mut publishers = HashSet::with_capacity(observations.len());
    let mut data = vec![u8::try_from(observations.len())?];
    for vote in observations {
        ensure!(
            publishers.insert(vote.publisher),
            "duplicate cached Kad publisher"
        );
        ensure!(
            vote.first_seen <= vote.last_seen,
            "inverted Kad publisher observation times"
        );
        let first_seen = i64::try_from(vote.first_seen.unix_timestamp_nanos())
            .context("invalid Kad publisher observation time")?;
        let last_seen = i64::try_from(vote.last_seen.unix_timestamp_nanos())
            .context("invalid Kad publisher observation time")?;
        data.extend_from_slice(&vote.publisher.octets());
        data.extend_from_slice(&first_seen.to_le_bytes());
        data.extend_from_slice(&last_seen.to_le_bytes());
        if let Some(name) = &vote.name {
            ensure!(
                (1..=MAX_KEYWORD_FILENAME_BYTES).contains(&name.len()),
                "invalid Kad filename vote length"
            );
            data.extend_from_slice(&u16::try_from(name.len())?.to_le_bytes());
            data.extend_from_slice(name.as_bytes());
        } else {
            data.extend_from_slice(&0u16.to_le_bytes());
        }
        data.push(u8::from(vote.aich_root.is_some()));
        if let Some(root) = &vote.aich_root {
            data.extend_from_slice(root);
        }
    }
    Ok(data.into_boxed_slice().into_vec())
}

fn decode_publisher_observations(raw: &[u8]) -> Result<Vec<KadKeywordPublisherObservation>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(
        raw.len() <= MAX_PUBLISHER_OBSERVATION_BYTES,
        "cached Kad publisher observations too large"
    );
    let mut cursor = Cursor::new(raw);
    let count = usize::from(u8::read_le(&mut cursor)?);
    ensure!(
        (1..=MAX_KEYWORD_PUBLISHERS).contains(&count),
        "invalid count of cached Kad publisher observations"
    );
    let mut observations = Vec::with_capacity(count);
    let mut publishers = HashSet::with_capacity(count);
    for _ in 0..count {
        let mut address = [0; 4];
        cursor.read_exact(&mut address)?;
        let publisher = Ipv4Addr::from(address);
        ensure!(
            publishers.insert(publisher),
            "duplicate cached Kad publisher"
        );
        let first_seen =
            OffsetDateTime::from_unix_timestamp_nanos(i64::read_le(&mut cursor)?.into())?;
        let last_seen =
            OffsetDateTime::from_unix_timestamp_nanos(i64::read_le(&mut cursor)?.into())?;
        ensure!(
            first_seen <= last_seen,
            "inverted Kad publisher observation times"
        );
        let len = usize::from(u16::read_le(&mut cursor)?);
        ensure!(
            len <= MAX_KEYWORD_FILENAME_BYTES,
            "invalid Kad filename vote length"
        );
        let start = usize::try_from(cursor.position())?;
        let name = raw
            .get(start..start + len)
            .context("truncated Kad filename vote")?;
        cursor.set_position(u64::try_from(start + len)?);
        let aich_root = match u8::read_le(&mut cursor)? {
            0 => None,
            1 => {
                let mut root = [0; 20];
                cursor.read_exact(&mut root)?;
                Some(root)
            }
            _ => anyhow::bail!("invalid Kad publisher AICH presence flag"),
        };
        observations.push(KadKeywordPublisherObservation {
            publisher,
            name: if name.is_empty() {
                None
            } else {
                Some(Arc::from(std::str::from_utf8(name)?))
            },
            first_seen,
            last_seen,
            aich_root,
        });
    }
    ensure!(
        usize::try_from(cursor.position())? == raw.len(),
        "trailing Kad publisher observation bytes"
    );
    Ok(observations)
}

fn source_publish_from_metadata(
    publish: MetadataKadSourcePublish,
) -> Result<KadSourcePublishSnapshot> {
    Ok(KadSourcePublishSnapshot {
        observed_at: timestamp_s(publish.observed_at_s, "Kad source observed_at_s")?,
        target: publish.target_node_id.parse()?,
        publisher_id: publish.publisher_id.parse()?,
        source_ip: publish.source_ip.parse()?,
        source_tcp_port: publish.source_tcp_port,
        source_udp_port: publish.source_udp_port,
        tags: decode_tags(&publish.raw_tags)?,
        load: publish.load,
    })
}

fn note_publish_from_metadata(publish: MetadataKadNotePublish) -> Result<KadNotePublishSnapshot> {
    Ok(KadNotePublishSnapshot {
        observed_at: timestamp_s(publish.observed_at_s, "Kad note observed_at_s")?,
        target: publish.target_node_id.parse()?,
        publisher_id: publish.publisher_id.parse()?,
        publisher_ip: publish.publisher_ip.parse()?,
        tags: decode_tags(&publish.raw_tags)?,
        load: publish.load,
    })
}

fn encode_tags(tags: &[Tag]) -> Result<Vec<u8>> {
    ensure!(
        u16::try_from(tags.len()).is_ok(),
        "Kad publish tag list exceeds u16 entries"
    );
    let mut cursor = Cursor::new(Vec::new());
    (tags.len() as u16).write_le(&mut cursor)?;
    for tag in tags {
        tag.write_le(&mut cursor)?;
    }
    Ok(cursor.into_inner().into_boxed_slice().into_vec())
}

fn decode_tags(raw: &[u8]) -> Result<Vec<Tag>> {
    let mut cursor = Cursor::new(raw);
    let tag_count = u16::read_le(&mut cursor).context("Kad publish tag count is missing")? as usize;
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        tags.push(Tag::read_le(&mut cursor).context("invalid Kad publish tag payload")?);
    }
    ensure!(
        cursor.position() == raw.len() as u64,
        "Kad publish tag payload has trailing bytes"
    );
    Ok(tags)
}

fn target_file_hash(target: NodeId) -> Ed2kHash {
    Ed2kHash::from_bytes(target.to_be_bytes())
}

fn timestamp_s(value: i64, label: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(value).with_context(|| format!("invalid {label}: {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_kad_proto::{
        SearchKeyReq, SearchNotesReq, SearchSourceReq, TagName, TagValue, tag_name,
    };
    use std::time::Duration;

    use crate::{KadLocalStore, KadLocalStoreConfig};

    #[test]
    fn publisher_observations_reject_bad_counts_duplicates_and_partial_records() {
        let now = OffsetDateTime::from_unix_timestamp_nanos(-100_000_000_123).unwrap();
        let vote = KadKeywordPublisherObservation {
            publisher: Ipv4Addr::new(192, 0, 2, 1),
            name: Some(Arc::from("Release.iso")),
            first_seen: now,
            last_seen: now,
            aich_root: Some([0x44; 20]),
        };
        let encoded = encode_publisher_observations(std::slice::from_ref(&vote)).unwrap();
        assert_eq!(&encoded[5..13], &(-100_000_000_123i64).to_le_bytes());
        assert_eq!(
            decode_publisher_observations(&encoded).unwrap(),
            vec![vote.clone()]
        );
        assert!(decode_publisher_observations(&[101]).is_err());
        assert!(decode_publisher_observations(&encoded[..encoded.len() - 1]).is_err());
        assert!(encode_publisher_observations(&[vote.clone(), vote.clone()]).is_err());
        let mut extra = encoded;
        extra.push(0);
        assert!(decode_publisher_observations(&extra).is_err());
        let unnamed = KadKeywordPublisherObservation { name: None, ..vote };
        let encoded = encode_publisher_observations(std::slice::from_ref(&unnamed)).unwrap();
        assert_eq!(decode_publisher_observations(&encoded).unwrap(), [unnamed]);
    }

    #[test]
    fn large_keyword_row_retains_only_the_serialized_bytes() {
        let now = OffsetDateTime::from_unix_timestamp(100).unwrap();
        let name: Arc<str> = Arc::from("x".repeat(MAX_KEYWORD_FILENAME_BYTES));
        let snapshot = KadKeywordPublishSnapshot {
            observed_at: now,
            target: "00112233445566778899aabbccddeeff".parse().unwrap(),
            file_hash: "11112222333344445555666677778888".parse().unwrap(),
            tags: vec![
                Tag::filename("Sample.bin"),
                Tag::new_short(
                    tag_name::DESCRIPTION,
                    TagValue::String("x".repeat(64 * 1024 - 128)),
                ),
            ],
            load: None,
            publisher_observations: (1..=100u8)
                .map(|octet| KadKeywordPublisherObservation {
                    publisher: Ipv4Addr::new(192, 0, 2, octet),
                    name: Some(Arc::clone(&name)),
                    first_seen: now,
                    last_seen: now,
                    aich_root: Some([octet; 20]),
                })
                .collect(),
        };
        let row = metadata_keyword_publish(&snapshot).unwrap();
        assert_eq!(row.raw_tags.capacity(), row.raw_tags.len());
        assert_eq!(
            row.publisher_observations.capacity(),
            row.publisher_observations.len()
        );
        assert!(
            emulebb_metadata::MetadataKadPublishChange::UpsertKeyword(row).payload_bytes()
                <= 256 * 1024
        );
    }

    #[test]
    fn observation_storage_uses_calendar_seconds_without_changing_wire_tags() {
        let snapshot = KadKeywordPublishSnapshot {
            observed_at: OffsetDateTime::from_unix_timestamp_nanos(1_234_000_000).unwrap(),
            target: "00112233445566778899aabbccddeeff".parse().unwrap(),
            file_hash: "11112222333344445555666677778888".parse().unwrap(),
            tags: vec![Tag::filename("Sample.bin")],
            load: None,
            publisher_observations: Vec::new(),
        };
        let stored = metadata_keyword_publish(&snapshot).unwrap();
        assert_eq!(stored.observed_at_s, 1);
        assert_eq!(decode_tags(&stored.raw_tags).unwrap(), snapshot.tags);
        let restored = keyword_publish_from_metadata(stored).unwrap();
        assert_eq!(
            restored.observed_at,
            OffsetDateTime::from_unix_timestamp(1).unwrap()
        );
        assert_eq!(restored.tags, snapshot.tags);
    }

    #[test]
    fn publish_snapshot_roundtrips_through_metadata() {
        let snapshot = KadPublishCacheSnapshot {
            keyword_publishes: vec![KadKeywordPublishSnapshot {
                observed_at: OffsetDateTime::from_unix_timestamp_nanos(1_000_000_000).unwrap(),
                target: "00112233445566778899aabbccddeeff".parse().unwrap(),
                file_hash: "11112222333344445555666677778888".parse().unwrap(),
                tags: vec![
                    Tag::filename("Zazolc Gesla Jazn.bin"),
                    Tag::new_short(tag_name::DESCRIPTION, TagValue::String("local note".into())),
                ],
                load: Some(1),
                publisher_observations: Vec::new(),
            }],
            source_publishes: vec![KadSourcePublishSnapshot {
                observed_at: OffsetDateTime::from_unix_timestamp_nanos(2_000_000_000).unwrap(),
                target: "22222222333333334444444455555555".parse().unwrap(),
                publisher_id: "aaaaaaaaaaaabbbbbbbbbbbbcccccccc".parse().unwrap(),
                source_ip: Ipv4Addr::new(192, 0, 2, 20),
                source_tcp_port: 4662,
                source_udp_port: 4672,
                tags: vec![Tag::new_short(tag_name::FILESIZE, TagValue::U64(1024))],
                load: Some(2),
            }],
            note_publishes: vec![KadNotePublishSnapshot {
                observed_at: OffsetDateTime::from_unix_timestamp_nanos(3_000_000_000).unwrap(),
                target: "33333333444444445555555566666666".parse().unwrap(),
                publisher_id: "bbbbbbbbbbbbccccccccccccdddddddd".parse().unwrap(),
                publisher_ip: Ipv4Addr::new(192, 0, 2, 21),
                tags: vec![Tag::new_short(
                    tag_name::DESCRIPTION,
                    TagValue::String("Zażółć note".into()),
                )],
                load: Some(3),
            }],
        };

        let metadata = metadata_from_publish_snapshot(&snapshot).unwrap();
        let restored = publish_snapshot_from_metadata(metadata).unwrap();

        assert_eq!(restored, snapshot);
    }

    #[test]
    fn invalid_tag_payload_is_rejected() {
        let metadata = MetadataKadPublishCache {
            keyword_publishes: vec![MetadataKadKeywordPublish {
                size_bytes: 0,
                target_node_id: "00112233445566778899aabbccddeeff".to_string(),
                file_hash: "11112222333344445555666677778888".to_string(),
                raw_tags: vec![1, 0, 0xaa],
                load: None,
                publisher_observations: Vec::new(),
                observed_at_s: 1,
            }],
            source_publishes: Vec::new(),
            note_publishes: Vec::new(),
        };

        assert!(publish_snapshot_from_metadata(metadata).is_err());
    }

    #[test]
    fn tag_storage_preserves_wire_tag_shape() {
        let tag = Tag::new_short(tag_name::FILESIZE, TagValue::U64(9_000_000_000));
        let raw = encode_tags(std::slice::from_ref(&tag)).unwrap();
        let tags = decode_tags(&raw).unwrap();

        assert_eq!(tags.len(), 1);
        assert!(matches!(
            (&tags[0].name, &tags[0].value),
            (TagName::Short(name), TagValue::U64(value))
                if *name == tag_name::FILESIZE && *value == 9_000_000_000
        ));
    }

    #[test]
    fn keyword_cache_restores_live_siblings_beside_empty_and_expired_publisher_lists() {
        let target = NodeId::from_bytes([1; 16]);
        let row = |id: u8, seen: Option<OffsetDateTime>| KadKeywordPublishSnapshot {
            observed_at: ts(10),
            target,
            file_hash: Ed2kHash::from_bytes([id; 16]),
            tags: vec![
                Tag::filename("Sample.bin"),
                Tag::new_short(tag_name::FILESIZE, TagValue::U8(123)),
            ],
            load: None,
            publisher_observations: seen
                .map(|at| KadKeywordPublisherObservation {
                    publisher: Ipv4Addr::new(192, 0, 2, id),
                    name: None,
                    first_seen: at,
                    last_seen: at,
                    aich_root: Some([id; 20]),
                })
                .into_iter()
                .collect(),
        };
        // The two stale siblings must never occupy a slot or evict the first row.
        let last_vote = ts(5) + Duration::from_millis(750);
        let mut live = row(1, Some(last_vote));
        let cache = metadata_from_publish_snapshot(&KadPublishCacheSnapshot {
            keyword_publishes: vec![live.clone(), row(2, None), row(3, Some(ts(1)))],
            ..Default::default()
        })
        .unwrap();
        assert!(cache.keyword_publishes[1].publisher_observations.is_empty());
        let database = emulebb_metadata::MetadataStore::in_memory().unwrap();
        database.replace_kad_publish_cache(&cache).unwrap();
        let snapshot = publish_snapshot_from_metadata(database.load_kad_publish_cache().unwrap())
            .expect("a legacy empty publisher blob is readable");
        let mut store = KadLocalStore::new(config());
        store.merge_publish_snapshot(snapshot, ts(61));
        assert_eq!(store.keyword_entry_count(), 1);
        assert!(store.take_publish_cache_reconciliation_request());
        live.observed_at = last_vote;
        let snapshot = store.publish_snapshot(ts(61));
        assert_eq!(
            snapshot.keyword_publishes.as_slice(),
            std::slice::from_ref(&live)
        );

        // Reopen the corrected row in its final second. A later vote must
        // never lift an older cache timestamp into a different second.
        let cache = metadata_from_publish_snapshot(&snapshot).unwrap();
        assert_eq!(cache.keyword_publishes[0].observed_at_s, 5);
        let mut older = cache.keyword_publishes[0].clone();
        older.observed_at_s = 4;
        assert_eq!(
            keyword_publish_from_metadata(older).unwrap().observed_at,
            ts(4)
        );
        database.replace_kad_publish_cache(&cache).unwrap();
        let snapshot =
            publish_snapshot_from_metadata(database.load_kad_publish_cache().unwrap()).unwrap();
        let mut reopened = KadLocalStore::new(config());
        let before = ts(65) + Duration::from_millis(250);
        reopened.merge_publish_snapshot(snapshot, before);
        assert_eq!(reopened.publish_snapshot(before).keyword_publishes, [live]);
        assert!(!reopened.take_publish_cache_reconciliation_request());
        let expiry = last_vote + Duration::from_secs(60);
        assert!(
            reopened
                .publish_snapshot(expiry)
                .keyword_publishes
                .is_empty()
        );
    }

    #[test]
    fn publish_snapshot_hydrates_keyword_search_response() {
        let target = NodeId::from_bytes([1; 16]);
        let file_hash = Ed2kHash::from_bytes([2; 16]);
        let mut store = KadLocalStore::new(config());
        store.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                keyword_publishes: vec![KadKeywordPublishSnapshot {
                    observed_at: ts(1),
                    target,
                    file_hash,
                    tags: vec![
                        Tag::filename("Sample Unicode Zazolc.bin"),
                        Tag::filesize(123),
                    ],
                    load: None,
                    publisher_observations: vec![KadKeywordPublisherObservation {
                        publisher: Ipv4Addr::new(192, 0, 2, 1),
                        name: None,
                        first_seen: ts(1),
                        last_seen: ts(1),
                        aich_root: None,
                    }],
                }],
                source_publishes: Vec::new(),
                note_publishes: Vec::new(),
            },
            ts(2),
        );

        let response = store
            .keyword_search_response(
                NodeId::from_bytes([9; 16]),
                &SearchKeyReq {
                    target,
                    start_position: 0,
                    restrictive_payload: Vec::new(),
                },
                10,
                ts(3),
            )
            .expect("keyword response");

        assert_eq!(response.results.len(), 1);
        assert_eq!(response.results[0].entry_id, file_hash);
    }

    #[test]
    fn publish_snapshot_hydrates_source_and_note_responses() {
        let target = NodeId::from_bytes([3; 16]);
        let publisher_id = NodeId::from_bytes([4; 16]);
        let mut store = KadLocalStore::new(config());
        store.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                keyword_publishes: Vec::new(),
                source_publishes: vec![KadSourcePublishSnapshot {
                    observed_at: ts(1),
                    target,
                    publisher_id,
                    source_ip: Ipv4Addr::new(192, 0, 2, 80),
                    source_tcp_port: 4662,
                    source_udp_port: 4672,
                    tags: source_publish_tags(4662),
                    load: None,
                }],
                note_publishes: vec![KadNotePublishSnapshot {
                    observed_at: ts(1),
                    target,
                    publisher_id,
                    publisher_ip: Ipv4Addr::new(192, 0, 2, 81),
                    tags: vec![
                        Tag::filesize(456),
                        Tag::new_short(
                            tag_name::DESCRIPTION,
                            TagValue::String("local note".into()),
                        ),
                    ],
                    load: None,
                }],
            },
            ts(2),
        );

        assert!(
            store
                .source_search_response(
                    NodeId::from_bytes([9; 16]),
                    &SearchSourceReq {
                        target,
                        start_position: 0,
                        size: 456,
                    },
                    10,
                    ts(3),
                )
                .is_some()
        );
        assert!(
            store
                .notes_search_response(
                    NodeId::from_bytes([9; 16]),
                    &SearchNotesReq { target, size: 456 },
                    10,
                    ts(3),
                )
                .is_some()
        );
    }

    #[test]
    fn publish_snapshot_skips_expired_entries_on_hydrate() {
        let mut config = config();
        config.keyword_ttl = Duration::from_secs(5);
        let target = NodeId::from_bytes([1; 16]);
        let mut store = KadLocalStore::new(config);
        store.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                keyword_publishes: vec![KadKeywordPublishSnapshot {
                    observed_at: ts(1),
                    target,
                    file_hash: Ed2kHash::from_bytes([2; 16]),
                    tags: vec![Tag::filename("expired.bin"), Tag::filesize(123)],
                    load: None,
                    publisher_observations: Vec::new(),
                }],
                source_publishes: Vec::new(),
                note_publishes: Vec::new(),
            },
            ts(10),
        );

        assert_eq!(store.publish_snapshot(ts(10)).keyword_publishes.len(), 0);
    }

    fn config() -> KadLocalStoreConfig {
        KadLocalStoreConfig {
            enabled: true,
            keyword_ttl: Duration::from_secs(60),
            source_ttl: Duration::from_secs(60),
            notes_ttl: Duration::from_secs(60),
            keyword_capacity: 2,
            source_capacity: 2,
            notes_capacity: 2,
            source_per_file_capacity: 2,
            notes_per_file_capacity: 2,
        }
    }

    fn ts(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    fn source_publish_tags(source_tcp_port: u16) -> Vec<Tag> {
        vec![
            Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
            Tag::filesize(456),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(source_tcp_port)),
        ]
    }
}
