//! Notes publish store: the stored note record plus the publish-decision,
//! dedup/upsert, per-file/global cap eviction, and result-tag materialisation
//! logic specific to publisher->notes publishes. The `KadLocalStore`
//! orchestrator in the parent owns the entry vector and drives these helpers.

use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use emulebb_kad_proto::{NodeId, Tag, TagName, TagValue, tag_name};

use super::entry_store::{
    AdmissionDisposition, TargetedEntry, TimedEntry, oldest_target_entry_index,
};
use super::size_tags::{stock_first_file_size, stock_first_filename};

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StoredNotesPublish {
    pub(super) position: u64,
    pub(super) observed_at: DateTime<Utc>,
    pub(super) target: NodeId,
    pub(super) publisher_id: NodeId,
    pub(super) publisher_ip: Ipv4Addr,
    pub(super) tags: Vec<Tag>,
}

impl TimedEntry for StoredNotesPublish {
    fn observed_at(&self) -> DateTime<Utc> {
        self.observed_at
    }
}

impl TargetedEntry for StoredNotesPublish {
    fn target(&self) -> NodeId {
        self.target
    }
}

pub(super) fn notes_result_tags(entry: &StoredNotesPublish) -> Vec<Tag> {
    let mut tags = Vec::new();
    if let Some(name) = stock_first_filename(&entry.tags) {
        tags.push(Tag::filename(name));
    }
    if let Some(size) = stock_first_file_size(&entry.tags).filter(|size| *size > 0) {
        tags.push(Tag::filesize(size));
    }

    for tag in &entry.tags {
        match tag.name {
            TagName::Short(name) if name == tag_name::FILENAME || name == tag_name::FILESIZE => {}
            _ => tags.push(tag.clone()),
        }
    }
    tags
}

pub(super) fn persisted_key(entry: &StoredNotesPublish) -> emulebb_metadata::MetadataKadPublishKey {
    emulebb_metadata::MetadataKadPublishKey::Note {
        target_node_id: entry.target.to_string(),
        publisher_id: entry.publisher_id.to_string(),
        publisher_ip: entry.publisher_ip.to_string(),
    }
}

impl From<&StoredNotesPublish> for crate::KadNotePublishSnapshot {
    fn from(entry: &StoredNotesPublish) -> Self {
        Self {
            observed_at: entry.observed_at,
            target: entry.target,
            publisher_id: entry.publisher_id,
            publisher_ip: entry.publisher_ip,
            tags: entry.tags.clone(),
            load: None,
        }
    }
}

pub(super) fn upsert_notes_entry(
    entries: &mut Vec<StoredNotesPublish>,
    per_file_capacity: usize,
    capacity: usize,
    mut entry: StoredNotesPublish,
    on_change: impl FnOnce(Option<&StoredNotesPublish>, &StoredNotesPublish),
) -> AdmissionDisposition {
    if let Some(existing) = entries.iter_mut().find(|candidate| {
        candidate.target == entry.target
            && (candidate.publisher_ip == entry.publisher_ip
                || candidate.publisher_id == entry.publisher_id)
    }) {
        entry.position = existing.position;
        on_change(Some(existing), &entry);
        *existing = entry;
        return AdmissionDisposition::Refreshed;
    }

    // Per-file cap (stock KADEMLIAMAXNOTESPERFILE): evict the oldest note for
    // this target so one file cannot exceed its per-target note list.
    if entries
        .iter()
        .filter(|candidate| candidate.target == entry.target)
        .count()
        > per_file_capacity
        && let Some(oldest_index) = oldest_target_entry_index(entries, entry.target)
    {
        on_change(Some(&entries[oldest_index]), &entry);
        entries.remove(oldest_index);
        entries.push(entry);
        return AdmissionDisposition::Recycled;
    }

    // The global finite-memory cap is an admission bound, not an eviction
    // policy. A new publish must not displace an unrelated file's note.
    if entries.len() >= capacity {
        return AdmissionDisposition::RejectedGlobalCapacity;
    }
    on_change(None, &entry);
    entries.push(entry);
    AdmissionDisposition::Inserted
}

pub(super) fn stock_notes_publish_load(
    entries: &[StoredNotesPublish],
    target: NodeId,
    per_file_capacity: usize,
    publisher_id: NodeId,
    publisher_ip: Ipv4Addr,
) -> u8 {
    let target_count = entries
        .iter()
        .filter(|candidate| candidate.target == target)
        .count();
    if target_count == 0 {
        return 1;
    }
    if target_count > per_file_capacity
        && !notes_replacement_matches(entries, target, publisher_id, publisher_ip)
    {
        return 100;
    }
    (target_count * 100 / per_file_capacity.max(1)) as u8
}

fn notes_replacement_matches(
    entries: &[StoredNotesPublish],
    target: NodeId,
    publisher_id: NodeId,
    publisher_ip: Ipv4Addr,
) -> bool {
    entries.iter().any(|candidate| {
        candidate.target == target
            && (candidate.publisher_ip == publisher_ip || candidate.publisher_id == publisher_id)
    })
}

pub(super) fn has_stock_note_tags(tags: &[Tag]) -> bool {
    tags.iter().any(|tag| match (&tag.name, &tag.value) {
        (TagName::Short(name), TagValue::String(value)) if *name == tag_name::FILENAME => {
            !value.is_empty()
        }
        (TagName::Short(name), _) if *name == tag_name::FILESIZE => {
            stock_first_file_size(std::slice::from_ref(tag))
                .map(|size| size > 0)
                .unwrap_or(false)
        }
        (TagName::Short(name), _) => *name != tag_name::FILENAME && *name != tag_name::FILESIZE,
        (TagName::Long(_), _) => true,
    })
}
