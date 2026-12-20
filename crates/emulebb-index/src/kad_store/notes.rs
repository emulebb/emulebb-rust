//! Notes publisher identity, stored tags and result materialisation.

use std::net::Ipv4Addr;

use emulebb_kad_proto::{NodeId, Tag, TagName, TagValue, tag_name};
use time::OffsetDateTime;

use super::entry_store::FilePublish;
use super::size_tags::{stock_first_file_size, stock_first_filename};

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StoredNotesPublish {
    pub(super) observed_at: OffsetDateTime,
    pub(super) target: NodeId,
    pub(super) publisher_id: NodeId,
    pub(super) publisher_ip: Ipv4Addr,
    pub(super) tags: Vec<Tag>,
}

impl FilePublish for StoredNotesPublish {
    fn observed_at(&self) -> OffsetDateTime {
        self.observed_at
    }

    fn target(&self) -> NodeId {
        self.target
    }

    fn replaces(&self, previous: &Self) -> bool {
        self.publisher_ip == previous.publisher_ip || self.publisher_id == previous.publisher_id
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
