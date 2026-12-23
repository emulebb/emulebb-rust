//! Source publisher identity, stored tags and result materialisation.

use std::net::Ipv4Addr;

use emulebb_kad_proto::{Ed2kHash, NodeId, Tag, TagName, TagValue, tag_name};
use time::OffsetDateTime;

use super::entry_store::FilePublish;
use super::size_tags::{stock_first_keyword_source_file_size, stock_stored_publish_tags};

// aMule's KADEMLIAMAXSOURCESTRLEN applies to the served Buddy ID string.
const MAX_SOURCE_STRING_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StoredSourcePublish {
    pub(super) observed_at: OffsetDateTime,
    pub(super) target: NodeId,
    pub(super) publisher_id: NodeId,
    pub(super) source_ip: Ipv4Addr,
    pub(super) source_tcp_port: u16,
    pub(super) source_udp_port: u16,
    pub(super) tags: Vec<Tag>,
}

impl FilePublish for StoredSourcePublish {
    fn observed_at(&self) -> OffsetDateTime {
        self.observed_at
    }

    fn target(&self) -> NodeId {
        self.target
    }

    fn replaces(&self, previous: &Self) -> bool {
        self.source_ip == previous.source_ip
            && (self.source_tcp_port == previous.source_tcp_port
                || self.source_udp_port == previous.source_udp_port)
    }
}

pub(super) fn stock_stored_source_publish_tags(tags: &[Tag]) -> Vec<Tag> {
    let (mut relay_ip, mut relay_port, mut encryption) = (false, false, false);
    stock_stored_publish_tags(tags)
        .into_iter()
        .filter_map(|mut tag| {
            // WHY: Prefer the first usable value so first- and last-tag
            // readers reconstruct the same relay and crypt capabilities.
            let (seen, value) = match tag.name {
                TagName::Short(tag_name::SOURCEIP) => return None,
                TagName::Short(tag_name::SERVERIP) => (
                    &mut relay_ip,
                    TagValue::U32(
                        u32::try_from(source_integer_value(&tag.value)?)
                            .ok()
                            .filter(|ip| *ip != 0)?,
                    ),
                ),
                TagName::Short(tag_name::SERVERPORT) => (
                    &mut relay_port,
                    TagValue::U16(source_port_tag_value(&tag.value)?),
                ),
                TagName::Short(tag_name::ENCRYPTION) => (
                    &mut encryption,
                    TagValue::U8(u8::try_from(source_integer_value(&tag.value)?).ok()?),
                ),
                _ => return Some(tag),
            };
            if *seen {
                return None;
            }
            *seen = true;
            tag.value = value;
            Some(tag)
        })
        .collect()
}

pub(super) fn is_stock_source_publish(tags: &[Tag]) -> bool {
    tags.iter()
        .any(|tag| matches!(tag.name, TagName::Short(tag_name::SOURCETYPE)))
}

pub(super) fn stock_source_tcp_port(tags: &[Tag]) -> Option<u16> {
    tags.iter().find_map(|tag| {
        if !matches!(tag.name, TagName::Short(tag_name::SOURCEPORT)) {
            return None;
        }
        source_port_tag_value(&tag.value)
    })
}

pub(super) fn stock_source_udp_port(tags: &[Tag], observed_port: u16) -> u16 {
    tags.iter()
        .find_map(source_udp_port_tag_value)
        .unwrap_or(observed_port)
}

pub(super) fn source_result_tags(entry: &StoredSourcePublish) -> Vec<Tag> {
    let mut tags = Vec::new();
    if let Some(size) = stock_first_keyword_source_file_size(&entry.tags) {
        tags.push(Tag::filesize(size));
    }

    let mut saw_source_type = false;
    let mut saw_source_tcp_port = false;
    let mut saw_source_udp_port = false;
    let mut saw_buddy_hash = false;
    for tag in &entry.tags {
        match tag.name {
            TagName::Short(name) if name == tag_name::SOURCETYPE => {
                if !saw_source_type {
                    tags.push(source_ip_tag(entry.source_ip));
                    tags.push(tag.clone());
                    saw_source_type = true;
                }
            }
            // Only the observed address owns SOURCEIP, including for replayed records.
            TagName::Short(tag_name::FILESIZE | tag_name::SOURCEIP) => {}
            TagName::Short(name) if name == tag_name::SOURCEPORT => {
                if !saw_source_tcp_port && source_port_tag_value(&tag.value).is_some() {
                    tags.push(normalized_source_port_tag(tag));
                    saw_source_tcp_port = true;
                }
            }
            TagName::Short(name) if name == tag_name::SOURCEUPORT => {
                if !saw_source_udp_port && source_udp_port_tag_value(tag).is_some() {
                    tags.push(tag.clone());
                    saw_source_udp_port = true;
                }
            }
            TagName::Short(tag_name::BUDDYHASH) => {
                if !saw_buddy_hash
                    && let TagValue::String(value) = &tag.value
                    && value.chars().nth(MAX_SOURCE_STRING_CHARS).is_none()
                {
                    tags.push(tag.clone());
                    saw_buddy_hash = true;
                }
            }
            _ => tags.push(tag.clone()),
        }
    }
    if !saw_source_udp_port {
        tags.push(Tag::new_short(
            tag_name::SOURCEUPORT,
            TagValue::UInt(u64::from(entry.source_udp_port)),
        ));
    }
    tags
}

fn source_ip_tag(source_ip: Ipv4Addr) -> Tag {
    Tag::new_short(
        tag_name::SOURCEIP,
        TagValue::U32(u32::from_be_bytes(source_ip.octets())),
    )
}

fn normalized_source_port_tag(tag: &Tag) -> Tag {
    let mut tag = tag.clone();
    if let TagValue::UInt(value) = tag.value
        && u32::try_from(value).is_ok()
    {
        tag.value = TagValue::U32(value as u32);
    }
    tag
}

fn source_udp_port_tag_value(tag: &Tag) -> Option<u16> {
    if tag.name != TagName::Short(tag_name::SOURCEUPORT) {
        return None;
    }
    source_port_tag_value(&tag.value)
}

fn source_port_tag_value(value: &TagValue) -> Option<u16> {
    // Do not turn an out-of-range advertised value into a different endpoint.
    u16::try_from(source_integer_value(value)?)
        .ok()
        .filter(|port| *port != 0)
}

fn source_integer_value(value: &TagValue) -> Option<u64> {
    Some(match value {
        TagValue::UInt(value) | TagValue::U64(value) => *value,
        TagValue::U32(value) => u64::from(*value),
        TagValue::U16(value) => u64::from(*value),
        TagValue::U8(value) => u64::from(*value),
        _ => return None,
    })
}

pub(super) fn source_entry_id(publisher_id: NodeId) -> Ed2kHash {
    Ed2kHash::from_bytes(publisher_id.to_be_bytes())
}

pub(super) fn persisted_key(
    entry: &StoredSourcePublish,
) -> emulebb_metadata::MetadataKadPublishKey {
    emulebb_metadata::MetadataKadPublishKey::Source {
        target_node_id: entry.target.to_string(),
        source_ip: entry.source_ip.to_string(),
        source_tcp_port: entry.source_tcp_port,
        source_udp_port: entry.source_udp_port,
    }
}

impl From<&StoredSourcePublish> for crate::KadSourcePublishSnapshot {
    fn from(entry: &StoredSourcePublish) -> Self {
        Self {
            observed_at: entry.observed_at,
            target: entry.target,
            publisher_id: entry.publisher_id,
            source_ip: entry.source_ip,
            source_tcp_port: entry.source_tcp_port,
            source_udp_port: entry.source_udp_port,
            tags: entry.tags.clone(),
            load: None,
        }
    }
}
