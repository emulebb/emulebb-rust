use super::DhtNode;
use crate::error::DhtError;
use crate::node::concurrency::SearchAcquireError;
use crate::publish::{KeywordPublishEntry, KeywordPublishGuard, SourcePublishGuard, while_current};
use emulebb_kad_net::RpcWorkClass;
use emulebb_kad_proto::{
    Ed2kHash, NodeId, Tag,
    constants::{STORE_KEYWORD_TIMEOUT_SECS, STORE_NOTES_TIMEOUT_SECS, STORE_SOURCE_TIMEOUT_SECS},
};
use std::time::Duration;
use tokio::time;

impl DhtNode {
    /// Publish a keyword -> file mapping.
    pub async fn publish_keyword(
        &self,
        keyword_hash: NodeId,
        file_hash: Ed2kHash,
        tags: Vec<Tag>,
        aich_hash: Option<[u8; 20]>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_keyword_with_class_and_fanout(
            keyword_hash,
            file_hash,
            tags,
            aich_hash,
            RpcWorkClass::Publish,
            self.inner.config.publish_contact_fanout,
        )
        .await
    }

    /// Publish a keyword -> file mapping under an explicit work class and fanout.
    pub async fn publish_keyword_with_class_and_fanout(
        &self,
        keyword_hash: NodeId,
        file_hash: Ed2kHash,
        tags: Vec<Tag>,
        aich_hash: Option<[u8; 20]>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_keyword_entries_with_class_and_fanout(
            keyword_hash,
            vec![KeywordPublishEntry {
                file_hash,
                tags,
                aich_hash,
            }],
            work_class,
            publish_contact_fanout,
        )
        .await
    }

    /// Publish one keyword target with one or more stock file entries.
    pub async fn publish_keyword_entries_with_class_and_fanout(
        &self,
        keyword_hash: NodeId,
        entries: Vec<KeywordPublishEntry>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_keyword_entries_when(
            keyword_hash,
            entries,
            work_class,
            publish_contact_fanout,
            None,
        )
        .await
    }

    /// Publish only the entries that remain in the admitted shared generation.
    pub async fn publish_keyword_entries_while_current(
        &self,
        keyword_hash: NodeId,
        entries: Vec<KeywordPublishEntry>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
        guard: KeywordPublishGuard,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_keyword_entries_when(
            keyword_hash,
            entries,
            work_class,
            publish_contact_fanout,
            Some(guard),
        )
        .await
    }

    async fn publish_keyword_entries_when(
        &self,
        keyword_hash: NodeId,
        entries: Vec<KeywordPublishEntry>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
        guard: Option<KeywordPublishGuard>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        // Oracle CSearchManager: a keyword store traversal for an already in-flight
        // target is dropped, and concurrent traversals are capped. Held to return.
        let _permit = self
            .try_acquire_search_permit(keyword_hash)
            .map_err(search_acquire_error_to_dht_error)?;
        let current = guard.as_ref().map(|guard| guard.batch(&entries));
        let result = crate::publish::publish_keyword_when(
            &self.inner.rpc,
            &self.inner.routing_table,
            crate::publish::KeywordPublishRequest {
                keyword_hash,
                entries,
                publish_contact_fanout,
                work_class,
            },
            self.ip_filter(),
            Some(self.res_contact_sink()),
            guard,
        );
        match time::timeout(
            Duration::from_secs(STORE_KEYWORD_TIMEOUT_SECS),
            while_current(current, result),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(DhtError::SearchTimeout),
        }
    }

    /// Publish source availability for a file.
    pub async fn publish_source(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_source_with_class_and_fanout(
            file_hash,
            publisher_id,
            tags,
            RpcWorkClass::Publish,
            self.inner.config.publish_contact_fanout,
        )
        .await
    }

    /// Publish source availability for a file under an explicit work class and fanout.
    pub async fn publish_source_with_class_and_fanout(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_source_while_route_is_current(
            file_hash,
            publisher_id,
            tags,
            work_class,
            publish_contact_fanout,
            None,
        )
        .await
    }

    /// Publish while the direct callback proof or the relay lease remains current.
    pub async fn publish_source_while_route_is_current(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
        guard: Option<crate::publish::SourcePublishGuard>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        // Oracle CSearchManager: dedup/cap the source store traversal by target.
        let target = NodeId::from_be_bytes(file_hash.0);
        let _permit = self
            .try_acquire_search_permit(target)
            .map_err(search_acquire_error_to_dht_error)?;
        let result = crate::publish::publish_source(
            &self.inner.rpc,
            &self.inner.routing_table,
            publisher_id,
            file_hash,
            tags,
            publish_contact_fanout,
            work_class,
            self.ip_filter(),
            Some(self.res_contact_sink()),
            guard.clone(),
        );
        match time::timeout(
            Duration::from_secs(STORE_SOURCE_TIMEOUT_SECS),
            while_current(guard, result),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(DhtError::SearchTimeout),
        }
    }

    /// Publish a note/rating for a file.
    ///
    /// The publisher identity is the Kad node ID written into the second
    /// 128-bit field of `KADEMLIA2_PUBLISH_NOTES_REQ`.
    pub async fn publish_notes(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_notes_with_class_and_fanout(
            file_hash,
            publisher_id,
            tags,
            RpcWorkClass::Publish,
            self.inner.config.publish_contact_fanout,
        )
        .await
    }

    /// Publish a note/rating under an explicit work class and fanout.
    pub async fn publish_notes_with_class_and_fanout(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_notes_when(
            file_hash,
            publisher_id,
            tags,
            work_class,
            publish_contact_fanout,
            None,
        )
        .await
    }

    /// Revalidate the admitted share before every note dispatch and completion.
    pub async fn publish_notes_while_current(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
        guard: SourcePublishGuard,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        self.publish_notes_when(
            file_hash,
            publisher_id,
            tags,
            work_class,
            publish_contact_fanout,
            Some(guard),
        )
        .await
    }

    async fn publish_notes_when(
        &self,
        file_hash: Ed2kHash,
        publisher_id: NodeId,
        tags: Vec<Tag>,
        work_class: RpcWorkClass,
        publish_contact_fanout: usize,
        guard: Option<SourcePublishGuard>,
    ) -> Result<crate::publish::PublishAttemptStats, DhtError> {
        // Oracle CSearchManager: dedup/cap the notes store traversal by target.
        let target = NodeId::from_be_bytes(file_hash.0);
        let _permit = self
            .try_acquire_search_permit(target)
            .map_err(search_acquire_error_to_dht_error)?;
        let result = crate::publish::publish_notes_when(
            &self.inner.rpc,
            &self.inner.routing_table,
            file_hash,
            publisher_id,
            tags,
            publish_contact_fanout,
            work_class,
            self.ip_filter(),
            Some(self.res_contact_sink()),
            guard.clone(),
        );
        match time::timeout(
            Duration::from_secs(STORE_NOTES_TIMEOUT_SECS),
            while_current(guard, result),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(DhtError::SearchTimeout),
        }
    }
}

fn search_acquire_error_to_dht_error(error: SearchAcquireError) -> DhtError {
    match error {
        SearchAcquireError::Duplicate | SearchAcquireError::Busy => DhtError::SearchBusy,
        SearchAcquireError::Closed => DhtError::SemaphoreClosed,
    }
}
