//! Indexed search reads share the bounded SQL owner and retain their reply charge.
use super::*;
use emulebb_metadata::{
    MetadataSearchDownloadSeed, MetadataSearchHeader, MetadataSearchObservationScope,
    MetadataSearchPage, MetadataSearchResultHeader, MetadataSearchResultObservation,
    MetadataSearchResultsQuery, MetadataSortedSearchResults,
};

pub(super) enum Query {
    Headers {
        before: Option<i64>,
        limit: usize,
    },
    Header(i64),
    Results {
        session: i64,
        after: i64,
        limit: usize,
    },
    SortedResults(MetadataSearchResultsQuery),
    Result {
        session: i64,
        claim: i64,
    },
    Observations {
        session: i64,
        claim: i64,
        after: i64,
        limit: usize,
        scope: MetadataSearchObservationScope,
    },
    Seed {
        session: i64,
        claim: i64,
    },
}
pub(super) enum Value {
    Headers(MetadataSearchPage<MetadataSearchHeader>),
    Header(Option<MetadataSearchHeader>),
    Results(Option<MetadataSearchPage<MetadataSearchResultHeader>>),
    SortedResults(MetadataSortedSearchResults),
    Result(Option<MetadataSearchResultHeader>),
    Observations(Option<MetadataSearchPage<MetadataSearchResultObservation>>),
    Seed(Option<MetadataSearchDownloadSeed>),
}
impl Query {
    fn bytes(&self) -> usize {
        match self {
            Self::Results { .. } | Self::SortedResults(_) => 1024 * 1024,
            Self::Result { .. } | Self::Seed { .. } => 512 * 1024,
            _ => 256 * 1024,
        }
    }
    fn preparation_bytes(&self) -> usize {
        if matches!(self, Self::SortedResults(_)) {
            128 * 1024
        } else {
            0
        }
    }
    fn valid(&self) -> bool {
        let page = |after: i64, limit: usize| after >= 0 && (1..=200).contains(&limit);
        match self {
            Self::Headers { before, limit } => before.is_none_or(|id| id > 0) && page(0, *limit),
            Self::Header(id) => *id > 0,
            Self::SortedResults(q) => {
                q.session_id > 0 && q.after_claim_id.is_none_or(|id| id > 0) && page(0, q.limit)
            }
            Self::Results {
                session,
                after,
                limit,
            } => *session > 0 && page(*after, *limit),
            Self::Result { session, claim } | Self::Seed { session, claim } => {
                *session > 0 && *claim > 0
            }
            Self::Observations {
                session,
                claim,
                after,
                limit,
                ..
            } => *session > 0 && *claim > 0 && page(*after, *limit),
        }
    }
}

impl PersistenceOwner {
    async fn read_search(
        &self,
        query: Query,
    ) -> Result<crate::LibraryReply<Value>, PersistenceError> {
        if !query.valid() {
            return Err(PersistenceError::TooLarge);
        }
        let bytes = query.bytes() + query.preparation_bytes();
        match self
            .submit_reserved(FIXED_CHARGE + bytes, || Ok(Command::SearchRead(query)))
            .await?
        {
            Response::SearchRead(value) => Ok(value),
            _ => Err(PersistenceError::Worker),
        }
    }
    pub(crate) async fn search_download_seed(
        &self,
        session_id: i64,
        claim_id: i64,
    ) -> Result<crate::LibraryReply<Option<MetadataSearchDownloadSeed>>, PersistenceError> {
        let reply = self
            .read_search(Query::Seed {
                session: session_id,
                claim: claim_id,
            })
            .await?;
        let Value::Seed(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_headers_page(
        &self,
        before: Option<i64>,
        limit: usize,
    ) -> Result<crate::LibraryReply<MetadataSearchPage<MetadataSearchHeader>>, PersistenceError>
    {
        let reply = self.read_search(Query::Headers { before, limit }).await?;
        let Value::Headers(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_header(
        &self,
        id: i64,
    ) -> Result<crate::LibraryReply<Option<MetadataSearchHeader>>, PersistenceError> {
        let reply = self.read_search(Query::Header(id)).await?;
        let Value::Header(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_result_headers_page(
        &self,
        session: i64,
        after: i64,
        limit: usize,
    ) -> Result<
        crate::LibraryReply<Option<MetadataSearchPage<MetadataSearchResultHeader>>>,
        PersistenceError,
    > {
        let reply = self
            .read_search(Query::Results {
                session,
                after,
                limit,
            })
            .await?;
        let Value::Results(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_results_page(
        &self,
        query: MetadataSearchResultsQuery,
    ) -> Result<crate::LibraryReply<MetadataSortedSearchResults>, PersistenceError> {
        let reply = self.read_search(Query::SortedResults(query)).await?;
        let Value::SortedResults(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_result_header(
        &self,
        session: i64,
        claim: i64,
    ) -> Result<crate::LibraryReply<Option<MetadataSearchResultHeader>>, PersistenceError> {
        let reply = self.read_search(Query::Result { session, claim }).await?;
        let Value::Result(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
    pub(crate) async fn search_result_observations_page(
        &self,
        session: i64,
        claim: i64,
        after: i64,
        limit: usize,
        scope: MetadataSearchObservationScope,
    ) -> Result<
        crate::LibraryReply<Option<MetadataSearchPage<MetadataSearchResultObservation>>>,
        PersistenceError,
    > {
        let reply = self
            .read_search(Query::Observations {
                session,
                claim,
                after,
                limit,
                scope,
            })
            .await?;
        let Value::Observations(value) = reply.value else {
            return Err(PersistenceError::Worker);
        };
        Ok(crate::LibraryReply {
            value,
            lease: reply.lease,
        })
    }
}

pub(super) fn load(store: &MetadataStore, query: &Query) -> anyhow::Result<Value> {
    Ok(match query {
        Query::Headers { before, limit } => {
            Value::Headers(store.search_headers_page(*before, *limit)?)
        }
        Query::Header(id) => Value::Header(store.search_header(*id)?),
        Query::SortedResults(query) => Value::SortedResults(store.search_results_page(query)?),
        Query::Results {
            session,
            after,
            limit,
        } => Value::Results(store.search_result_headers_page(*session, *after, *limit)?),
        Query::Result { session, claim } => {
            Value::Result(store.search_result_header(*session, *claim)?)
        }
        Query::Observations {
            session,
            claim,
            after,
            limit,
            scope,
        } => Value::Observations(match scope {
            MetadataSearchObservationScope::Membership => {
                store.search_result_observations_page(*session, *claim, *after, *limit)?
            }
            MetadataSearchObservationScope::Notes => {
                store.search_result_notes_page(*session, *claim, *after, *limit)?
            }
        }),
        Query::Seed { session, claim } => {
            Value::Seed(store.search_download_seed(*session, *claim)?)
        }
    })
}
pub(super) async fn process(
    state: &Arc<Mutex<CoreState>>,
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
) -> Result<Response, PersistenceError> {
    let Command::SearchRead(query) = std::mem::replace(&mut request.command, Command::KadLoad)
    else {
        unreachable!()
    };
    let lease = request.permit.transfer_bytes(query.bytes())?;
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: DbCommand::SearchRead(query),
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let DbResponse::SearchRead(mut value) =
        receive.await.map_err(|_| PersistenceError::Worker)??
    else {
        return Err(PersistenceError::Worker);
    };
    request.timing.publish();
    // Startup interrupts all collecting rows, and this owner serializes
    // creation, finalization and removal. A collecting header without a
    // live session therefore lost its final write. Preserve the stored
    // observation counts and report the failure even on a read-only DB.
    let headers = match &mut value {
        Value::Header(header) => header.as_mut_slice(),
        Value::Headers(page) => page.items.as_mut_slice(),
        _ => &mut [],
    };
    // Carry an index, not a borrowing filter iterator, across the lock wait.
    let first = headers
        .iter()
        .position(|h| matches!(h.data.status.as_str(), "queued" | "running"));
    if let Some(first) = first {
        let state = state.lock().await;
        for header in &mut headers[first..] {
            if matches!(header.data.status.as_str(), "queued" | "running")
                && !state.searches.contains_key(&header.id.to_string())
            {
                header.data.status = "error".into();
                header.data.status_reason = Some(search_transition::STORAGE_FAILURE.into());
            }
        }
    }
    Ok(Response::SearchRead(crate::LibraryReply { value, lease }))
}
#[cfg(test)]
mod tests;
