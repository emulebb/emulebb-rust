//! Capture raw claims before presentation defaults, filters, or aggregation.

use std::net::SocketAddr;

use emulebb_ed2k::ed2k_server::Ed2kSearchFile;
use emulebb_kad_dht::SearchResult as KadSearchResult;
use emulebb_metadata::{
    MetadataContentClaim, MetadataContentMetadata, MetadataContentObservationEvent,
    MetadataObservationOrigin,
};
use time::OffsetDateTime;

use crate::{
    SearchCreate,
    search_query::{search_result_from_ed2k, search_result_from_kad},
    search_queue_runtime::SearchLiveUpdate,
};

/// Drain already decoded observations even when the network operation settles.
/// A bounded channel carries backpressure to the page decoder.
pub(crate) async fn forward_ed2k<T>(
    search_id: &str,
    request: &SearchCreate,
    origin: MetadataObservationOrigin,
    sink: Option<&tokio::sync::mpsc::Sender<SearchLiveUpdate>>,
    mut receive: tokio::sync::mpsc::Receiver<
        emulebb_ed2k::ed2k_server::Ed2kServerSearchObservation,
    >,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let mut operation = Box::pin(operation);
    loop {
        tokio::select! {
            output = &mut operation => {
                // WHY: cancellation can settle the caller before the decoder
                // finishes its current page. Drop the operation's sender, then
                // drain until the independent decoder relinquishes its sender.
                drop(operation);
                while let Some(observation) = receive.recv().await {
                    forward_one(search_id, request, origin, sink, observation).await;
                }
                return output;
            }
            Some(observation) = receive.recv() => {
                forward_one(search_id, request, origin, sink, observation).await;
            }
        }
    }
}

async fn forward_one(
    search_id: &str,
    request: &SearchCreate,
    origin: MetadataObservationOrigin,
    sink: Option<&tokio::sync::mpsc::Sender<SearchLiveUpdate>>,
    observation: emulebb_ed2k::ed2k_server::Ed2kServerSearchObservation,
) {
    if let Some(sink) = sink {
        let update = ed2k(
            search_id,
            request,
            origin,
            Some(observation.server_endpoint),
            observation.file,
        );
        let _ = sink.send(update).await;
    }
}

pub(crate) fn ed2k(
    search_id: &str,
    request: &SearchCreate,
    origin: MetadataObservationOrigin,
    reporter: Option<SocketAddr>,
    raw: Ed2kSearchFile,
) -> SearchLiveUpdate {
    let event = MetadataContentObservationEvent {
        claim: MetadataContentClaim {
            hash: raw.file_hash.0,
            size_bytes: raw.file_size,
        },
        origin,
        reporter_endpoint: reporter.and_then(|endpoint| match endpoint {
            SocketAddr::V4(endpoint) => Some(endpoint),
            SocketAddr::V6(_) => None,
        }),
        metadata: MetadataContentMetadata {
            name: raw.file_name.clone(),
            source_count: raw.source_count,
            complete_source_count: raw.complete_source_count,
            source_client_id: (raw.client_id != 0).then_some(raw.client_id),
            source_client_port: (raw.client_port != 0).then_some(raw.client_port),
            file_type: raw.file_type.clone(),
            media_artist: raw.media_artist.clone(),
            media_album: raw.media_album.clone(),
            media_title: raw.media_title.clone(),
            media_length_seconds: raw.media_length_seconds,
            media_bitrate_kbps: raw.media_bitrate_kbps,
            media_codec: raw.media_codec.clone(),
            rating: raw.rating,
            aich_root: raw.aich_hash.as_deref().and_then(|root| {
                data_encoding::BASE32
                    .decode(root.as_bytes())
                    .ok()?
                    .try_into()
                    .ok()
            }),
            complete: None,
            directory: raw.directory.clone(),
            comment: None,
            publisher_id: None,
        },
        observed_at_s: OffsetDateTime::now_utc().unix_timestamp(),
    };
    let result = search_result_from_ed2k(search_id, request, origin.as_str(), reporter, raw);
    SearchLiveUpdate::Result {
        result: Box::new(result),
        observations: vec![event],
    }
}

pub(crate) fn kad(
    search_id: &str,
    request: &SearchCreate,
    raw: KadSearchResult,
) -> SearchLiveUpdate {
    // Capture exact names before projection sorts, folds and filters aliases.
    // The projection can then consume the result without copying its wire tags.
    let observations = kad_observations(&raw);
    let result = search_result_from_kad(search_id, request, raw);
    SearchLiveUpdate::Result {
        result: Box::new(result),
        observations,
    }
}

fn kad_observations(raw: &KadSearchResult) -> Vec<MetadataContentObservationEvent> {
    let mut base = MetadataContentObservationEvent {
        claim: MetadataContentClaim {
            hash: raw.hash.0,
            size_bytes: raw.size,
        },
        origin: MetadataObservationOrigin::Kad,
        reporter_endpoint: raw.reporter_endpoint,
        metadata: MetadataContentMetadata {
            source_count: raw.source_count,
            file_type: raw.file_type.clone(),
            media_artist: raw.media_artist.clone(),
            media_album: raw.media_album.clone(),
            media_title: raw.media_title.clone(),
            media_length_seconds: raw.media_length_seconds,
            media_bitrate_kbps: raw.media_bitrate_kbps,
            media_codec: raw.media_codec.clone(),
            aich_root: raw.aich_candidate.map(|candidate| candidate.root),
            ..Default::default()
        },
        observed_at_s: OffsetDateTime::now_utc().unix_timestamp(),
    };
    if raw.names.len() <= 1 {
        base.metadata.name = raw.names.first().cloned();
        return vec![base];
    }
    let mut seen = std::collections::HashSet::new();
    raw.names
        .iter()
        .filter(|name| seen.insert(*name))
        .map(|name| {
            let mut event = base.clone();
            event.metadata.name = Some(name.clone());
            event
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
