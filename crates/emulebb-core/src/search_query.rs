//! Search-result construction and request-side filtering for the `/api/v1/searches` surface.

use emulebb_ed2k::ed2k_file_matches_extension;
use emulebb_ed2k::ed2k_server::{Ed2kSearchFile, SearchCriteria};
use emulebb_kad_dht::SearchResult as KadSearchResult;
use emulebb_metadata::{
    MetadataContentMetadata, MetadataContentObservationEvent, MetadataObservationOrigin,
};
use std::net::SocketAddr;
use time::OffsetDateTime;

use crate::{
    SearchCreate, SearchResult, SearchResultMedia, SearchResultObservation,
    ed2k_file_type::{Ed2kFileType, ed2k_result_file_type},
};

/// Build the server-side eD2k metatag search criteria from a `/api/v1/searches`
/// request, so the constraints (type/size/extension/availability) are folded
/// into the OP_SEARCHREQUEST tree (eMule `GetSearchPacket`) instead of only
/// post-filtered. Empty/unset fields are omitted. `matches_search_filters` still
/// runs as a defensive client-side pass.
pub(crate) fn search_criteria_from_request(request: &SearchCreate) -> SearchCriteria {
    let non_empty = |value: &str| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    SearchCriteria {
        file_type: ed2k_wire_file_type(&request.r#type),
        extension: non_empty(&request.extension),
        min_size: request.min_size_bytes.filter(|&v| v > 0),
        max_size: request.max_size_bytes.filter(|&v| v > 0),
        min_availability: request.min_availability.filter(|&v| v > 0),
        min_complete_sources: request.min_complete_sources.filter(|&v| v > 0),
        min_bitrate_kbps: request.min_bitrate_kbps.filter(|&v| v > 0),
        min_length_seconds: request.min_length_seconds.filter(|&v| v > 0),
        codec: non_empty(&request.codec),
        title: non_empty(&request.title),
        album: non_empty(&request.album),
        artist: non_empty(&request.artist),
    }
}

/// Map the lowercase `/api/v1/searches` `type` token (validated set: arc, audio,
/// iso, image, pro, video, doc, emulecollection) to the canonical eD2k
/// FT_FILETYPE wire string (ED2KFTSTR_*). "arc"/"iso" fold to "Pro" exactly as
/// eMule's GetSearchPacket does. Empty/unknown -> None (no type constraint).
fn ed2k_wire_file_type(token: &str) -> Option<String> {
    Ed2kFileType::from_public_token(token).map(|file_type| file_type.search_term().to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchNetworkMethod {
    Ed2kServer,
    Ed2kGlobal,
}

/// Check one decoded reply before its aliases enter an aggregate. The raw
/// events distinguish absent tags and file names from presentation defaults.
pub(crate) fn matches_search_filters(
    result: &SearchResult,
    request: &SearchCreate,
    events: &[MetadataContentObservationEvent],
) -> bool {
    let file_type = Ed2kFileType::from_public_token(&request.r#type);
    let extension = request.extension.trim().trim_start_matches('.');
    if let Some(file_type) = file_type
        && result_file_type(result) != Some(file_type)
    {
        return false;
    }
    if !extension.is_empty() && !ed2k_file_matches_extension(&result.name, extension) {
        return false;
    }
    if let Some(min) = request.min_size_bytes
        && result.size_bytes.is_none_or(|size| size < min)
    {
        return false;
    }
    if let Some(max) = request.max_size_bytes
        && result.size_bytes.is_none_or(|size| size > max)
    {
        return false;
    }
    if let Some(min_availability) = request.min_availability
        && result.sources < min_availability
    {
        return false;
    }
    if let Some(min_complete_sources) = request.min_complete_sources
        && result.complete_sources < min_complete_sources
    {
        return false;
    }
    if let Some(min_bitrate_kbps) = request.min_bitrate_kbps
        && result.media.bitrate_kbps < min_bitrate_kbps
    {
        return false;
    }
    if let Some(min_length_seconds) = request.min_length_seconds
        && result.media.length_seconds < min_length_seconds
    {
        return false;
    }
    // Each publication contains one reply and its aliases. Automatic
    // preserves the requested method, so use the actual reply origin.
    let lowercase: fn(&str) -> String = if result
        .observations
        .first()
        .is_some_and(|reply| reply.origin == "kad")
    {
        emulebb_kad_proto::kad_lowercase
    } else {
        str::to_lowercase
    };
    let matches = |actual: &str, requested: &str| {
        let requested = requested.trim();
        requested.is_empty() || lowercase(actual.trim()) == lowercase(requested)
    };
    if !matches(&result.media.codec, &request.codec) {
        return false;
    }
    if let ([reply], [event]) = (result.observations.as_slice(), events)
        && matches!(
            event.origin,
            MetadataObservationOrigin::Server | MetadataObservationOrigin::Global
        )
        && reply.origin == event.origin.as_str()
    {
        return server_text_matches(&event.metadata, request);
    }
    matches(&result.media.title, &request.title)
        && matches(&result.media.album, &request.album)
        && matches(&result.media.artist, &request.artist)
}

// WHY: a server may index artist, album and title as filename terms without
// returning those tags. A reported value takes precedence for its own field.
// Never write a filename match back as reported metadata.
fn server_text_matches(metadata: &MetadataContentMetadata, request: &SearchCreate) -> bool {
    let mut folded_name = None;
    [
        (&metadata.media_artist, &request.artist),
        (&metadata.media_album, &request.album),
        (&metadata.media_title, &request.title),
    ]
    .into_iter()
    .all(|(reported, requested)| {
        let requested = requested.trim();
        if requested.is_empty() {
            return true;
        }
        let query = requested.to_lowercase();
        if let Some(value) = reported {
            return contains_server_terms(&value.trim().to_lowercase(), &query);
        }
        metadata.name.as_ref().is_some_and(|name| {
            let name = folded_name.get_or_insert_with(|| name.trim().to_lowercase());
            contains_server_terms(name, &query)
        })
    })
}

fn contains_server_terms(value: &str, query: &str) -> bool {
    value == query
        || query.split_whitespace().all(|term| {
            term.chars().any(char::is_alphanumeric)
                && value.match_indices(term).any(|(at, _)| {
                    !value[..at]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric)
                        && !value[at + term.len()..]
                            .chars()
                            .next()
                            .is_some_and(char::is_alphanumeric)
                })
        })
}

#[cfg(test)]
pub(crate) fn apply_search_filters(results: &mut Vec<SearchResult>, request: &SearchCreate) {
    results.retain(|result| matches_search_filters(result, request, &[]));
}

fn result_file_type(result: &SearchResult) -> Option<Ed2kFileType> {
    ed2k_result_file_type(&result.file_type, &result.name)
}

fn refined_result_file_type(claimed: &str, name: &str) -> String {
    ed2k_result_file_type(claimed, name)
        .map(|file_type| file_type.internal_name().to_string())
        .unwrap_or_else(|| {
            let claimed = claimed.trim();
            if claimed.is_empty() {
                "unknown".to_string()
            } else {
                claimed.to_string()
            }
        })
}

pub(crate) fn search_result_from_ed2k(
    search_id: &str,
    request: &SearchCreate,
    origin: &str,
    reporter_endpoint: Option<SocketAddr>,
    file: Ed2kSearchFile,
) -> SearchResult {
    let name = file.file_name.unwrap_or_else(|| file.file_hash.to_string());
    let file_type = refined_result_file_type(file.file_type.as_deref().unwrap_or_default(), &name);
    let source_client_id = (file.client_id != 0).then_some(file.client_id);
    let source_client_port = (file.client_port != 0).then_some(file.client_port);
    let observation = SearchResultObservation {
        origin: origin.to_string(),
        reporter_endpoint: reporter_endpoint.map(|endpoint| endpoint.to_string()),
        name,
        size_bytes: file.file_size,
        sources: file.source_count.unwrap_or_default(),
        complete_sources: file.complete_source_count.unwrap_or_default(),
        source_client_id,
        source_client_port,
        file_type,
        media: SearchResultMedia {
            artist: file.media_artist.unwrap_or_default(),
            album: file.media_album.unwrap_or_default(),
            title: file.media_title.unwrap_or_default(),
            length_seconds: file.media_length_seconds.unwrap_or_default(),
            bitrate_kbps: file.media_bitrate_kbps.unwrap_or_default(),
            codec: file.media_codec.unwrap_or_default(),
        },
        rating: file.rating,
        aich_hash: file.aich_hash.unwrap_or_default(),
        complete: false,
        directory: file.directory.unwrap_or_default(),
        observed_at: OffsetDateTime::now_utc(),
    };
    SearchResult::from_observation(
        search_id.to_string(),
        request.r#type.clone(),
        file.file_hash.to_string(),
        observation,
    )
}

pub(crate) fn search_result_from_kad(
    search_id: &str,
    request: &SearchCreate,
    result: KadSearchResult,
) -> SearchResult {
    let hash = result.hash.to_string();
    let file_type = refined_result_file_type(result.file_type.as_deref().unwrap_or_default(), "");
    let mut names = result.names;
    // Pick a stable spelling for case-equivalent aliases. Raw evidence is
    // captured separately from the original, unmodified packet.
    names.sort_unstable_by(|left, right| left.trim().cmp(right.trim()));
    let mut seen_names = std::collections::HashSet::new();
    names.retain(|name| {
        let normalized = name.trim().to_lowercase();
        !normalized.is_empty() && seen_names.insert(normalized)
    });
    if names.len() > 1
        && let Some(wanted) = Ed2kFileType::from_public_token(&request.r#type)
    {
        // Archive and CD image searches both request Pro on the wire.
        // Only matching names may vote. Keep a nonmatching reply intact
        // for the defensive filter so it cannot become a hash-only hit.
        let matches = |name: &String| {
            ed2k_result_file_type(&file_type, &emulebb_ed2k::normalize_ed2k_file_name(name))
                == Some(wanted)
        };
        if names.iter().any(matches) {
            names.retain(matches);
        }
    }
    let mut names = names.into_iter();
    let first_name = names.next().unwrap_or_else(|| hash.clone());
    let aich_hash = result
        .aich_candidate
        .map(|candidate| data_encoding::BASE32_NOPAD.encode(&candidate.root))
        .unwrap_or_default();
    let size_bytes = result.size;
    let sources = result.source_count.unwrap_or_default();
    let media = SearchResultMedia {
        artist: result.media_artist.unwrap_or_default(),
        album: result.media_album.unwrap_or_default(),
        title: result.media_title.unwrap_or_default(),
        length_seconds: result.media_length_seconds.unwrap_or_default(),
        bitrate_kbps: result.media_bitrate_kbps.unwrap_or_default(),
        codec: result.media_codec.unwrap_or_default(),
    };
    let observed_at = OffsetDateTime::now_utc();
    let reporter_endpoint = result
        .reporter_endpoint
        .map(|endpoint| endpoint.to_string());
    let observation = |name| SearchResultObservation {
        origin: "kad".to_string(),
        reporter_endpoint: reporter_endpoint.clone(),
        name,
        size_bytes,
        sources,
        // Kad keyword results publish availability through FT_SOURCES. Stock
        // eMule does not treat that value as a complete-source count, so keep
        // the unsupported field at zero instead of fabricating evidence.
        complete_sources: 0,
        source_client_id: None,
        source_client_port: None,
        file_type: file_type.clone(),
        media: media.clone(),
        rating: None,
        aich_hash: aich_hash.clone(),
        complete: false,
        directory: String::new(),
        observed_at,
    };
    let first = observation(first_name);
    let mut projected = SearchResult::from_observations(
        search_id.to_string(),
        request.r#type.clone(),
        hash,
        first,
        names.map(observation),
    );
    projected.file_type = refined_result_file_type(&file_type, &projected.name);
    projected
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_kad_dht::KadAichCandidate;
    use emulebb_kad_proto::Ed2kHash;
    use std::net::Ipv4Addr;

    fn result(name: &str, size_bytes: u64, sources: u32) -> SearchResult {
        SearchResult::from_observation(
            "s".to_string(),
            String::new(),
            "00112233445566778899aabbccddeeff".to_string(),
            SearchResultObservation {
                origin: "unknown".to_string(),
                reporter_endpoint: None,
                name: name.to_string(),
                size_bytes: Some(size_bytes),
                sources,
                complete_sources: 0,
                source_client_id: None,
                source_client_port: None,
                file_type: String::new(),
                media: SearchResultMedia::default(),
                rating: None,
                aich_hash: String::new(),
                complete: false,
                directory: String::new(),
                observed_at: OffsetDateTime::now_utc(),
            },
        )
    }

    fn request() -> SearchCreate {
        SearchCreate {
            parent_search_id: None,
            query: "q".to_string(),
            method: "automatic".to_string(),
            r#type: String::new(),
            extension: String::new(),
            min_size_bytes: None,
            max_size_bytes: None,
            min_availability: None,
            min_complete_sources: None,
            min_bitrate_kbps: None,
            min_length_seconds: None,
            codec: String::new(),
            title: String::new(),
            album: String::new(),
            artist: String::new(),
        }
    }

    #[test]
    fn empty_filters_keep_all_results() {
        let mut results = vec![result("A.bin", 10, 1), result("B.mkv", 20, 2)];
        apply_search_filters(&mut results, &request());
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn extension_size_and_source_filters_apply() {
        let mut results = vec![
            result("Movie.One.mkv", 5_000, 8),
            result("Movie.Two.mkv", 50, 8),
            result("Movie.Three.avi", 5_000, 8),
            result("Movie.Four.mkv", 5_000, 1),
            result("Movie.Five.mkv", 5_000, 8),
        ];
        results[0].complete_sources = 3;
        results[0].observations[0].complete_sources = 3;
        results[4].complete_sources = 1;
        results[4].observations[0].complete_sources = 1;
        let mut req = request();
        req.extension = "MKV".to_string();
        req.min_size_bytes = Some(1_000);
        req.max_size_bytes = Some(10_000);
        req.min_availability = Some(5);
        req.min_complete_sources = Some(2);
        apply_search_filters(&mut results, &req);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "Movie.One.mkv");
    }

    #[test]
    fn file_type_filter_uses_stock_type_families_and_filename_fallback() {
        let mut video = result("Movie.mkv", 5_000, 8);
        video.file_type = "Video".to_string();
        let mut audio = result("Track.flac", 5_000, 8);
        audio.file_type = "audio".to_string();
        let mut archive = result("Bundle.7z", 5_000, 8);
        archive.file_type = "archive".to_string();
        let unknown_iso = result("Disc.iso", 5_000, 8);
        let program = result("Setup.exe", 5_000, 8);

        let mut req = request();
        req.r#type = "video".to_string();
        let mut results = vec![
            video.clone(),
            audio.clone(),
            archive.clone(),
            unknown_iso.clone(),
            program.clone(),
        ];
        apply_search_filters(&mut results, &req);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "Movie.mkv");

        // Stock eMule sends all three requests through the broad `Pro` wire
        // family, then refines and filters received results by filename.
        req.r#type = "iso".to_string();
        let mut results = vec![
            video.clone(),
            audio.clone(),
            archive.clone(),
            unknown_iso.clone(),
            program.clone(),
        ];
        apply_search_filters(&mut results, &req);
        assert_eq!(
            results
                .iter()
                .map(|result| result.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Disc.iso"]
        );

        req.r#type = "arc".to_string();
        let mut results = vec![archive.clone(), unknown_iso.clone(), program.clone()];
        apply_search_filters(&mut results, &req);
        assert_eq!(results[0].name, "Bundle.7z");
        assert_eq!(results.len(), 1);

        req.r#type = "pro".to_string();
        let mut results = vec![archive, unknown_iso, program];
        apply_search_filters(&mut results, &req);
        assert_eq!(results[0].name, "Setup.exe");
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn media_filters_require_matching_result_evidence() {
        let media = SearchResultMedia {
            artist: "Example Artist".to_string(),
            album: "Example Album".to_string(),
            title: "Example Title".to_string(),
            length_seconds: 321,
            bitrate_kbps: 192,
            codec: "MP3".to_string(),
        };
        let candidate = |name: &str, media: SearchResultMedia| {
            let mut result = result(name, 5_000, 8);
            result.media = media.clone();
            result.observations[0].media = media;
            result
        };
        let good = candidate("good.mp3", media.clone());
        let mut low_bitrate = media.clone();
        low_bitrate.bitrate_kbps = 128;
        let mut short = media.clone();
        short.length_seconds = 120;
        let mut wrong_codec = media.clone();
        wrong_codec.codec = "AAC".to_string();
        let mut wrong_title = media.clone();
        wrong_title.title = "Other Title".to_string();
        let mut wrong_album = media.clone();
        wrong_album.album = "Other Album".to_string();
        let mut wrong_artist = media.clone();
        wrong_artist.artist = "Other Artist".to_string();

        let mut results = vec![
            good,
            candidate("low-bitrate.mp3", low_bitrate),
            candidate("short.mp3", short),
            candidate("wrong-codec.mp3", wrong_codec),
            candidate("wrong-title.mp3", wrong_title),
            candidate("wrong-album.mp3", wrong_album),
            candidate("wrong-artist.mp3", wrong_artist),
            candidate("missing-media.mp3", SearchResultMedia::default()),
        ];
        let mut req = request();
        req.min_bitrate_kbps = Some(192);
        req.min_length_seconds = Some(300);
        req.codec = " mp3 ".to_string();
        req.title = "example title".to_string();
        req.album = "example album".to_string();
        req.artist = "example artist".to_string();

        apply_search_filters(&mut results, &req);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "good.mp3");
    }

    #[test]
    fn packet_observations_deduplicate_and_compute_the_aggregate() {
        let mut first = result("first-name.bin", 4_096, 1);
        let mut network = result("network-name.bin", 4_096, 12);
        first.observations[0].origin = "server".to_string();
        first.observations[0].reporter_endpoint = Some("192.0.2.4:4661".into());
        network.observations[0].reporter_endpoint = Some("192.0.2.4:4661".into());
        network.observations[0].origin = "global".to_string();
        network.observations[0].complete_sources = 4;
        network.observations[0].file_type = "Pro".to_string();
        network.observations[0].media = SearchResultMedia {
            artist: "Example Artist".to_string(),
            album: "Example Album".to_string(),
            title: "Example Title".to_string(),
            length_seconds: 321,
            bitrate_kbps: 192,
            codec: "AV1".to_string(),
        };
        network.observations[0].rating = Some(3);
        network.observations[0].aich_hash = "A".repeat(32);
        let expected_media = network.observations[0].media.clone();

        let first = SearchResult::from_observations(
            first.search_id,
            first.r#type,
            first.hash,
            first.observations.remove(0),
            [
                network.observations[0].clone(),
                network.observations[0].clone(),
            ],
        );

        assert_eq!(first.observations.len(), 2);
        assert_eq!(first.name, "network-name.bin");
        assert_eq!(first.size_bytes, Some(4_096));
        assert_eq!(first.sources, 12);
        assert_eq!(first.complete_sources, 4);
        assert_eq!(first.file_type, "Pro");
        assert_eq!(first.media, expected_media);
        assert_eq!(first.rating, Some(3));
        assert_eq!(first.aich_hash, "A".repeat(32));
    }

    #[test]
    fn packet_availability_combines_reporters_and_overlapping_network_estimates() {
        let observed = |origin: &str, endpoint: Option<&str>, sources, complete_sources| {
            let mut observation = result("Sample.bin", 4096, sources).observations.remove(0);
            observation.origin = origin.into();
            observation.reporter_endpoint = endpoint.map(str::to_string);
            observation.complete_sources = complete_sources;
            observation
        };
        let first = observed("global", Some("192.0.2.10:4661"), 10, 3);
        let others = [
            observed("server", Some("192.0.2.10:4661"), 12, 2),
            observed("global", Some("192.0.2.20:4661"), 7, 4),
        ];
        let aggregate = SearchResult::from_observations(
            "1".into(),
            "pro".into(),
            "11".repeat(16),
            first.clone(),
            others.clone(),
        );
        assert_eq!((aggregate.sources, aggregate.complete_sources), (19, 7));
        let aggregate = SearchResult::from_observations(
            "1".into(),
            "pro".into(),
            "11".repeat(16),
            first,
            others.into_iter().chain([observed("kad", None, 25, 0)]),
        );
        assert_eq!((aggregate.sources, aggregate.complete_sources), (25, 7));
    }

    #[test]
    fn media_search_fields_map_to_server_criteria() {
        let mut req = request();
        req.r#type = "audio".to_string();
        req.extension = " mp3 ".to_string();
        req.min_size_bytes = Some(1_024);
        req.max_size_bytes = Some(8_192);
        req.min_availability = Some(4);
        req.min_complete_sources = Some(2);
        req.min_bitrate_kbps = Some(192);
        req.min_length_seconds = Some(180);
        req.codec = " MPEG Layer-3 ".to_string();
        req.title = " Synthetic Title ".to_string();
        req.album = " Sample Album ".to_string();
        req.artist = " Example Artist ".to_string();

        let criteria = search_criteria_from_request(&req);

        assert_eq!(criteria.file_type.as_deref(), Some("Audio"));
        assert_eq!(criteria.extension.as_deref(), Some("mp3"));
        assert_eq!(criteria.min_size, Some(1_024));
        assert_eq!(criteria.max_size, Some(8_192));
        assert_eq!(criteria.min_availability, Some(4));
        assert_eq!(criteria.min_complete_sources, Some(2));
        assert_eq!(criteria.min_bitrate_kbps, Some(192));
        assert_eq!(criteria.min_length_seconds, Some(180));
        assert_eq!(criteria.codec.as_deref(), Some("MPEG Layer-3"));
        assert_eq!(criteria.title.as_deref(), Some("Synthetic Title"));
        assert_eq!(criteria.album.as_deref(), Some("Sample Album"));
        assert_eq!(criteria.artist.as_deref(), Some("Example Artist"));
    }

    #[test]
    fn kad_reporters_remain_distinct_without_becoming_download_peers() {
        let observed = |endpoint: &str| {
            let mut entry = KadSearchResult::from_tags(
                Ed2kHash::from_bytes([0x11; 16]),
                vec![
                    emulebb_kad_proto::Tag::filename("sample.bin"),
                    emulebb_kad_proto::Tag::filesize(123),
                ],
            );
            entry.reporter_endpoint = Some(endpoint.parse().unwrap());
            search_result_from_kad("1", &request(), entry)
        };
        let mut first = observed("192.0.2.7:4672");
        let second = observed("192.0.2.7:4673");
        let first = SearchResult::from_observations(
            first.search_id,
            first.r#type,
            first.hash,
            first.observations.remove(0),
            [
                second.observations[0].clone(),
                second.observations[0].clone(),
            ],
        );
        assert_eq!(first.observations.len(), 2);
        assert_ne!(
            first.observations[0].reporter_endpoint,
            first.observations[1].reporter_endpoint
        );
        assert!(
            first
                .observations
                .iter()
                .all(|observation| observation.source_client_id.is_none()
                    && observation.source_client_port.is_none())
        );
    }

    #[test]
    fn kad_bsob_size_preserves_exact_search_filter_boundaries() {
        use emulebb_kad_proto::{Tag, TagValue, tag_name};

        let size = (1u64 << 32) + 0x01_02_03;
        let entry = KadSearchResult::from_tags(
            Ed2kHash::from_bytes([0x11; 16]),
            vec![
                Tag::filename("sample.bin"),
                Tag::new_short(
                    tag_name::FILESIZE,
                    TagValue::SmallBlob(size.to_le_bytes().to_vec()),
                ),
            ],
        );
        let mut query = request();
        let result = search_result_from_kad("1", &query, entry);
        assert_eq!(result.size_bytes, Some(size));
        assert_eq!(
            serde_json::to_value(&result).unwrap()["sizeBytes"].as_u64(),
            Some(size)
        );

        for (min, max, expected) in [
            (size, size, 1),
            (size + 1, size + 2, 0),
            (size - 2, size - 1, 0),
        ] {
            query.min_size_bytes = Some(min);
            query.max_size_bytes = Some(max);
            let mut results = vec![result.clone()];
            apply_search_filters(&mut results, &query);
            assert_eq!(results.len(), expected);
        }
    }

    #[test]
    fn kad_result_maps_to_rest_search_result() {
        let req = request();
        let file_hash = Ed2kHash::from_bytes([0x11; 16]);
        let result = search_result_from_kad(
            "42",
            &req,
            KadSearchResult {
                hash: file_hash,
                reporter_endpoint: Some("203.0.113.9:4665".parse().unwrap()),
                names: vec![
                    "Sample File.bin".to_string(),
                    "Alternate File.bin".to_string(),
                    " sample file.BIN ".to_string(),
                    "   ".to_string(),
                ],
                size: Some(1234),
                file_type: Some("Audio".to_string()),
                source_count: Some(9),
                media_artist: Some("Example Artist".to_string()),
                media_album: Some("Example Album".to_string()),
                media_title: Some("Example Title".to_string()),
                media_length_seconds: Some(321),
                media_bitrate_kbps: Some(192),
                media_codec: Some("MP3".to_string()),
                aich_candidate: Some(KadAichCandidate {
                    root: [0xAB; 20],
                    responder_ip: Ipv4Addr::new(203, 0, 113, 9),
                }),
                tags: Vec::new(),
            },
        );

        assert_eq!(result.search_id, "42");
        assert_eq!(result.hash, file_hash.to_string());
        assert_eq!(result.name, "Alternate File.bin");
        assert_eq!(result.size_bytes, Some(1234));
        assert_eq!(result.sources, 9);
        assert_eq!(result.complete_sources, 0);
        assert_eq!(result.rating, None);
        assert_eq!(result.file_type, "Audio");
        assert_eq!(result.media.artist, "Example Artist");
        assert_eq!(result.media.album, "Example Album");
        assert_eq!(result.media.title, "Example Title");
        assert_eq!(result.media.length_seconds, 321);
        assert_eq!(result.media.bitrate_kbps, 192);
        assert_eq!(result.media.codec, "MP3");
        assert_eq!(
            result.aich_hash,
            data_encoding::BASE32_NOPAD.encode(&[0xAB; 20])
        );
        assert_eq!(result.observations.len(), 2);
        assert!(result.observations.iter().all(|observation| {
            observation.reporter_endpoint.as_deref() == Some("203.0.113.9:4665")
        }));
        assert!(
            result
                .observations
                .iter()
                .all(|observation| observation.complete_sources == 0)
        );
        assert!(
            result
                .observations
                .iter()
                .any(|observation| observation.name == "Sample File.bin")
        );
        assert!(
            result
                .observations
                .iter()
                .any(|observation| observation.name == "Alternate File.bin")
        );
    }

    fn server_file(file_hash: Ed2kHash) -> Ed2kSearchFile {
        Ed2kSearchFile {
            file_hash,
            client_id: u32::from_le_bytes([10, 20, 30, 40]),
            client_port: 4662,
            file_name: Some("Server Result.pdf".to_string()),
            file_size: Some(4096),
            file_type: Some("doc".to_string()),
            media_artist: Some("Example Artist".to_string()),
            media_album: Some("Example Album".to_string()),
            media_title: Some("Example Title".to_string()),
            media_length_seconds: Some(245),
            media_bitrate_kbps: Some(320),
            media_codec: Some("AAC".to_string()),
            source_count: Some(5),
            complete_source_count: Some(3),
            rating: Some(4),
            aich_hash: Some("A".repeat(32)),
            directory: Some("Synthetic Folder".to_string()),
        }
    }

    #[test]
    fn server_and_global_projection_apply_the_complete_extension() {
        let names = [
            "Sample.tar.GZ",
            "Sample.gz",
            "Sample.notar.gz",
            "Sample.tar.xz",
            "Sample.tar.bz2",
            "Sample.tar..gz",
            "Sample.tar.gz.",
            "Sample",
        ];
        for origin in ["server", "global"] {
            for (raw, canonical, expected) in [
                (" ..TAR.Gz ", "tar.gz", &["Sample.tar.GZ"][..]),
                (
                    "gz",
                    "gz",
                    &[
                        "Sample.tar.GZ",
                        "Sample.gz",
                        "Sample.notar.gz",
                        "Sample.tar..gz",
                    ],
                ),
                ("tar.xz", "tar.xz", &["Sample.tar.xz"]),
                ("tar.bz2", "tar.bz2", &["Sample.tar.bz2"]),
                ("tar..gz", "tar..gz", &["Sample.tar..gz"]),
                ("tar.gz.", "tar.gz.", &["Sample.tar.gz."]),
                ("", "", &names[..]),
                ("...", "", &names[..]),
            ] {
                let mut req = request();
                req.query = "Sample".to_string();
                req.method = origin.to_string();
                req.extension = raw.to_string();
                req.canonicalize();
                req.validate().unwrap();

                let criteria = search_criteria_from_request(&req);
                assert_eq!(
                    criteria.extension.as_deref(),
                    (!canonical.is_empty()).then_some(canonical)
                );
                let mut projected: Vec<_> = (1_u8..)
                    .zip(names)
                    .map(|(seed, name)| {
                        let mut file = server_file(Ed2kHash::from_bytes([seed; 16]));
                        file.file_name = Some(name.to_string());
                        file.file_type = None;
                        search_result_from_ed2k("43", &req, origin, None, file)
                    })
                    .collect();
                apply_search_filters(&mut projected, &req);
                assert_eq!(
                    projected
                        .iter()
                        .map(|file| file.name.as_str())
                        .collect::<Vec<_>>(),
                    expected,
                    "{origin} {raw:?}"
                );
                assert_eq!(req.extension, canonical);
            }
        }
    }

    #[test]
    fn compound_and_simple_extensions_remain_distinct_queued_and_saved_searches() {
        use crate::search_queue::{SearchEnqueueError, SearchQueue, SearchQueueLane};

        let mut queue = SearchQueue::new();
        let now = std::time::Instant::now();
        for (id, raw, expected) in [("1", " .TAR.Gz ", "tar.gz"), ("2", "gz", "gz")] {
            let mut req = request();
            req.query = "Sample".to_string();
            req.method = "global".to_string();
            req.extension = raw.to_string();
            req.canonicalize();
            queue
                .enqueue(id.to_owned(), req.clone(), SearchQueueLane::Server, now)
                .unwrap();
            let saved = crate::search_state::search_to_metadata(&crate::Search {
                id: id.to_owned(),
                spec: req,
                resolved_method: None,
                status: "queued".to_owned(),
                status_reason: None,
                progress: Default::default(),
                created_at: OffsetDateTime::UNIX_EPOCH,
                updated_at: OffsetDateTime::UNIX_EPOCH,
            });
            assert_eq!(saved.spec.extension, expected);
        }
        let mut repeated = request();
        repeated.query = "Sample".to_string();
        repeated.method = "global".to_string();
        repeated.extension = "tar.gz".to_string();
        assert_eq!(
            queue.enqueue("3".to_owned(), repeated, SearchQueueLane::Server, now),
            Err(SearchEnqueueError::DuplicateQueued)
        );
    }

    #[test]
    fn server_projection_and_final_filter_keep_stock_families() {
        for (filename, tag, expected) in [
            ("Sample.xlsx", None, "Doc"),
            ("Sample.xlsx", Some("Doc"), "Doc"),
            ("Sample.xlsx", Some("Audio"), "Audio"),
            ("Sample.odt", None, "Doc"),
            ("Sample.pptx", None, "Doc"),
            ("Sample.wv", None, "Audio"),
            ("Sample.M4B", None, "Audio"),
            ("Sample.m4b", Some("Pro"), "Audio"),
            ("Sample.m4b", Some("Video"), "Video"),
            ("Sample.msi", None, "Pro"),
            ("Sample.MSI", Some("Pro"), "Pro"),
            ("Sample.msi", Some("Arc"), "Arc"),
            ("Sample.XPI", None, "Pro"),
            ("Sample.xpi", Some("Pro"), "Pro"),
            ("Sample.xpi", Some("Doc"), "Doc"),
            ("Sample.zip", None, "Arc"),
            ("Sample.iso", None, "Iso"),
            ("Sample.emulecollection", None, "EmuleCollection"),
            ("Sample", None, "unknown"),
            ("Sample.raw", None, "unknown"),
            ("Sample.raw", Some("Image"), "Image"),
            ("Sample.run", None, "unknown"),
            ("Sample.run", Some("Pro"), "Pro"),
            ("Sample.unrecognized", None, "unknown"),
        ] {
            for origin in ["server", "global"] {
                let mut file = server_file(Ed2kHash::from_bytes([0x22; 16]));
                file.file_name = Some(filename.to_string());
                file.file_type = tag.map(str::to_string);
                let mut req = request();
                let projected = search_result_from_ed2k("43", &req, origin, None, file);
                assert_eq!(projected.file_type, expected, "{filename} {tag:?} {origin}");
                for (family, internal) in [
                    ("document", "Doc"),
                    ("audio", "Audio"),
                    ("video", "Video"),
                    ("arc", "Arc"),
                    ("pro", "Pro"),
                    ("image", "Image"),
                    ("iso", "Iso"),
                    ("emulecollection", "EmuleCollection"),
                ] {
                    req.r#type = family.to_string();
                    let mut results = vec![projected.clone()];
                    apply_search_filters(&mut results, &req);
                    assert_eq!(
                        !results.is_empty(),
                        expected == internal,
                        "{filename} {tag:?} {family} {origin}"
                    );
                }
            }
        }
    }

    #[test]
    fn ed2k_result_maps_source_identity_and_complete_sources() {
        let req = request();
        let file_hash = Ed2kHash::from_bytes([0x22; 16]);
        let result = search_result_from_ed2k(
            "43",
            &req,
            "global",
            Some("192.0.2.10:4661".parse().unwrap()),
            server_file(file_hash),
        );

        assert_eq!(result.search_id, "43");
        assert_eq!(result.hash, file_hash.to_string());
        assert_eq!(result.sources, 5);
        assert_eq!(result.complete_sources, 3);
        assert_eq!(
            result.source_client_id,
            Some(u32::from_le_bytes([10, 20, 30, 40]))
        );
        assert_eq!(result.source_client_port, Some(4662));
        assert_eq!(result.file_type, "Doc");
        assert_eq!(result.media.artist, "Example Artist");
        assert_eq!(result.media.album, "Example Album");
        assert_eq!(result.media.title, "Example Title");
        assert_eq!(result.media.length_seconds, 245);
        assert_eq!(result.media.bitrate_kbps, 320);
        assert_eq!(result.media.codec, "AAC");
        assert_eq!(result.rating, Some(4));
        assert_eq!(result.aich_hash, "A".repeat(32));
        assert_eq!(result.directory, "Synthetic Folder");
        assert_eq!(result.observations[0].origin, "global");
        assert_eq!(
            result.observations[0].reporter_endpoint.as_deref(),
            Some("192.0.2.10:4661")
        );
    }
}
