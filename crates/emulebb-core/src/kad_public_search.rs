//! Public `/api/v1/searches` Kad keyword search helpers.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use emulebb_ed2k::ed2k_server::{encode_kad_search_expression, select_kad_search_keyword};
use emulebb_kad_dht::{
    DhtNode, RpcWorkClass, SearchResult as KadSearchResult, types::MAX_KAD_KEYWORD_AVAILABILITY,
};
use emulebb_kad_proto::{NodeId, SearchKeyReq, matches_restrictive_keyword_payload};
use md4::{Digest, Md4};
use tokio::sync::{mpsc, watch};
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::{
    KadAichSearchVotes, SearchCreate,
    core_state::KadAichSearchEvidence,
    ed2k_sources::{INV_KAD_KEYWORD_CHARS, kad_keyword_lowercase, kad_keyword_words},
    search_query::{search_criteria_from_request, search_result_from_kad},
    search_queue_runtime::SearchLiveUpdate,
};

pub(crate) struct KadKeywordSearchOutcome {
    pub(crate) aich_votes: BTreeMap<String, KadAichSearchVotes>,
}

pub(crate) enum KadKeywordSearchDispatchOutcome {
    Completed(KadKeywordSearchOutcome),
    NotDispatched {
        reason: &'static str,
        retryable: bool,
    },
}

pub(crate) async fn search_kad_keywords(
    dht: DhtNode,
    search_id: &str,
    request: &SearchCreate,
    cancel: &CancellationToken,
    incremental_results: Option<&mpsc::Sender<SearchLiveUpdate>>,
) -> Result<KadKeywordSearchDispatchOutcome> {
    if !dht.is_bootstrapped() {
        let reason = "kad-not-ready";
        crate::diag_kad_event::lookup_not_dispatched(
            Some(search_id),
            crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
            reason,
        );
        return Ok(KadKeywordSearchDispatchOutcome::NotDispatched {
            reason,
            retryable: true,
        });
    }

    let (search_request, primary_keyword) = kad_public_search_request(request)?;
    let target_hex = search_request.target.to_string();
    let restrictive_payload = search_request.restrictive_payload.clone();
    let mut stream = match dht
        .search_keyword_request_with_cancel_and_class(
            search_request,
            cancel.clone(),
            RpcWorkClass::Interactive,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let reason = error.reason();
            let retryable = error.is_retryable();
            crate::diag_kad_event::lookup_not_dispatched(
                Some(search_id),
                crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
                reason,
            );
            return Ok(KadKeywordSearchDispatchOutcome::NotDispatched { reason, retryable });
        }
    };
    crate::diag_kad_event::lookup_started(
        Some(search_id),
        crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
        Some(&target_hex),
    );
    let mut aich_votes = KadAichSearchEvidence::default();

    let mut filters = KeywordFilters {
        primary: &primary_keyword,
        restrictive_payload: &restrictive_payload,
        rejections: stream.take_keyword_rejections(),
        reported: 0,
        sink: incremental_results,
    };
    while let Some(result) = filters.next_match(&mut stream).await {
        if let Some(candidate) = result.aich_candidate {
            aich_votes.record(
                result.hash.to_string(),
                candidate.responder_ip,
                candidate.root,
            );
        }
        let mapped = search_result_from_kad(search_id, request, result.clone());
        if let Some(incremental_results) = incremental_results {
            let _ = incremental_results
                .send(crate::search_observations::kad(mapped, &result))
                .await;
        }
    }
    let completion = stream
        .completion()
        .await
        .context("Kad keyword traversal ended without a completion receipt")?;
    crate::diag_kad_event::lookup_finished(
        Some(search_id),
        crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
        Some(&target_hex),
        completion,
    );
    if !completion.search_packet_dispatched()
        || completion.terminal_reason != emulebb_kad_dht::KadSearchTerminalReason::Completed
    {
        return Ok(KadKeywordSearchDispatchOutcome::NotDispatched {
            reason: completion.terminal_reason.reason(),
            retryable: completion.terminal_reason.is_retryable(),
        });
    }
    Ok(KadKeywordSearchDispatchOutcome::Completed(
        KadKeywordSearchOutcome {
            aich_votes: aich_votes.into_groups(),
        },
    ))
}

struct KeywordFilters<'a> {
    primary: &'a str,
    restrictive_payload: &'a [u8],
    rejections: Option<watch::Receiver<u64>>,
    reported: u64,
    sink: Option<&'a mpsc::Sender<SearchLiveUpdate>>,
}

impl KeywordFilters<'_> {
    async fn next_match(
        &mut self,
        stream: &mut (impl Stream<Item = KadSearchResult> + Unpin),
    ) -> Option<KadSearchResult> {
        loop {
            let result = tokio::select! {
                result = stream.next() => result,
                Some(()) = async { self.rejections.as_mut()?.changed().await.ok() } => {
                    self.report_rejections(0).await;
                    continue;
                }
            };
            let Some(mut result) = result else {
                // The result stream can close before we poll the last notification.
                self.report_rejections(0).await;
                return None;
            };
            retain_matching_keyword_names(&mut result, self.primary, self.restrictive_payload);
            if result.names.is_empty() {
                self.report_rejections(1).await;
            } else {
                return Some(result);
            }
        }
    }

    async fn report_rejections(&mut self, additional: u64) {
        let total = self
            .rejections
            .as_mut()
            .map_or(0, |rx| *rx.borrow_and_update());
        let count = total
            .saturating_sub(self.reported)
            .saturating_add(additional);
        self.reported = total;
        if count != 0
            && let Some(sink) = self.sink
        {
            let _ = sink.send(SearchLiveUpdate::LocallyFiltered(count)).await;
        }
    }
}

fn retain_matching_keyword_names(
    result: &mut KadSearchResult,
    primary_keyword: &str,
    restrictive_payload: &[u8],
) {
    result.names.retain(|name| {
        // Stock checks the lookup keyword as a whole filename token before
        // applying the independent restrictive expression.
        kad_keyword_words(name)
            .iter()
            .any(|word| word == primary_keyword)
            && (restrictive_payload.is_empty()
                || matches_restrictive_keyword_payload(name, &result.tags, restrictive_payload))
    });
}

/// Validate against the same constraints that a Kad reply must pass. Automatic
/// routing checks this before enqueue so a busy server cannot leak work to Kad.
pub(crate) fn eligible_keyword(request: &SearchCreate) -> Result<String> {
    SearchCreate::validate_min_complete_sources(
        "kad",
        request.min_complete_sources.map(u64::from),
    )?;
    ensure!(
        !request
            .extension
            .trim()
            .trim_start_matches('.')
            .contains('.'),
        "Kad matches only the final extension. Use an eD2K server for compound extensions"
    );
    ensure!(
        request.min_availability.unwrap_or_default() <= MAX_KAD_KEYWORD_AVAILABILITY,
        "Kad minAvailability cannot exceed {MAX_KAD_KEYWORD_AVAILABILITY}. Use an eD2K server for higher counts"
    );
    kad_public_search_keyword(&request.query)
}

fn kad_public_search_request(request: &SearchCreate) -> Result<(SearchKeyReq, String)> {
    let primary_keyword = eligible_keyword(request)?;
    let restrictive_payload =
        encode_kad_search_expression(&request.query, &search_criteria_from_request(request))?;
    let request = SearchKeyReq {
        target: keyword_hash_target(&primary_keyword),
        start_position: if restrictive_payload.is_empty() {
            0
        } else {
            0x8000
        },
        restrictive_payload,
    };
    Ok((request, primary_keyword))
}

fn kad_public_search_keyword(query: &str) -> Result<String> {
    let expression = query.trim();
    let mut first = expression.split(' ').next().unwrap_or_default();
    if first.starts_with('"') {
        let len = first.len();
        if len > 1 && first.ends_with('"') {
            first = &first[1..len - 1];
        } else if expression
            .char_indices()
            .skip(1)
            .any(|(index, char)| char == '"' && index > len)
        {
            first = &first[1..];
        }
    }
    let keyword = select_kad_search_keyword(expression, first, |word| {
        word.len() >= 3 && !word.chars().any(|ch| INV_KAD_KEYWORD_CHARS.contains(ch))
    })?;
    // Match kad_keyword_words: measure UTF-8 bytes before the frozen table
    // folds the chosen key, after any stock-compatible AND rearrangement.
    let keyword = keyword.trim();
    ensure!(
        keyword.len() >= 3,
        "Kad needs a primary keyword of at least 3 UTF-8 bytes. Use a longer keyword or an eD2K server"
    );
    // Lower-case with the oracle's frozen keyword table (`KadTagStrMakeLower`),
    // not Rust's `str::to_lowercase()`, so the interactive search hashes the
    // primary keyword to the same md4 target eMule publishes it under — see
    // `ed2k_sources::kad_keyword_lowercase`.
    let keyword = kad_keyword_lowercase(keyword);
    ensure!(
        !keyword.is_empty()
            && !keyword
                .chars()
                .any(|char| INV_KAD_KEYWORD_CHARS.contains(char)),
        "invalid Kad search keyword"
    );
    Ok(keyword)
}

fn keyword_hash_target(first_word: &str) -> NodeId {
    let mut hasher = Md4::new();
    hasher.update(first_word.as_bytes());
    let digest: [u8; 16] = hasher.finalize().into();
    NodeId::from_be_bytes(digest)
}

#[cfg(test)]
mod tests {
    mod keyword_phrases;
    mod result_projection;

    use super::*;
    use emulebb_kad_proto::{Ed2kHash, Tag};

    fn request(query: &str) -> SearchCreate {
        SearchCreate {
            parent_search_id: None,
            query: query.to_string(),
            method: "kad".to_string(),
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
    fn kad_public_search_rejects_complete_source_counts_but_keeps_availability() {
        let mut search = request("sample");
        search.min_availability = Some(1);
        let (availability, _) = kad_public_search_request(&search).unwrap();
        search.min_complete_sources = Some(0);
        let (zero, _) = kad_public_search_request(&search).unwrap();
        assert_eq!(zero.restrictive_payload, availability.restrictive_payload);
        search.min_complete_sources = Some(1);
        assert!(kad_public_search_request(&search).is_err());
    }

    #[test]
    fn kad_eligibility_checks_only_the_chosen_primary_key() {
        for (query, expected) in [
            ("ab Sample", "sample"),
            (r#""AND" HD"#, "and"),
            ("Sample OR ab", "sample"),
            ("Sample NOT ab", "sample"),
            ("linux AND (ubuntu OR debian)", "linux"),
            ("linux OR ubuntu AND HD", "linux"),
            ("linux NOT (ubuntu AND debian)", "linux"),
            ("(linux OR ubuntu) AND (debian NOT extra)", "debian"),
            ("HD NOT ubuntu AND debian", "debian"),
            (r#""red pine" AND (ubuntu OR debian)"#, "red"),
            (r#""Sample ab""#, "sample"),
            ("\u{5c71}", "\u{5c71}"),
            ("\u{e9}x", "\u{e9}x"),
        ] {
            assert_eq!(
                kad_public_search_request(&request(query)).unwrap().1,
                expected
            );
        }
        for query in [
            "ab cd",
            "ab OR Sample",
            "ab NOT Sample",
            "HD NOT (ubuntu AND debian)",
            "(linux OR ubuntu) NOT debian",
            "(linux OR ubuntu AND debian",
            r#""ab Sample""#,
            "\u{e9}",
        ] {
            assert!(
                kad_public_search_request(&request(query)).is_err(),
                "{query}"
            );
        }
    }

    #[test]
    fn explicit_and_never_competes_with_a_three_byte_kad_operand() {
        for query in ["HD MP3", "HD AND MP3"] {
            let (wire, primary) = kad_public_search_request(&request(query)).unwrap();
            assert_eq!(primary, "mp3", "{query}");
            assert_eq!(wire.target, keyword_hash_target("mp3"));
            assert_eq!(wire.restrictive_payload, b"\x01\x06\x00HD MP3");
            let mut result = KadSearchResult::from_tags(
                Ed2kHash::from_bytes([1; 16]),
                vec![
                    Tag::filename("TV.MP3"),
                    Tag::filename("HD.MP3"),
                    Tag::filesize(4096),
                ],
            );
            retain_matching_keyword_names(&mut result, &primary, &wire.restrictive_payload);
            assert_eq!(result.names, ["HD.MP3"]);
        }
    }

    #[test]
    fn mixed_search_looks_up_the_required_term_and_keeps_both_alternatives() {
        for query in ["(linux OR ubuntu) AND debian", "linux OR ubuntu AND debian"] {
            let (wire, primary) = kad_public_search_request(&request(query)).unwrap();
            assert_eq!(primary, "debian", "{query}");
            assert_eq!(wire.target, keyword_hash_target("debian"));
            assert_eq!(
                wire.restrictive_payload,
                b"\x00\x00\x00\x01\x01\x05\x00linux\x01\x06\x00ubuntu\x01\x06\x00debian"
            );
            let mut result = KadSearchResult::from_tags(
                Ed2kHash::from_bytes([1; 16]),
                vec![
                    Tag::filename("linux.debian.bin"),
                    Tag::filename("ubuntu.debian.bin"),
                    Tag::filename("debian.bin"),
                    Tag::filename("ubuntu.bin"),
                    Tag::filesize(4096),
                ],
            );
            retain_matching_keyword_names(&mut result, &primary, &wire.restrictive_payload);
            assert_eq!(result.names, ["linux.debian.bin", "ubuntu.debian.bin"]);
        }
    }

    #[test]
    fn kad_public_search_keyword_matches_mfc_selection_rules() {
        assert_eq!(
            kad_public_search_keyword("Alpha Beta").unwrap(),
            "alpha".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("\"Alpha Beta\" gamma").unwrap(),
            "alpha".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("\"Alpha\" beta").unwrap(),
            "alpha".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("the oxymoronaccelerator 2").unwrap(),
            "oxymoronaccelerator".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("a selectivekeyword").unwrap(),
            "selectivekeyword".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("short OR exceptionallylong").unwrap(),
            "short".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("short NOT exceptionallylong").unwrap(),
            "short".to_string()
        );
        assert_eq!(
            kad_public_search_keyword("the \"exceptionally long phrase\"").unwrap(),
            "the".to_string()
        );
    }

    #[test]
    fn kad_public_search_keyword_rejects_mfc_invalid_keyword_chars() {
        assert!(kad_public_search_keyword("").is_err());
        assert!(kad_public_search_keyword("Alpha-Beta").is_err());
        assert!(kad_public_search_keyword("\"unterminated").is_err());
    }

    #[test]
    fn kad_quoted_phrase_matches_adjacent_words_in_an_alternate_name() {
        let (wire, key) = kad_public_search_request(&request("\"Red Pine\"")).unwrap();
        assert_eq!(key, "red");
        assert_eq!(wire.target, keyword_hash_target(&key));
        let mut result = KadSearchResult::from_tags(
            Ed2kHash::from_bytes([1; 16]),
            vec![
                // Stock SearchList rechecks the literal phrase on each name.
                Tag::filename("Red.Pine.mkv"),
                Tag::filename("Red Other Pine.mkv"),
                Tag::filename("Red PINE.mkv"),
                Tag::filename("Pine Red.mkv"),
                Tag::filename("TooRed Pine.mkv"),
                Tag::filesize(1_024),
            ],
        );
        retain_matching_keyword_names(&mut result, &key, &wire.restrictive_payload);
        assert_eq!(result.names, ["Red PINE.mkv"]);
    }

    #[test]
    fn kad_quoted_single_word_is_not_a_rearrangement_candidate() {
        let (wire, key) = kad_public_search_request(&request("the \"exceptionallylong\"")).unwrap();
        assert_eq!(key, "the");
        assert_eq!(wire.target, keyword_hash_target("the"));
    }

    #[test]
    fn kad_public_search_request_carries_query_and_filters() {
        let mut request = request("Alpha Beta");
        request.extension = "mp3".to_string();
        request.min_size_bytes = Some(u64::from(u32::MAX) + 1);

        let (encoded, primary_keyword) = kad_public_search_request(&request).unwrap();

        assert_eq!(primary_keyword, "alpha");
        assert_eq!(encoded.target, keyword_hash_target(&primary_keyword));
        assert_eq!(encoded.start_position, 0x8000);
        assert!(!encoded.restrictive_payload.is_empty());
        assert!(matches_restrictive_keyword_payload(
            "alpha beta.mp3",
            &[emulebb_kad_proto::Tag::filesize(u64::from(u32::MAX) + 1),],
            &encoded.restrictive_payload,
        ));
        assert!(!matches_restrictive_keyword_payload(
            "alpha.mp3",
            &[emulebb_kad_proto::Tag::filesize(u64::from(u32::MAX) + 1),],
            &encoded.restrictive_payload,
        ));
        assert!(!matches_restrictive_keyword_payload(
            "alpha beta.flac",
            &[emulebb_kad_proto::Tag::filesize(u64::from(u32::MAX) + 1),],
            &encoded.restrictive_payload,
        ));
    }

    #[test]
    fn restrictive_payload_selects_only_matching_alternate_names() {
        let mut request = request("Rain Thunderstorm");
        request.extension = "mp3".to_string();
        let (wire_request, primary_keyword) = kad_public_search_request(&request).unwrap();
        assert_eq!(primary_keyword, "thunderstorm");
        assert_eq!(wire_request.target, keyword_hash_target(&primary_keyword));
        let mut result = KadSearchResult::from_tags(
            Ed2kHash::from_bytes([1; 16]),
            vec![
                Tag::filename("Rain Thunderstorm.mp3"),
                Tag::filename("Rain MegaThunderstorm.mp3"),
                Tag::filename("Rain Thunderstorm.exe"),
                Tag::filename("Train_THUNDERSTORM.MP3"),
                Tag::filesize(1_024),
            ],
        );
        assert!(matches_restrictive_keyword_payload(
            "Rain MegaThunderstorm.mp3",
            &result.tags,
            &wire_request.restrictive_payload
        ));

        retain_matching_keyword_names(
            &mut result,
            &primary_keyword,
            &wire_request.restrictive_payload,
        );

        assert_eq!(
            result.names,
            ["Rain Thunderstorm.mp3", "Train_THUNDERSTORM.MP3"]
        );
    }

    #[test]
    fn plain_keyword_results_require_a_whole_stock_filename_token() {
        let mut result = KadSearchResult::from_tags(
            Ed2kHash::from_bytes([2; 16]),
            vec![
                Tag::filename("Rain.bin"),
                Tag::filename("(rAIN)-live.bin"),
                Tag::filename("Train.bin"),
                Tag::filename("Rain+wind.bin"),
            ],
        );

        retain_matching_keyword_names(&mut result, "rain", &[]);

        assert_eq!(result.names, ["Rain.bin", "(rAIN)-live.bin"]);
    }
}
