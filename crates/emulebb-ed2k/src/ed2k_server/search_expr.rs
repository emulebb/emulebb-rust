use anyhow::{Context, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
enum SearchExprNode {
    Term(String),
    And(Box<SearchExprNode>, Box<SearchExprNode>),
    Or(Box<SearchExprNode>, Box<SearchExprNode>),
    Not(Box<SearchExprNode>, Box<SearchExprNode>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SearchToken {
    Term(String),
    And,
    Or,
    Not,
    OpenParen,
    CloseParen,
}

// eD2k search metatag IDs (oracle opcodes.h) and comparison operators
// (ED2K_SEARCH_OP_*). The server filters on these when they are folded into the
// OP_SEARCHREQUEST expression tree, exactly as eMule's CSearchExprTarget emits.
const FT_FILESIZE: u8 = 0x02;
const FT_FILETYPE: u8 = 0x03;
const FT_FILEFORMAT: u8 = 0x04;
const FT_SOURCES: u8 = 0x15;
const FT_COMPLETE_SOURCES: u8 = 0x30;
const FT_MEDIA_ARTIST: u8 = 0xD0;
const FT_MEDIA_ALBUM: u8 = 0xD1;
const FT_MEDIA_TITLE: u8 = 0xD2;
const FT_MEDIA_LENGTH: u8 = 0xD3;
const FT_MEDIA_BITRATE: u8 = 0xD4;
const FT_MEDIA_CODEC: u8 = 0xD5;
const ED2K_SEARCH_OP_GREATER_EQUAL: u8 = 3;
const ED2K_SEARCH_OP_LESS_EQUAL: u8 = 4;

/// Maximum number of boolean AND/OR/NOT operators the parsed KEYWORD expression
/// may carry. eMule refuses an over-complex expression (`iOpAnd + iOpOr + iOpNot >
/// 10` -> IDS_SEARCH_TOOCOMPLEX, SearchResultsWnd.cpp:1134-1135) rather than
/// sending it, so a Lugdunum server never sees an oversized tree. The cap counts
/// only the user's typed keyword boolean operators; the metatag constraints are
/// appended afterwards and do NOT count (see the counting note below).
const MAX_SEARCH_OPERATORS: usize = 10;

/// Server-side search criteria folded into the eD2k query tree (eMule
/// `GetSearchPacket`). Mirrors the constraint set eMule sends so the server
/// filters results instead of the client post-filtering a keyword-only reply.
#[derive(Debug, Default, Clone)]
pub struct SearchCriteria {
    /// eD2k file type label (e.g. "Video"/"Audio"/"Pro"); internal "Arc"/"Iso"
    /// are mapped to "Pro" on the wire like the oracle.
    pub file_type: Option<String>,
    /// Full suffix for local filtering. Only eD2K server packets reduce a
    /// compound suffix to its final component.
    pub extension: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub min_availability: Option<u32>,
    pub min_complete_sources: Option<u32>,
    pub min_bitrate_kbps: Option<u32>,
    pub min_length_seconds: Option<u32>,
    pub codec: Option<String>,
    pub title: Option<String>,
    pub album: Option<String>,
    pub artist: Option<String>,
}

impl SearchCriteria {
    fn is_empty(&self) -> bool {
        self.file_type.is_none()
            && self.extension.is_none()
            && self.min_size.is_none()
            && self.max_size.is_none()
            && self.min_availability.is_none()
            && self.min_complete_sources.is_none()
            && self.min_bitrate_kbps.is_none()
            && self.min_length_seconds.is_none()
            && self.codec.is_none()
            && self.title.is_none()
            && self.album.is_none()
            && self.artist.is_none()
    }
}

/// Map the eMuleBB/eMule file-type label to the on-wire FT_FILETYPE string,
/// folding the internal "Arc"/"Iso" buckets to "Pro" exactly as the oracle
/// `GetSearchPacket` does (eDonkeyHybrid/filedonkey used "Pro" for both).
fn wire_file_type(file_type: &str) -> Option<String> {
    let trimmed = file_type.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(match trimmed {
        "Arc" | "Iso" => "Pro".to_string(),
        other => other.to_string(),
    })
}

pub(super) fn encode_search_request(term: &str) -> Result<Vec<u8>> {
    encode_search_request_with_criteria(term, &SearchCriteria::default(), false)
}

/// Encode the stock search-expression tree carried after a restrictive Kad
/// keyword request. Kad v2 understands the same boolean/metatag tree as an
/// ED2K server search, and always supports the 64-bit numeric leaf form.
///
/// The primary Kad keyword remains in the expression deliberately. It is
/// redundant for the selected keyword bucket, but makes the payload an exact,
/// self-contained predicate and lets the receiver and caller verify identical
/// semantics for quoted and boolean expressions.
pub fn encode_kad_search_expression(term: &str, criteria: &SearchCriteria) -> Result<Vec<u8>> {
    encode_request_tree(term, criteria, SearchTarget::Kad)
}

/// Pick one lookup term without changing the restrictive expression.
/// A pure conjunction uses stock longest-term rearrangement. A mixed
/// expression prefers a required bare word, then a required phrase's
/// first usable word. Fall back to the original first word.
pub fn select_kad_search_keyword(
    query: &str,
    initial: &str,
    usable: impl Fn(&str) -> bool,
) -> Result<String> {
    let Some(root) = parse_search_expression(query)? else {
        return Ok(initial.to_owned());
    };
    // WHY: an OR branch alone cannot cover the other alternative, and a
    // matching filename must exclude the right side of NOT. Defer only AND
    // siblings, bounded by the same operator budget as the wire expression.
    let mut pending = [&root; MAX_SEARCH_OPERATORS];
    let mut depth = 0;
    let mut node = &root;
    let mut mixed = false;
    let mut required = None;
    let mut phrase_word = None;
    let mut longest = initial;
    loop {
        match node {
            SearchExprNode::And(left, right) => {
                let slot = pending
                    .get_mut(depth)
                    .context("ED2K search expression too complex")?;
                *slot = right;
                depth += 1;
                node = left;
                continue;
            }
            SearchExprNode::Not(left, _) => {
                mixed = true;
                node = left;
                continue;
            }
            SearchExprNode::Or(_, _) => mixed = true,
            SearchExprNode::Term(word) => {
                // A phrase can match a substring or a dropped extension.
                // Use it only when no required bare word can route the query.
                // Keep the complete phrase in the restrictive expression.
                if let Some(phrase) = word
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                {
                    if required.is_none() && phrase_word.is_none() {
                        phrase_word = phrase
                            .split(|ch: char| {
                                emulebb_kad_proto::KAD_KEYWORD_SEPARATORS.contains(ch)
                            })
                            .find(|part| usable(part));
                    }
                } else if usable(word) {
                    required.get_or_insert(word.as_str());
                    if word.len() > longest.len() {
                        longest = word;
                    }
                }
            }
        }
        if depth == 0 {
            break;
        }
        depth -= 1;
        node = pending[depth];
    }
    let selected = if mixed {
        required.or(phrase_word).unwrap_or(initial)
    } else {
        longest
    };
    Ok(selected.to_owned())
}

/// Encode an OP_SEARCHREQUEST expression for `term` plus server-side metatag
/// constraints, as `AND(keyword, criteria...)`. Matches eMule's node encoding:
/// boolean = `00 <op>`; string = `01 <u16 len><bytes>`; string+metatag =
/// `02 <u16 len><bytes><u16 1><tagid>`; numeric+op = `03 <u32>|08 <u64> <op>
/// <u16 1><tagid>`. The keyword tree is built as before; the constraints are a
/// right-folded AND chain appended under a top-level AND.
pub(super) fn encode_search_request_with_criteria(
    term: &str,
    criteria: &SearchCriteria,
    supports_64bit: bool,
) -> Result<Vec<u8>> {
    encode_request_tree(term, criteria, SearchTarget::Server { supports_64bit })
}

enum SearchTarget {
    Server { supports_64bit: bool },
    Kad,
}

fn encode_request_tree(
    term: &str,
    criteria: &SearchCriteria,
    target: SearchTarget,
) -> Result<Vec<u8>> {
    let supports_64bit = match target {
        SearchTarget::Server { supports_64bit } => supports_64bit,
        SearchTarget::Kad => true,
    };
    let keyword_expression = parse_search_expression(term)?;
    let keyword = encode_keyword_payload(keyword_expression.as_ref())?;

    // Build the constraint node blobs in the oracle's emitted-leaf order. eMule
    // prepends each attribute with InsertAt(0, ...) (AddAndAttr,
    // SearchResultsWnd.cpp:1317-1329) in the call order extension, avail,
    // maxSize, minSize, fileType, complete (:1397-1413), which reverses to the
    // leaf order below. Our fold_and_chain then produces the identical
    // right-folded AND(c0, AND(c1, ... cn)) prefix tree the oracle emits.
    let mut constraints: Vec<Vec<u8>> = Vec::new();
    if let Some(artist) = criteria.artist.as_deref() {
        constraints.push(encode_string_meta_node(FT_MEDIA_ARTIST, artist)?);
    }
    if let Some(album) = criteria.album.as_deref() {
        constraints.push(encode_string_meta_node(FT_MEDIA_ALBUM, album)?);
    }
    if let Some(title) = criteria.title.as_deref() {
        constraints.push(encode_string_meta_node(FT_MEDIA_TITLE, title)?);
    }
    if let Some(codec) = criteria.codec.as_deref() {
        constraints.push(encode_string_meta_node(FT_MEDIA_CODEC, codec)?);
    }
    if let Some(length) = criteria.min_length_seconds {
        constraints.push(encode_numeric_meta_node(
            FT_MEDIA_LENGTH,
            ED2K_SEARCH_OP_GREATER_EQUAL,
            u64::from(length),
            supports_64bit,
        ));
    }
    if let Some(bitrate) = criteria.min_bitrate_kbps {
        constraints.push(encode_numeric_meta_node(
            FT_MEDIA_BITRATE,
            ED2K_SEARCH_OP_GREATER_EQUAL,
            u64::from(bitrate),
            supports_64bit,
        ));
    }
    if let Some(complete) = criteria.min_complete_sources {
        constraints.push(encode_numeric_meta_node(
            FT_COMPLETE_SOURCES,
            ED2K_SEARCH_OP_GREATER_EQUAL,
            u64::from(complete),
            supports_64bit,
        ));
    }
    if let Some(file_type) = criteria.file_type.as_deref().and_then(wire_file_type) {
        constraints.push(encode_string_meta_node(FT_FILETYPE, &file_type)?);
    }
    if let Some(min) = criteria.min_size {
        constraints.push(encode_numeric_meta_node(
            FT_FILESIZE,
            ED2K_SEARCH_OP_GREATER_EQUAL,
            min,
            supports_64bit,
        ));
    }
    if let Some(max) = criteria.max_size {
        constraints.push(encode_numeric_meta_node(
            FT_FILESIZE,
            ED2K_SEARCH_OP_LESS_EQUAL,
            max,
            supports_64bit,
        ));
    }
    if let Some(avail) = criteria.min_availability {
        constraints.push(encode_numeric_meta_node(
            FT_SOURCES,
            ED2K_SEARCH_OP_GREATER_EQUAL,
            u64::from(avail),
            supports_64bit,
        ));
    }
    if let Some(extension) = criteria.extension.as_deref() {
        let suffix = extension.trim().trim_start_matches('.');
        // eD2K servers compare only the text after the last dot. Keep the
        // complete suffix (including interior empty components) for the local
        // filter. A trailing dot leaves no server format to constrain.
        let format = match target {
            SearchTarget::Server { .. } => suffix.rsplit_once('.').map_or(suffix, |(_, last)| last),
            SearchTarget::Kad => suffix,
        };
        if !format.is_empty() {
            constraints.push(encode_string_meta_node(FT_FILEFORMAT, format)?);
        }
    }

    // eMule refuses an over-complex KEYWORD expression instead of sending it.
    // ParsedSearchExpression (SearchResultsWnd.cpp:1098-1135) tallies only the
    // boolean AND/OR/NOT operators of the parsed keyword expression (iOpAnd +
    // iOpOr + iOpNot) and errors IDS_SEARCH_TOOCOMPLEX above 10. That check runs
    // DURING PARSE, before CreateSearchExpressionTree appends the metatag
    // constraints (type/min/max/avail/complete/ext/...): the ":1119-1133"
    // comment enumerates the ~12 later attributes as an ADDITIONAL budget on top
    // of the 10, so the constraints do NOT count toward this refusal. We count
    // the pre-flatten keyword operator tree to match the oracle's basis (an
    // implicit AND between N adjacent keyword terms = N-1 operators) -- the
    // user's typed boolean complexity, independent of whether a flat AND-chain
    // is later folded into a single joined wire string.
    let keyword_operators = keyword_expression
        .as_ref()
        .map_or(0, count_search_operators);
    let constraints_present =
        !keyword.is_empty() && !criteria.is_empty() && !constraints.is_empty();
    if keyword_operators > MAX_SEARCH_OPERATORS {
        anyhow::bail!(
            "ED2K search expression too complex: {keyword_operators} keyword boolean operators exceed the {MAX_SEARCH_OPERATORS}-operator limit"
        );
    }

    if keyword.is_empty() {
        // No keyword (criteria-only search is not how eMule drives this); fall
        // back to the keyword payload alone (possibly empty) for safety.
        return Ok(keyword);
    }
    if !constraints_present {
        return Ok(keyword);
    }

    // AND(keyword, <right-folded AND chain of constraints>).
    let mut payload = vec![0u8, 0x00];
    payload.extend_from_slice(&keyword);
    payload.extend_from_slice(&fold_and_chain(&constraints));
    Ok(payload)
}

/// Count the boolean AND/OR/NOT operator nodes in a parsed search expression,
/// matching eMule's `ParsedSearchExpression` tally (SearchResultsWnd.cpp:1098-1115).
fn count_search_operators(expression: &SearchExprNode) -> usize {
    match expression {
        SearchExprNode::Term(_) => 0,
        SearchExprNode::And(left, right)
        | SearchExprNode::Or(left, right)
        | SearchExprNode::Not(left, right) => {
            1 + count_search_operators(left) + count_search_operators(right)
        }
    }
}

/// Encode just the keyword expression bytes (no constraints).
fn encode_keyword_payload(expression: Option<&SearchExprNode>) -> Result<Vec<u8>> {
    let Some(expression) = expression else {
        return Ok(Vec::new());
    };
    let mut payload = Vec::new();
    if let Some(joined_terms) = flatten_and_terms(expression) {
        encode_search_string_param(&mut payload, &joined_terms.join(" "))?;
    } else {
        encode_search_expression(&mut payload, expression)?;
    }
    Ok(payload)
}

/// Right-fold constraint blobs into a prefix AND chain: `AND(c0, AND(c1, ...cn))`.
fn fold_and_chain(constraints: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for blob in &constraints[..constraints.len().saturating_sub(1)] {
        out.push(0u8);
        out.push(0x00);
        out.extend_from_slice(blob);
    }
    if let Some(last) = constraints.last() {
        out.extend_from_slice(last);
    }
    out
}

/// `02 <u16 len><utf8 bytes> <u16 1><tagid>` — string parameter with a 1-byte
/// metatag id (oracle `WriteMetaDataSearchParam(uMetaTagID, str)`).
fn encode_string_meta_node(meta_tag_id: u8, value: &str) -> Result<Vec<u8>> {
    let bytes = value.as_bytes();
    let len = u16::try_from(bytes.len()).context("ED2K search metatag string too long")?;
    let mut node = Vec::with_capacity(6 + bytes.len());
    node.push(2);
    node.extend_from_slice(&len.to_le_bytes());
    node.extend_from_slice(bytes);
    node.extend_from_slice(&1u16.to_le_bytes());
    node.push(meta_tag_id);
    Ok(node)
}

/// `03 <u32>|08 <u64> <op> <u16 1><tagid>` — numeric parameter with comparison
/// operator and a 1-byte metatag id (oracle `WriteMetaDataSearchParam(id, op,
/// value)`). Emit a 64-bit leaf only when needed and supported. Legacy TCP keeps
/// its saturated encoding. Global UDP uses it only for a wide maximum after
/// checking that the minimum fits the destination's numeric width.
fn encode_numeric_meta_node(
    meta_tag_id: u8,
    operator: u8,
    value: u64,
    supports_64bit: bool,
) -> Vec<u8> {
    let mut node = Vec::with_capacity(9);
    if value > u64::from(u32::MAX) && supports_64bit {
        node.push(8);
        node.extend_from_slice(&value.to_le_bytes());
    } else {
        node.push(3);
        node.extend_from_slice(&u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes());
    }
    node.push(operator);
    node.extend_from_slice(&1u16.to_le_bytes());
    node.push(meta_tag_id);
    node
}

fn encode_search_string_param(payload: &mut Vec<u8>, value: &str) -> Result<()> {
    let value_bytes = value.as_bytes();
    let value_len = u16::try_from(value_bytes.len()).context("ED2K search term is too long")?;
    payload.push(1);
    payload.extend_from_slice(&value_len.to_le_bytes());
    payload.extend_from_slice(value_bytes);
    Ok(())
}

fn encode_search_expression(payload: &mut Vec<u8>, expression: &SearchExprNode) -> Result<()> {
    match expression {
        SearchExprNode::Term(value) => encode_search_string_param(payload, value),
        SearchExprNode::And(left, right) => {
            payload.push(0);
            payload.push(0x00);
            encode_search_expression(payload, left)?;
            encode_search_expression(payload, right)
        }
        SearchExprNode::Or(left, right) => {
            payload.push(0);
            payload.push(0x01);
            encode_search_expression(payload, left)?;
            encode_search_expression(payload, right)
        }
        SearchExprNode::Not(left, right) => {
            payload.push(0);
            payload.push(0x02);
            encode_search_expression(payload, left)?;
            encode_search_expression(payload, right)
        }
    }
}

fn flatten_and_terms(expression: &SearchExprNode) -> Option<Vec<String>> {
    let mut terms = Vec::new();
    if collect_flat_and_terms(expression, &mut terms) {
        Some(terms)
    } else {
        None
    }
}

fn collect_flat_and_terms(expression: &SearchExprNode, terms: &mut Vec<String>) -> bool {
    match expression {
        SearchExprNode::Term(value) => {
            terms.push(value.clone());
            true
        }
        SearchExprNode::And(left, right) => {
            collect_flat_and_terms(left, terms) && collect_flat_and_terms(right, terms)
        }
        SearchExprNode::Or(_, _) | SearchExprNode::Not(_, _) => false,
    }
}

fn parse_search_expression(input: &str) -> Result<Option<SearchExprNode>> {
    let tokens = tokenize_search_expression(input)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut parser = SearchExpressionParser::new(tokens);
    let expression = parser.parse_expression(1)?;
    if parser.peek().is_some() {
        anyhow::bail!("unexpected trailing ED2K search tokens");
    }
    Ok(Some(expression))
}

#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_parse_search_expression(input: &str) {
    let _ = parse_search_expression(input);
}

fn tokenize_search_expression(input: &str) -> Result<Vec<SearchToken>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.peek().copied() {
        match ch {
            c if c.is_whitespace() => {
                chars.next();
            }
            '(' => {
                chars.next();
                tokens.push(SearchToken::OpenParen);
            }
            ')' => {
                chars.next();
                tokens.push(SearchToken::CloseParen);
            }
            '"' => {
                chars.next();
                let mut phrase = String::new();
                let mut closed = false;
                for next in chars.by_ref() {
                    if next == '"' {
                        closed = true;
                        break;
                    }
                    phrase.push(next);
                }
                if !closed {
                    anyhow::bail!("unterminated quoted ED2K search phrase");
                }
                let phrase = phrase.trim();
                if !phrase.is_empty() {
                    // Both server and Kad receivers use the quotes to distinguish
                    // a phrase from independent words after AND flattening.
                    tokens.push(SearchToken::Term(format!("\"{phrase}\"")));
                }
            }
            _ => {
                let mut word = String::new();
                while let Some(next) = chars.peek().copied() {
                    if next.is_whitespace() || matches!(next, '(' | ')' | '"') {
                        break;
                    }
                    word.push(next);
                    chars.next();
                }
                if word.is_empty() {
                    continue;
                }
                let uppercase = word.to_ascii_uppercase();
                match uppercase.as_str() {
                    "AND" => tokens.push(SearchToken::And),
                    "OR" => tokens.push(SearchToken::Or),
                    "NOT" => tokens.push(SearchToken::Not),
                    _ => tokens.push(SearchToken::Term(word)),
                }
            }
        }
    }
    Ok(tokens)
}

struct SearchExpressionParser {
    tokens: Vec<SearchToken>,
    position: usize,
}

impl SearchExpressionParser {
    fn new(tokens: Vec<SearchToken>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn peek(&self) -> Option<&SearchToken> {
        self.tokens.get(self.position)
    }

    fn next(&mut self) -> Option<SearchToken> {
        let token = self.tokens.get(self.position).cloned()?;
        self.position += 1;
        Some(token)
    }

    fn parse_expression(&mut self, min_precedence: u8) -> Result<SearchExprNode> {
        let mut lhs = self.parse_primary()?;
        while let Some((operator, precedence, implicit)) = self.peek_binary_operator() {
            if precedence < min_precedence {
                break;
            }
            if !implicit {
                let _ = self.next();
            }
            let rhs = self.parse_expression(precedence + 1)?;
            lhs = match operator {
                SearchBinaryOperator::And => SearchExprNode::And(Box::new(lhs), Box::new(rhs)),
                SearchBinaryOperator::Or => SearchExprNode::Or(Box::new(lhs), Box::new(rhs)),
                SearchBinaryOperator::Not => SearchExprNode::Not(Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<SearchExprNode> {
        match self.next() {
            Some(SearchToken::Term(value)) => Ok(SearchExprNode::Term(value)),
            Some(SearchToken::OpenParen) => {
                let expression = self.parse_expression(1)?;
                match self.next() {
                    Some(SearchToken::CloseParen) => Ok(expression),
                    _ => anyhow::bail!("missing closing parenthesis in ED2K search expression"),
                }
            }
            Some(
                SearchToken::And | SearchToken::Or | SearchToken::Not | SearchToken::CloseParen,
            )
            | None => anyhow::bail!("invalid ED2K search expression"),
        }
    }

    fn peek_binary_operator(&self) -> Option<(SearchBinaryOperator, u8, bool)> {
        match self.peek() {
            Some(SearchToken::And) => Some((SearchBinaryOperator::And, 1, false)),
            Some(SearchToken::Or) => Some((SearchBinaryOperator::Or, 2, false)),
            Some(SearchToken::Not) => Some((SearchBinaryOperator::Not, 3, false)),
            Some(SearchToken::Term(_) | SearchToken::OpenParen) => {
                Some((SearchBinaryOperator::And, 1, true))
            }
            Some(SearchToken::CloseParen) | None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchBinaryOperator {
    And,
    Or,
    Not,
}

#[cfg(test)]
mod extension_tests;

#[cfg(test)]
mod criteria_tests {
    use super::*;

    fn flat_and_search_terms(term: &str) -> Result<Option<Vec<String>>> {
        let expression = parse_search_expression(term)?;
        Ok(expression.as_ref().and_then(flatten_and_terms))
    }

    #[test]
    fn kad_term_selection_respects_the_deferred_operand_limit() {
        let limit = ["alpha"; MAX_SEARCH_OPERATORS + 1].join(" ");
        let choose = |query: &str| select_kad_search_keyword(query, "alpha", |_| true);
        assert_eq!(choose(&limit).unwrap(), "alpha");
        assert!(choose(&format!("{limit} beta")).is_err());
    }

    fn kw(term: &str) -> Vec<u8> {
        // string param: 01 <u16 len> <bytes>
        let mut v = vec![1u8];
        v.extend_from_slice(&(term.len() as u16).to_le_bytes());
        v.extend_from_slice(term.as_bytes());
        v
    }

    #[test]
    fn empty_criteria_is_keyword_only() {
        let only_kw = encode_search_request("linux").unwrap();
        let via_criteria =
            encode_search_request_with_criteria("linux", &SearchCriteria::default(), false)
                .unwrap();
        assert_eq!(only_kw, kw("linux"));
        assert_eq!(via_criteria, only_kw);
    }

    #[test]
    fn server_keeps_short_and_common_words_in_one_string_node() {
        for query in ["sample 2", "sample AND 2"] {
            assert_eq!(encode_search_request(query).unwrap(), kw("sample 2"));
        }
        let query = "map of the valley";
        assert_eq!(encode_search_request(query).unwrap(), kw(query));
    }

    #[test]
    fn server_phrases_survive_flattening_and_mixed_boolean_trees() {
        let criteria = SearchCriteria::default();
        for supports_64bit in [false, true] {
            let encode = |query| {
                encode_search_request_with_criteria(query, &criteria, supports_64bit).unwrap()
            };
            assert_eq!(encode("Alpha Beta"), b"\x01\x0a\x00Alpha Beta");
            assert_eq!(encode("\"Alpha Beta\""), b"\x01\x0c\x00\"Alpha Beta\"");
            assert_eq!(
                encode("Delta \"Alpha Beta\""),
                b"\x01\x12\x00Delta \"Alpha Beta\""
            );
            assert_eq!(
                encode("Delta AND (\"Alpha OR Beta\" OR Gamma)"),
                b"\x00\x00\x01\x05\x00Delta\x00\x01\x01\x0f\x00\"Alpha OR Beta\"\x01\x05\x00Gamma"
            );
        }
    }

    #[test]
    fn server_phrase_quotes_apply_only_to_keywords() {
        let criteria = SearchCriteria {
            title: Some("Alpha Beta".to_string()),
            ..SearchCriteria::default()
        };
        assert_eq!(
            encode_search_request_with_criteria("\"Alpha Beta\"", &criteria, false).unwrap(),
            b"\x00\x00\x01\x0c\x00\"Alpha Beta\"\x02\x0a\x00Alpha Beta\x01\x00\xd2"
        );
    }

    #[test]
    fn server_phrases_count_as_one_term_and_include_quotes_in_the_byte_limit() {
        assert!(encode_search_request("\"Alpha Beta").is_err());
        assert_eq!(encode_search_request("Alpha \" \"").unwrap(), kw("Alpha"));
        let at_limit = ["\"Alpha OR Beta\""; MAX_SEARCH_OPERATORS + 1].join(" ");
        assert!(encode_search_request(&at_limit).is_ok());
        assert!(encode_search_request(&format!("{at_limit} Gamma")).is_err());

        let oversized = "a".repeat(usize::from(u16::MAX) - 1);
        assert!(encode_search_request(&format!("\"{oversized}\"")).is_err());
    }

    #[test]
    fn kad_quoted_phrases_survive_boolean_operators() {
        let criteria = SearchCriteria::default();
        let encode = |query| encode_kad_search_expression(query, &criteria).unwrap();
        assert_eq!(encode("\"red pine\""), b"\x01\x0a\x00\"red pine\"");
        assert_eq!(encode("red pine"), b"\x01\x08\x00red pine");
        assert_eq!(encode("song \"\""), kw("song"));
        assert_eq!(
            encode("\"red pine\" NOT trailer"),
            b"\x00\x02\x01\x0a\x00\"red pine\"\x01\x07\x00trailer"
        );
    }

    #[test]
    fn kad_lookup_terms_and_restrictive_payload_preserve_phrase_boundaries() {
        let query = "\"Alpha OR Beta\" Gamma";
        assert_eq!(
            flat_and_search_terms(query).unwrap(),
            Some(vec!["\"Alpha OR Beta\"".to_string(), "Gamma".to_string()])
        );
        assert_eq!(
            encode_kad_search_expression(query, &SearchCriteria::default()).unwrap(),
            kw("\"Alpha OR Beta\" Gamma")
        );
        assert!(flat_and_search_terms("\"Alpha Beta").is_err());
        assert!(encode_kad_search_expression("\"Alpha Beta", &SearchCriteria::default()).is_err());
    }

    #[test]
    fn kad_expression_is_self_contained_and_uses_64bit_numeric_leaves() {
        let criteria = SearchCriteria {
            min_size: Some(u64::from(u32::MAX) + 1),
            ..SearchCriteria::default()
        };
        let encoded = encode_kad_search_expression("linux iso", &criteria).unwrap();

        assert_eq!(&encoded[..2], &[0, 0]);
        assert!(encoded.contains(&8), "Kad must use the uint64 leaf form");
        assert_eq!(
            encoded,
            encode_search_request_with_criteria("linux iso", &criteria, true).unwrap()
        );
    }

    #[test]
    fn kad_keyword_rearrangement_terms_require_a_pure_and_tree() {
        assert_eq!(
            flat_and_search_terms("the (oxymoron accelerator)").unwrap(),
            Some(vec![
                "the".to_string(),
                "oxymoron".to_string(),
                "accelerator".to_string(),
            ])
        );
        assert_eq!(
            flat_and_search_terms("short OR exceptionallylong").unwrap(),
            None
        );
        assert_eq!(
            flat_and_search_terms("short NOT exceptionallylong").unwrap(),
            None
        );
    }

    #[test]
    fn keyword_and_type_matches_oracle_node_layout() {
        let criteria = SearchCriteria {
            file_type: Some("Video".to_string()),
            ..SearchCriteria::default()
        };
        let got = encode_search_request_with_criteria("linux", &criteria, false).unwrap();
        // AND(00 00) + keyword + string-meta(02 <len> "Video" <01 00> <FT_FILETYPE=03>)
        let mut want = vec![0u8, 0x00];
        want.extend_from_slice(&kw("linux"));
        want.extend_from_slice(&[2, 5, 0]);
        want.extend_from_slice(b"Video");
        want.extend_from_slice(&[1, 0, FT_FILETYPE]);
        assert_eq!(got, want);
    }

    #[test]
    fn keyword_and_min_max_size_fold_as_and_chain() {
        let criteria = SearchCriteria {
            min_size: Some(1000),
            max_size: Some(2000),
            ..SearchCriteria::default()
        };
        let got = encode_search_request_with_criteria("iso", &criteria, false).unwrap();
        // AND(keyword, AND(minsize, maxsize))
        let mut want = vec![0u8, 0x00];
        want.extend_from_slice(&kw("iso"));
        want.extend_from_slice(&[0, 0x00]); // inner AND
        // minsize numeric: 03 <u32 1000> <op GE=3> <01 00> <FT_FILESIZE=02>
        want.push(3);
        want.extend_from_slice(&1000u32.to_le_bytes());
        want.extend_from_slice(&[ED2K_SEARCH_OP_GREATER_EQUAL, 1, 0, FT_FILESIZE]);
        // maxsize numeric: 03 <u32 2000> <op LE=4> <01 00> <FT_FILESIZE=02>
        want.push(3);
        want.extend_from_slice(&2000u32.to_le_bytes());
        want.extend_from_slice(&[ED2K_SEARCH_OP_LESS_EQUAL, 1, 0, FT_FILESIZE]);
        assert_eq!(got, want);
    }

    #[test]
    fn multi_constraint_fold_uses_oracle_reversed_leaf_order() {
        // Both complete-sources and file-type set. eMule's AddAndAttr prepends
        // attributes, so file-type (added after complete) ends up AFTER complete
        // in the emitted leaf order: AND(keyword, AND(complete, fileType)).
        let criteria = SearchCriteria {
            file_type: Some("Video".to_string()),
            min_complete_sources: Some(5),
            ..SearchCriteria::default()
        };
        let got = encode_search_request_with_criteria("iso", &criteria, false).unwrap();

        let mut want = vec![0u8, 0x00];
        want.extend_from_slice(&kw("iso"));
        want.extend_from_slice(&[0, 0x00]); // inner AND joining the two constraints
        // complete-sources numeric FIRST: 03 <u32 5> <GE=3> <01 00> <FT_COMPLETE_SOURCES=0x30>
        want.push(3);
        want.extend_from_slice(&5u32.to_le_bytes());
        want.extend_from_slice(&[ED2K_SEARCH_OP_GREATER_EQUAL, 1, 0, FT_COMPLETE_SOURCES]);
        // file-type string SECOND: 02 <len> "Video" <01 00> <FT_FILETYPE=0x03>
        want.extend_from_slice(&[2, 5, 0]);
        want.extend_from_slice(b"Video");
        want.extend_from_slice(&[1, 0, FT_FILETYPE]);
        assert_eq!(got, want);
    }

    #[test]
    fn media_constraints_match_stock_leaf_order_and_tag_ids() {
        let criteria = SearchCriteria {
            artist: Some("Artist".to_string()),
            album: Some("Album".to_string()),
            title: Some("Title".to_string()),
            codec: Some("Codec".to_string()),
            min_length_seconds: Some(90),
            min_bitrate_kbps: Some(192),
            ..SearchCriteria::default()
        };
        let got = encode_search_request_with_criteria("sample", &criteria, false).unwrap();

        let mut want = vec![0u8, 0x00];
        want.extend_from_slice(&kw("sample"));
        let leaves = [
            encode_string_meta_node(FT_MEDIA_ARTIST, "Artist").unwrap(),
            encode_string_meta_node(FT_MEDIA_ALBUM, "Album").unwrap(),
            encode_string_meta_node(FT_MEDIA_TITLE, "Title").unwrap(),
            encode_string_meta_node(FT_MEDIA_CODEC, "Codec").unwrap(),
            encode_numeric_meta_node(FT_MEDIA_LENGTH, ED2K_SEARCH_OP_GREATER_EQUAL, 90, false),
            encode_numeric_meta_node(FT_MEDIA_BITRATE, ED2K_SEARCH_OP_GREATER_EQUAL, 192, false),
        ];
        want.extend_from_slice(&fold_and_chain(&leaves));
        assert_eq!(got, want);
    }

    #[test]
    fn over_complex_expression_is_refused() {
        // eMule errors IDS_SEARCH_TOOCOMPLEX above 10 boolean operators
        // (SearchResultsWnd.cpp:1134). 12 OR-terms => 11 OR operators > 10.
        let too_complex = (0..12)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" OR ");
        assert!(encode_search_request(&too_complex).is_err());

        // 11 OR-terms => 10 operators == the limit, still accepted.
        let at_limit = (0..11)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" OR ");
        assert!(encode_search_request(&at_limit).is_ok());

        // Implicit-AND keyword terms count too: 12 words => 11 implicit ANDs > 10.
        let too_many_words = (0..12)
            .map(|i| format!("w{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(encode_search_request(&too_many_words).is_err());
    }

    #[test]
    fn metatag_constraints_do_not_count_toward_complexity_cap() {
        // Regression for RUST-PAR-019: round-18 counted constraints toward the
        // 10-operator cap, but the oracle checks iOpAnd+iOpOr+iOpNot DURING PARSE
        // before the metatag constraints are appended (SearchResultsWnd.cpp
        // :1098-1135). An 8-word keyword (7 implicit-AND operators) plus 4
        // constraints must ENCODE, not error: 7 <= 10 keyword operators.
        let eight_words = (0..8)
            .map(|i| format!("w{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let criteria = SearchCriteria {
            file_type: Some("Video".to_string()),
            min_size: Some(1000),
            max_size: Some(2_000_000),
            min_availability: Some(5),
            ..SearchCriteria::default()
        };
        let encoded = encode_search_request_with_criteria(&eight_words, &criteria, false)
            .expect("8 keyword operators + 4 constraints must encode (constraints do not count)");
        assert!(!encoded.is_empty());

        // Even at the keyword cap (11 words => 10 implicit ANDs) with a full set
        // of constraints the query still encodes: constraints are excluded.
        let eleven_words = (0..11)
            .map(|i| format!("k{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let full = SearchCriteria {
            file_type: Some("Pro".to_string()),
            extension: Some("iso".to_string()),
            min_size: Some(1),
            max_size: Some(9_000_000),
            min_availability: Some(2),
            min_complete_sources: Some(1),
            ..SearchCriteria::default()
        };
        assert!(encode_search_request_with_criteria(&eleven_words, &full, false).is_ok());

        // But a genuinely over-complex KEYWORD expression still refuses even with
        // no constraints (12 words => 11 implicit ANDs > 10).
        let twelve_words = (0..12)
            .map(|i| format!("k{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(encode_search_request_with_criteria(&twelve_words, &full, false).is_err());
    }

    #[test]
    fn internal_archive_iso_types_map_to_pro() {
        assert_eq!(wire_file_type("Arc").as_deref(), Some("Pro"));
        assert_eq!(wire_file_type("Iso").as_deref(), Some("Pro"));
        assert_eq!(wire_file_type("Video").as_deref(), Some("Video"));
        assert_eq!(wire_file_type("").as_deref(), None);
    }

    #[test]
    fn large_size_uses_64bit_numeric_form_only_for_capable_server() {
        let big = u64::from(u32::MAX) + 1;
        let node = encode_numeric_meta_node(FT_FILESIZE, ED2K_SEARCH_OP_GREATER_EQUAL, big, true);
        assert_eq!(
            node[0], 8,
            "capable servers must receive the 64-bit (0x08) numeric form"
        );

        let downgraded =
            encode_numeric_meta_node(FT_FILESIZE, ED2K_SEARCH_OP_GREATER_EQUAL, big, false);
        assert_eq!(downgraded[0], 3);
        assert_eq!(&downgraded[1..5], &u32::MAX.to_le_bytes());
    }

    #[test]
    fn uint32_boundary_remains_32bit_for_every_server() {
        for supports_64bit in [false, true] {
            let node = encode_numeric_meta_node(
                FT_FILESIZE,
                ED2K_SEARCH_OP_LESS_EQUAL,
                u64::from(u32::MAX),
                supports_64bit,
            );
            assert_eq!(node[0], 3);
            assert_eq!(&node[1..5], &u32::MAX.to_le_bytes());
        }
    }
}
