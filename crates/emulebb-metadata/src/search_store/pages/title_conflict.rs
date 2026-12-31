//! Advisory evidence for one session and claim. No admission, rank or ban
//! decision depends on this module. Never hydrate a search to score one page.
use crate::{MetadataSearchResultHeader, MetadataTitleConflict};
use anyhow::Result;
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddrV4;

const SAMPLE: usize = 32;
type Network = [u8; 3];
type Title = BTreeSet<String>;

// An ordinary result has no corroboration. Read at most six covering
// membership keys before fetching any names. Limit the joined rows too,
// including oversized or unusable evidence in the budget.
const SAMPLE_SQL: &str = "
    SELECT CASE WHEN length(CAST(o.name AS BLOB)) <= 384 THEN o.name END,
           CASE WHEN length(CAST(o.reporter_endpoint AS BLOB)) <= 32 THEN o.reporter_endpoint END,
           o.source_client_id, o.source_client_port
    FROM search_result_observations m
    CROSS JOIN content_claim_observations o ON o.id=m.observation_id AND o.claim_id=m.claim_id
    WHERE m.session_id=?1 AND m.claim_id=?2
      AND EXISTS (SELECT 1 FROM search_result_observations
                  WHERE session_id=?1 AND claim_id=?2 LIMIT 1 OFFSET 5)
    ORDER BY m.observation_id DESC LIMIT ?3";

pub(super) fn attach(
    conn: &Connection,
    session: i64,
    results: &mut [MetadataSearchResultHeader],
) -> Result<()> {
    let mut statement = conn.prepare_cached(SAMPLE_SQL)?;
    for result in results {
        let mut sample = Sample::default();
        let mut rows = statement.query(params![
            session,
            result.claim_id,
            i64::try_from(SAMPLE + 1)?
        ])?;
        while let Some(row) = rows.next()? {
            if sample.reviewed == SAMPLE {
                sample.truncated = true;
                break;
            }
            sample.reviewed += 1;
            let name = row.get_ref(0)?.as_str_or_null()?;
            let reporter = row.get_ref(1)?.as_str_or_null()?;
            if let (Some(name), Some(reporter)) = (name, reporter)
                && let Ok(endpoint) = reporter.parse::<SocketAddrV4>()
            {
                sample.observe(name, endpoint, row.get(2)?, row.get(3)?);
            }
        }
        result.title_conflict = sample.warning();
    }
    Ok(())
}

fn signature(name: &str) -> Option<Title> {
    let stem = name.rsplit_once('.').map_or(name, |(left, _)| left);
    let words: Title = stem
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| word.chars().count() >= 4 && word.chars().all(char::is_alphabetic))
        .map(str::to_lowercase)
        .filter(|word| {
            !matches!(
                word.as_str(),
                "archive"
                    | "compressed"
                    | "document"
                    | "download"
                    | "episode"
                    | "file"
                    | "final"
                    | "full"
                    | "image"
                    | "movie"
                    | "music"
                    | "pack"
                    | "part"
                    | "release"
                    | "sample"
                    | "scan"
                    | "season"
                    | "setup"
                    | "test"
                    | "unknown"
                    | "untitled"
                    | "version"
                    | "video"
                    | "bluray"
                    | "dvdrip"
                    | "english"
                    | "french"
                    | "german"
                    | "italian"
                    | "multi"
                    | "spanish"
            )
        })
        .collect();
    (words.len() >= 2 && words.iter().map(|word| word.chars().count()).sum::<usize>() >= 12)
        .then_some(words)
}

#[derive(Default)]
struct Sample {
    // A network reporting two different signatures cannot corroborate
    // either of them. Changing port or transport creates no new vote.
    networks: BTreeMap<Network, Option<Title>>,
    sources: BTreeSet<u32>,
    reviewed: usize,
    truncated: bool,
}

impl Sample {
    fn observe(
        &mut self,
        name: &str,
        reporter: SocketAddrV4,
        source: Option<u32>,
        port: Option<u16>,
    ) {
        let Some(words) = signature(name) else { return };
        if reporter.port() == 0
            || reporter.ip().is_unspecified()
            || reporter.ip().is_multicast()
            || reporter.ip().is_broadcast()
            || reporter.ip().is_loopback()
        {
            return;
        }
        // Reporting endpoints and advertised sources have distinct roles.
        // Only high IDs have meaning across reporting servers.
        if let (Some(id @ 0x0100_0000..), Some(1..)) = (source, port) {
            self.sources.insert(id);
        }
        let [a, b, c, _] = reporter.ip().octets();
        self.networks
            .entry([a, b, c])
            .and_modify(|old| {
                if old.as_ref() != Some(&words) {
                    *old = None;
                }
            })
            .or_insert(Some(words));
    }

    fn warning(self) -> Option<MetadataTitleConflict> {
        if self.networks.len() < 6 || self.sources.len() == 1 {
            return None;
        }
        let mut groups = BTreeMap::<Title, usize>::new();
        for title in self.networks.into_values().flatten() {
            *groups.entry(title).or_default() += 1;
        }
        // Conservative deterministic subset. A shared distinctive word
        // can mean two legitimate variants of the same title.
        let mut used = Title::new();
        let mut titles = 0;
        let mut networks = 0;
        for (title, reports) in groups {
            if reports >= 2 && title.is_disjoint(&used) {
                used.extend(title);
                titles += 1;
                networks += reports;
            }
        }
        (titles >= 3).then_some(MetadataTitleConflict {
            titles,
            reporting_networks: networks,
            observations_reviewed: self.reviewed,
            truncated: self.truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search_store::tests::{event, fields, name_vote, sample_search};
    use crate::{MetadataObservationOrigin, MetadataSearchProjection, MetadataStore};

    const NAMES: [&str; 3] = [
        "Mountain Observatory.zip",
        "Coastal Wildlife.zip",
        "Orchard Handbook.zip",
    ];

    fn reports(names: [&str; 3], source: Option<u32>, one_address: bool) -> Sample {
        let mut sample = Sample::default();
        for (index, name) in names.into_iter().cycle().take(6).enumerate() {
            let network = if one_address { 1 } else { index + 1 };
            let endpoint = format!("198.51.{network}.1:{}", 4000 + index)
                .parse()
                .unwrap();
            sample.observe(name, endpoint, source, Some(4662));
            sample.reviewed += 1;
        }
        sample
    }

    #[test]
    fn conflicting_titles_require_disjoint_corroboration_and_discount_a_single_seeder() {
        let warning = reports(NAMES, None, false).warning().unwrap();
        assert_eq!((warning.titles, warning.reporting_networks), (3, 6));
        assert!(reports(NAMES, None, true).warning().is_none());
        assert!(reports(NAMES, Some(0x1122_3344), false).warning().is_none());
        for names in [
            ["sample video.zip", "unknown setup.bin", "full archive.iso"],
            [
                "Orchard Handbook ENG.zip",
                "Orchard handbook German.zip",
                "Orchard handbook extended.zip",
            ],
            [
                "Guide montagne.zip",
                "Mountain guide.zip",
                "Orchard Handbook.zip",
            ],
        ] {
            assert!(reports(names, None, false).warning().is_none());
        }
        let mut sample = reports(NAMES, None, false);
        sample.observe(NAMES[1], "198.51.1.9:4672".parse().unwrap(), None, None);
        assert!(sample.warning().is_none());
    }

    #[test]
    fn conflicting_titles_use_bounded_session_membership_across_transports() {
        let store = MetadataStore::in_memory().unwrap();
        let session = store.create_search(&sample_search()).unwrap();
        let other = store.create_search(&sample_search()).unwrap();
        let insert = |session_id, i, name: &str| {
            let mut evidence = event(Some(42), name);
            evidence.reporter_endpoint = Some(format!("198.51.{i}.1:4672").parse().unwrap());
            if i % 2 == 0 {
                evidence.origin = MetadataObservationOrigin::Server;
            }
            let mut vote = name_vote(name);
            vote.origin = evidence.origin;
            vote.reporter_endpoint = evidence.reporter_endpoint;
            store
                .ingest_search_observations(
                    &[evidence],
                    &MetadataSearchProjection {
                        session_id,
                        fields: vec![fields()],
                        name_votes: vec![vote],
                    },
                )
                .unwrap()
                .unwrap()
                .claim_id
        };
        let id = insert(other, 1, NAMES[0]);
        let read = |session| {
            store
                .search_result_header(session, id)
                .unwrap()
                .unwrap()
                .title_conflict
        };
        for i in 1..=6 {
            assert_eq!(insert(session, i, NAMES[(i - 1) % 3]), id);
        }
        assert!(read(other).is_none());
        assert_eq!(read(session).unwrap().observations_reviewed, 6);
        for _ in 0..20 {
            insert(session, 2, NAMES[1]);
        }
        assert_eq!(read(session).unwrap().reporting_networks, 6);
        insert(session, 2, NAMES[0]);
        assert!(read(session).is_none());
        for i in 7..=50 {
            insert(session, i, NAMES[(i - 1) % 3]);
        }
        let warning = read(session).unwrap();
        assert_eq!(warning.observations_reviewed, SAMPLE);
        assert!(warning.truncated);
        assert!(read(other).is_none());

        let conn = store.connection().unwrap();
        let mut plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {SAMPLE_SQL}"))
            .unwrap();
        let plan = plan
            .query_map(params![session, id, 33], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" ");
        assert!(plan.contains("SEARCH m USING PRIMARY KEY"), "{plan}");
        assert!(
            !plan.contains("SCAN ") && !plan.contains("TEMP B-TREE"),
            "{plan}"
        );
    }
}
