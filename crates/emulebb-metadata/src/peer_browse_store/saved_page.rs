//! A saved page reads one committed SQLite snapshot. The only retained
//! projection is one exact predicate and at most 100,000 four-byte ordinals.

use super::*;
use rusqlite::{Connection, ToSql};
use std::{fmt, sync::Mutex};

const MAX_KEY_BYTES: usize = 8192;
pub(super) const DENSITY: &str =
    "SELECT count(*), max(ordinal) FROM peer_browse_snapshot_files WHERE peer_id=?1";

#[derive(Default)]
pub(crate) struct SavedPageCache(Mutex<Option<Entry>>);

impl fmt::Debug for SavedPageCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SavedPageCache")
    }
}

#[derive(PartialEq, Eq)]
struct Revision {
    peer: i64,
    generation: i64,
    // data_version is relative to a single SQLite connection. Its address
    // is stable inside the store-owned Arc and is never dereferenced or logged.
    connection: usize,
    changes: u64,
    data_version: i64,
}

struct Entry {
    revision: Revision,
    text: Box<str>,
    directory: Option<Box<str>>,
    total: usize,
    layout: Layout,
}

enum Layout {
    Dense,
    Offset,
    Matches(Box<[u32]>),
}

struct Query<'a> {
    peer: i64,
    text: &'a str,
    directory: Option<&'a str>,
    offset: usize,
    limit: usize,
}

struct Page {
    total: usize,
    bounds: Option<(i64, i64)>,
}

impl SavedPageCache {
    fn exchange(&self, replacement: Option<Entry>) -> Option<Entry> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *guard, replacement)
    }

    fn page(&self, tx: &Connection, generation: Option<i64>, query: &Query<'_>) -> Result<Page> {
        // The store's single read connection serializes builders. Take the
        // entry out so the cache lock is never held across SQLite work.
        let previous = self.exchange(None);
        let key_bytes = query
            .text
            .len()
            .saturating_add(query.directory.map_or(0, str::len));
        let Some(generation) = generation.filter(|&n| n > 0 && key_bytes <= MAX_KEY_BYTES) else {
            let (total, layout) = query.count(tx)?;
            return query.window(total, &layout);
        };
        // The saved generation survives a pending or failed refresh. Also
        // fence rollback/replacement and row-ID reuse, even within one second.
        let revision = Revision {
            peer: query.peer,
            generation,
            connection: std::ptr::from_ref(tx).addr(),
            changes: tx.total_changes(),
            data_version: tx.pragma_query_value(None, "data_version", |row| row.get(0))?,
        };
        let entry = if let Some(mut entry) = previous.filter(|entry| {
            entry.revision == revision
                && entry.text.as_ref() == query.text
                && entry.directory.as_deref() == query.directory
        }) {
            // A first, changing filter pays only the count and requested
            // window. Build an ordinal list only on reuse of that exact cut.
            if matches!(entry.layout, Layout::Offset)
                && query.filtered()
                && query.limit != 0
                && query.offset < entry.total
                && entry.total <= SNAPSHOT_MAX_FILES
            {
                entry.layout = query.positions(tx, entry.total)?;
            }
            entry
        } else {
            let (total, layout) = query.count(tx)?;
            Entry {
                revision,
                total,
                layout,
                text: Box::from(query.text),
                directory: query.directory.map(Box::from),
            }
        };
        let page = query.window(entry.total, &entry.layout)?;
        drop(self.exchange(Some(entry)));
        Ok(page)
    }

    #[cfg(test)]
    pub(super) fn retained_bytes(&self) -> usize {
        let guard = self.0.lock().unwrap();
        guard.as_ref().map_or(0, |entry| {
            entry.text.len()
                + entry.directory.as_deref().map_or(0, str::len)
                + match &entry.layout {
                    Layout::Matches(rows) => std::mem::size_of_val(rows.as_ref()),
                    _ => 0,
                }
        })
    }
}

impl Query<'_> {
    fn filtered(&self) -> bool {
        self.directory.is_some() || !self.text.is_empty()
    }

    fn source(&self) -> String {
        let mut source = "FROM peer_browse_snapshot_files WHERE peer_id=?1".to_owned();
        if self.directory.is_some() {
            source.push_str(" AND directory=?3");
        }
        if !self.text.is_empty() {
            source.push_str(" AND instr(search_text,?2)>0");
        }
        source
    }

    fn inputs(&self) -> [&dyn ToSql; 3] {
        [&self.peer, &self.text, &self.directory]
    }

    fn count(&self, tx: &Connection) -> Result<(usize, Layout)> {
        if !self.filtered() {
            // The writer atomically enumerates non-negative unique ordinals.
            // Verify density before interpreting a page offset as an ordinal.
            let (count, last): (i64, Option<i64>) =
                tx.query_row(DENSITY, [self.peer], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let dense = last.is_none_or(|last| last == count - 1);
            return Ok((
                usize::try_from(count)?,
                if dense { Layout::Dense } else { Layout::Offset },
            ));
        }
        let mut stmt = tx.prepare(&format!("SELECT count(*) {}", self.source()))?;
        let n = stmt.parameter_count();
        let count: i64 = stmt.query_row(&self.inputs()[..n], |row| row.get(0))?;
        Ok((usize::try_from(count)?, Layout::Offset))
    }

    fn positions(&self, tx: &Connection, total: usize) -> Result<Layout> {
        let mut stmt = tx.prepare(&format!(
            "SELECT ordinal {} ORDER BY ordinal",
            self.source()
        ))?;
        let n = stmt.parameter_count();
        let mut positions = Vec::with_capacity(total);
        for row in stmt.query_map(&self.inputs()[..n], |row| row.get::<_, i64>(0))? {
            let Ok(ordinal) = u32::try_from(row?) else {
                return Ok(Layout::Offset);
            };
            ensure!(positions.len() < total, "saved page grew inside a snapshot");
            positions.push(ordinal);
        }
        ensure!(
            positions.len() == total,
            "saved page shrank inside a snapshot"
        );
        Ok(Layout::Matches(positions.into_boxed_slice()))
    }

    fn window(&self, total: usize, layout: &Layout) -> Result<Page> {
        let end = self.offset.saturating_add(self.limit).min(total);
        let bounds = if self.offset >= end {
            None
        } else {
            match layout {
                Layout::Dense => Some((i64::try_from(self.offset)?, i64::try_from(end - 1)?)),
                Layout::Offset => None,
                Layout::Matches(rows) => {
                    Some((i64::from(rows[self.offset]), i64::from(rows[end - 1])))
                }
            }
        };
        Ok(Page { total, bounds })
    }

    fn files(&self, tx: &Connection, page: &Page) -> Result<Vec<SavedPeerFile>> {
        if self.offset >= page.total || self.limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(self.limit.min(page.total - self.offset))?;
        let (window, start, end) = match page.bounds {
            Some((start, end)) => (
                " AND ordinal BETWEEN ?5 AND ?6 ORDER BY ordinal LIMIT ?4",
                start,
                end,
            ),
            None => (
                " ORDER BY ordinal LIMIT ?4 OFFSET ?5",
                i64::try_from(self.offset)?,
                0,
            ),
        };
        // Keep the predicate inside the ordinal range: adjacent matches may
        // be separated by arbitrary non-matching files. Join metadata only
        // after applying the page boundary, including for offset fallback.
        let mut stmt = tx.prepare(&format!(
            "SELECT f.directory, f.file_hash, f.display_name, f.size_bytes,
                    m.rating, m.artist, m.album, m.title, m.codec, m.length_seconds, m.bitrate_kbps
             FROM (SELECT peer_id, ordinal, directory, file_hash, display_name, size_bytes
                   {}{window}) AS f
             LEFT JOIN peer_browse_snapshot_metadata m
               ON m.peer_id=f.peer_id AND m.ordinal=f.ordinal
             ORDER BY f.ordinal",
            self.source()
        ))?;
        let args: [&dyn ToSql; 6] = [
            &self.peer,
            &self.text,
            &self.directory,
            &limit,
            &start,
            &end,
        ];
        let n = stmt.parameter_count();
        let files = stmt
            .query_map(&args[..n], |row| {
                Ok(SavedPeerFile {
                    directory: row.get(0)?,
                    file_hash: row.get(1)?,
                    display_name: row.get(2)?,
                    size_bytes: crate::sql_value::unsigned(row, 3)?,
                    metadata: PeerBrowseMetadata::from_row(row, 4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(files)
    }
}

impl MetadataStore {
    pub fn saved_peer_browse(
        &self,
        id: i64,
        filter: &str,
        directory: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Option<SavedPeerBrowse>> {
        let text = normalize_search_text(filter);
        let query = Query {
            peer: id,
            text: &text,
            directory,
            offset,
            limit,
        };
        // No TEMP projections are needed. Use the existing committed WAL
        // reader, with the same single-connection fallback as download reads.
        let mut conn = self.download_read_connection()?;
        let tx = conn.transaction()?;
        let Some((saved_at_s, generation)) = tx
            .query_row(
                "SELECT saved_at_s, attempt_generation FROM peer_browse_snapshots WHERE peer_id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        else {
            drop(self.saved_page_cache.exchange(None));
            return Ok(None);
        };
        let page = self.saved_page_cache.page(&tx, generation, &query)?;
        let files = query.files(&tx, &page)?;
        Ok(Some(SavedPeerBrowse {
            saved_at_s,
            total: page.total,
            files,
        }))
    }
}

#[cfg(test)]
mod tests;
