//! UTC daily files owned by the regular daemon log writer.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use time::{Date, OffsetDateTime, format_description::well_known::Iso8601};

use super::RETAINED_LOG_FILES;

const PREFIX: &str = "emulebb-rust.";
const SUFFIX: &str = ".jsonl";

pub(crate) fn regular_log_date(name: &str) -> Option<Date> {
    let date = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if date.len() != 10 {
        return None;
    }
    Date::parse(date, &Iso8601::DATE)
        .ok()
        .filter(|parsed| parsed.to_string() == date)
}

pub(super) struct DailyFile {
    directory: PathBuf,
    last_rotation_day: Date,
    file: File,
}

impl DailyFile {
    pub(super) fn open(directory: &Path, day: Date) -> io::Result<Self> {
        let file = open_log(directory, day)?;
        prune_history(directory, day);
        Ok(Self {
            directory: directory.to_owned(),
            last_rotation_day: day,
            file,
        })
    }

    fn rotate(&mut self, day: Date) {
        if day <= self.last_rotation_day {
            return;
        }
        self.last_rotation_day = day;
        match open_log(&self.directory, day) {
            Ok(file) => {
                self.file = file;
                prune_history(&self.directory, day);
            }
            Err(error) => eprintln!("could not open the next daily log: {error}"),
        }
    }

    fn write_at(&mut self, day: Date, buffer: &[u8]) -> io::Result<usize> {
        self.rotate(day);
        self.file.write(buffer)
    }
}

impl Write for DailyFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_at(OffsetDateTime::now_utc().date(), buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn open_log(directory: &Path, day: Date) -> io::Result<File> {
    let path = directory.join(format!("{PREFIX}{day}{SUFFIX}"));
    match OpenOptions::new().append(true).create_new(true).open(&path) {
        Ok(file) => return Ok(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(io::Error::other("daily log path is not a regular file"));
    }
    OpenOptions::new().append(true).open(path)
}

fn prune_history(directory: &Path, active: Date) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    // WHY: diagnostic files may share this directory. Use the exact regular
    // name and the UTC date in it, which also works without file birth times.
    let mut history = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(day) = name.to_str().and_then(regular_log_date) else {
            continue;
        };
        if day != active && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            history.push((day, entry.path()));
        }
    }
    history.sort_unstable_by_key(|(day, _)| *day);
    for (_, path) in history.into_iter().rev().skip(RETAINED_LOG_FILES - 1) {
        if let Err(error) = fs::remove_file(path)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!("could not prune an old daily log: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Month;

    #[test]
    fn startup_rollover_and_restart_only_prune_owned_daily_logs() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path();
        let date = |day| Date::from_calendar_date(2026, Month::November, day).unwrap();
        let daily_path = |day| directory.join(format!("{PREFIX}{}{SUFFIX}", date(day)));
        let survivors = [
            "emulebb-rust-diag-2026-11-10.jsonl",
            "emulebb-rust.2026-11-10.diagnostics.jsonl",
            "emulebb-rust.2026-02-30.jsonl",
            "emulebb-rust.2026-11-1.jsonl",
            "other.2026-11-10.jsonl",
            "diagnostic-index.json",
        ];
        for name in survivors {
            fs::write(directory.join(name), name).unwrap();
        }
        fs::create_dir(daily_path(1)).unwrap();
        for day in 2..=11 {
            fs::write(daily_path(day), b"prior\n").unwrap();
        }
        let check = |first, last| {
            assert!(daily_path(1).is_dir());
            for name in survivors {
                assert_eq!(fs::read_to_string(directory.join(name)).unwrap(), name);
            }
            let retained = fs::read_dir(directory)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.file_type().unwrap().is_file())
                .filter_map(|entry| regular_log_date(entry.file_name().to_str().unwrap()))
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(retained, (first..=last).map(date).collect());
        };

        let mut writer = DailyFile::open(directory, date(12)).unwrap();
        let before = b"before midnight\n";
        assert_eq!(writer.write_at(date(12), before).unwrap(), before.len());
        check(5, 12);
        let after = b"after midnight\n";
        assert_eq!(writer.write_at(date(13), after).unwrap(), after.len());
        check(6, 13);
        drop(writer);

        let mut restarted = DailyFile::open(directory, date(13)).unwrap();
        let after_restart = b"after restart\n";
        assert_eq!(
            restarted.write_at(date(13), after_restart).unwrap(),
            after_restart.len()
        );
        check(6, 13);
        assert_eq!(
            fs::read_to_string(daily_path(12)).unwrap(),
            "before midnight\n"
        );
        assert_eq!(
            fs::read_to_string(daily_path(13)).unwrap(),
            "after midnight\nafter restart\n"
        );
    }
}
