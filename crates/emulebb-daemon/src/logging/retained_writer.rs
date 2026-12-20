//! Isolates retained-file I/O faults from the non-blocking appender worker.

use std::io::{self, Write};
use std::time::{Duration, Instant};

const FAULT_WARNING_INTERVAL: Duration = Duration::from_secs(60);

pub(super) struct RetainedWriter<W, R> {
    inner: W,
    report: R,
    write_warning: FaultWarning,
    flush_warning: FaultWarning,
}

impl<W, R> RetainedWriter<W, R> {
    pub(super) fn new(inner: W, report: R) -> Self {
        Self {
            inner,
            report,
            write_warning: FaultWarning::default(),
            flush_warning: FaultWarning::default(),
        }
    }
}

impl<W: Write, R: FnMut(&'static str, &io::Error)> Write for RetainedWriter<W, R> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        if let Err(error) = self.inner.write_all(bytes)
            && self.write_warning.should_report(Instant::now())
        {
            (self.report)("write", &error);
        }
        // WHY: the appender discards these errors and restarts its batch. Keep
        // it draining the queue and try the underlying writer again next time.
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Err(error) = self.inner.flush()
            && self.flush_warning.should_report(Instant::now())
        {
            (self.report)("flush", &error);
        }
        // WHY: the appender flushes after consuming its shutdown message.
        // A returned error would make it miss the shutdown handshake.
        Ok(())
    }
}

#[derive(Default)]
struct FaultWarning {
    last_report: Option<Instant>,
}

impl FaultWarning {
    fn should_report(&mut self, now: Instant) -> bool {
        if self
            .last_report
            .is_some_and(|last| now.duration_since(last) < FAULT_WARNING_INTERVAL)
        {
            return false;
        }
        self.last_report = Some(now);
        true
    }
}

pub(super) fn report_io_fault(operation: &'static str, error: &io::Error) {
    // WHY: a tracing event here would re-enter the failing file queue.
    let message = format!("persistent log file {operation} failed: {error}");
    emulebb_rest::record_log("warn", message.clone(), false);
    let _ = writeln!(io::stderr().lock(), "{message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};

    use tracing_appender::non_blocking::NonBlockingBuilder;
    use tracing_subscriber::{fmt, prelude::*};

    use crate::logging::{FILE_BUFFERED_LINES, RestLogLayer};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    struct InjectedFile {
        capture: Capture,
        failing_writes: usize,
        fail_flush: bool,
    }

    impl Write for InjectedFile {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.failing_writes > 0 {
                self.failing_writes -= 1;
                return Err(io::Error::other("injected write error"));
            }
            self.capture.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if std::mem::take(&mut self.fail_flush) {
                return Err(io::Error::other("injected flush error"));
            }
            Ok(())
        }
    }

    #[test]
    fn retained_file_worker_reports_io_faults_and_keeps_other_sinks_live() {
        let retained = Capture::default();
        let (report, reports) = mpsc::channel();
        let file = InjectedFile {
            capture: retained.clone(),
            failing_writes: 2,
            fail_flush: true,
        };
        let (writer, guard) = NonBlockingBuilder::default()
            .buffered_lines_limit(FILE_BUFFERED_LINES)
            .lossy(true)
            .finish(RetainedWriter::new(
                file,
                move |operation: &'static str, error: &io::Error| {
                    report.send((operation, error.to_string())).unwrap();
                },
            ));
        let queue_errors = writer.error_counter();
        let console = Capture::default();
        let console_writer = console.clone();
        let rest = Arc::new(Mutex::new(Vec::new()));
        let rest_writer = Arc::clone(&rest);
        let subscriber = tracing_subscriber::registry()
            .with(fmt::layer().with_writer(move || console_writer.clone()))
            .with(RestLogLayer::with_sink(move |_, message, _| {
                rest_writer.lock().unwrap().push(message);
            }))
            .with(fmt::layer().json().with_writer(writer));

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("event during file fault");
            for (operation, message) in [
                ("write", "injected write error"),
                ("flush", "injected flush error"),
            ] {
                let report = reports.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(report, (operation, message.to_owned()));
            }
            tracing::info!("another event during file fault");
            tracing::info!("event after file recovery");
        });
        drop(guard);

        assert_eq!(queue_errors.dropped_lines(), 0);
        assert!(reports.try_recv().is_err());
        assert!(!retained.text().contains("event during file fault"));
        assert!(retained.text().contains("event after file recovery"));
        assert!(console.text().contains("event during file fault"));
        assert!(console.text().contains("event after file recovery"));
        assert_eq!(
            *rest.lock().unwrap(),
            [
                "event during file fault",
                "another event during file fault",
                "event after file recovery",
            ]
        );
    }

    #[test]
    fn sustained_retained_file_fault_warnings_are_rate_limited() {
        let mut warning = FaultWarning::default();
        let start = Instant::now();
        assert!(warning.should_report(start));
        assert!(!warning.should_report(start + Duration::from_secs(1)));
        assert!(!warning.should_report(start + FAULT_WARNING_INTERVAL - Duration::from_nanos(1)));
        assert!(warning.should_report(start + FAULT_WARNING_INTERVAL));
        assert!(!warning.should_report(start + FAULT_WARNING_INTERVAL));
    }
}
