//! Default-redacting structured logging over Microsoft Oxidizer `observed` ([ADR-0006]).
//!
//! Typed `#[observed::event]` structs go through one process-wide [`observed::Sink`] whose
//! processor runs every field through a [`RedactionEngine`]: only fields marked
//! `#[unredacted]` print, so bearer tokens, secret values and private keys can never reach a
//! log line. Records go to standard error or `--log-file`, one per line, as JSON or text.
//!
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md

use azuniverse_runtime::{CaughtPanic, DroppedLines, LogFormat, LogWriter};
use data_privacy::RedactionEngine;
use data_privacy::simple_redactor::{SimpleRedactor, SimpleRedactorMode};
use observed::metadata::EventDescription;
use observed::processing::{EventProcessor, EventView};
use observed::{FlushError, Severity, Sink, Value, emit, event};
use std::borrow::Cow;
use std::io::Write;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

/// What a redacted field prints as.
pub const MASK: &str = "REDACTED";

/// ADR-0004: printed at startup and by `azcipher doctor`.
pub const UNENCRYPTED_AT_REST_WARNING: &str = "Azcipher stores secret values and private keys \
     unencrypted at rest (ADR-0004); use it only for local development with test data, and \
     keep --location in a private directory";

fn redaction_engine() -> RedactionEngine {
    RedactionEngine::builder()
        .set_fallback_redactor(SimpleRedactor::with_mode(SimpleRedactorMode::Insert(
            Cow::Borrowed(MASK),
        )))
        .build()
}

/// Renders redacted `observed` log events as lines on a writer.
pub struct LineProcessor {
    format: LogFormat,
    out: Mutex<Box<dyn Write + Send>>,
    redaction: RedactionEngine,
}

impl LineProcessor {
    pub fn new(format: LogFormat, out: Box<dyn Write + Send>) -> Self {
        Self {
            format,
            out: Mutex::new(out),
            redaction: redaction_engine(),
        }
    }
}

fn render(value: &Value) -> String {
    match value {
        Value::Bool(v) => v.to_string(),
        Value::I64(v) => v.to_string(),
        Value::U64(v) => v.to_string(),
        Value::F64(v) => v.to_string(),
        Value::String(text) => text.as_str().to_owned(),
        other => format!("{other:?}"),
    }
}

/// One log line, with its line break.
fn line<'a>(
    format: LogFormat,
    level: &str,
    event: &str,
    message: &str,
    fields: impl IntoIterator<Item = (&'a str, String)>,
) -> String {
    match format {
        LogFormat::Json => {
            let mut record = serde_json::Map::new();
            record.insert("level".into(), level.into());
            record.insert("event".into(), event.into());
            record.insert("message".into(), message.into());
            for (name, value) in fields {
                record.insert(name.into(), value.into());
            }
            format!("{}\n", serde_json::Value::Object(record))
        }
        LogFormat::Text => {
            let mut line = format!("{level} {event}: {message}");
            for (name, value) in fields {
                line.push_str(&format!(" {name}={value}"));
            }
            line.push('\n');
            line
        }
    }
}

/// The line that stands where log lines are missing.
pub fn dropped_line(format: LogFormat, dropped: &DroppedLines) -> String {
    line(
        format,
        "WARN",
        "azcipher.log.dropped",
        &dropped.to_string(),
        [("since", dropped.since.clone())],
    )
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error | Severity::Fatal => "ERROR",
        Severity::Warn => "WARN",
        Severity::Debug => "DEBUG",
        Severity::Trace => "TRACE",
        _ => "INFO",
    }
}

impl EventProcessor for LineProcessor {
    fn is_interested(&self, description: &EventDescription) -> bool {
        description.log().is_some()
    }

    fn process(&self, event: &EventView<'_>) {
        let level = level(event.severity().unwrap_or(Severity::Info));
        let message = event
            .body()
            .map_or_else(|| event.name().to_owned(), Cow::into_owned);
        let mut fields = Vec::new();
        let _ = event.visit_fields(&mut |descriptor, get| {
            if descriptor.log().is_some() {
                fields.push((descriptor.field_name(), render(&get(&self.redaction))));
            }
            ControlFlow::Continue(())
        });
        let line = line(self.format, level, event.name(), &message, fields);
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        // A failed log write must never fail a request. `LogWriter` needs whole lines.
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
    }

    fn flush(&self) -> Result<(), FlushError> {
        let _ = self
            .out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush();
        Ok(())
    }
}

fn global() -> &'static RwLock<Sink> {
    static SINK: OnceLock<RwLock<Sink>> = OnceLock::new();
    SINK.get_or_init(|| {
        RwLock::new(build_sink(LineProcessor::new(
            LogFormat::Text,
            Box::new(std::io::stderr()),
        )))
    })
}

pub fn build_sink(processor: LineProcessor) -> Sink {
    Sink::builder("azcipher")
        .processors(vec![Arc::new(processor)])
        .build()
}

/// Replaces the process-wide sink (`--log-format`, `--log-file`).
pub fn install(sink: Sink) {
    *global().write().unwrap_or_else(PoisonError::into_inner) = sink;
}

/// Emits a typed event through the process-wide sink.
pub fn record<E: observed::Event>(event: E) {
    let sink = global()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    emit!(sink, event);
}

#[event("azcipher.storage.unencrypted")]
#[warning("Azcipher stores secret values and private keys unencrypted at rest (ADR-0004)")]
pub struct UnencryptedAtRest {
    #[unredacted]
    pub storage: String,
}

#[event("azcipher.server.listening")]
#[info("listening")]
pub struct Listening {
    #[unredacted]
    pub listener: &'static str,
    #[unredacted]
    pub url: String,
}

#[event("azcipher.tls.ca")]
#[info("trust this local CA certificate for HTTPS clients")]
pub struct LocalCaExported {
    #[unredacted]
    pub path: String,
}

#[event("azcipher.auth.rejected")]
#[info("bearer token rejected; the request is challenged")]
pub struct TokenRejected {
    #[unredacted]
    pub reason: &'static str,
}

#[event("azcipher.directory.denied")]
#[warning("the directory could not resolve the caller's groups; access denied")]
pub struct DirectoryDenied {
    #[unredacted]
    pub reason: &'static str,
}

#[event("azcipher.seed.applied")]
#[info("seed applied")]
pub struct SeedApplied {
    #[unredacted]
    pub created: u64,
    #[unredacted]
    pub unchanged: u64,
}

#[event("azcipher.maintenance.failed")]
#[warning("maintenance pass failed")]
pub struct MaintenanceFailed {
    #[unredacted]
    pub error: String,
}

#[event("azcipher.discovery.registration_failed")]
#[warning("azuniverse host discovery registration failed; continuing standalone")]
pub struct HostRegistrationFailed {
    #[unredacted]
    pub reason: String,
}

#[event("azcipher.request.panicked")]
#[error("a request panicked; the others go on. This is a bug in Azcipher, please report it")]
pub struct RequestPanicked {
    #[unredacted]
    pub location: String,
    /// Only a fixed text: a message put together at run time can contain a request's data.
    #[unredacted]
    pub panic: &'static str,
    #[unredacted]
    pub request_id: String,
    #[unredacted]
    pub backtrace: String,
}

static LOG_FILE: OnceLock<LogWriter> = OnceLock::new();

/// Makes [`request_panicked`] wait until its line is in the log file. A second panic can end
/// the process at once, and the first one names the cause. On standard error,
/// [`LogWriter::catch_panics`] takes care of that.
pub(crate) fn write_panics_at_once(log: LogWriter) {
    let _ = LOG_FILE.set(log);
}

/// Logs a panic that ended one request or connection.
pub fn request_panicked(panic: &CaughtPanic) {
    record(RequestPanicked {
        location: panic.location.clone(),
        panic: panic
            .message
            .unwrap_or("(left out, because it can contain data)"),
        request_id: panic.request_id.clone().unwrap_or_default(),
        backtrace: panic.backtrace.clone().unwrap_or_default(),
    });
    if let Some(log) = LOG_FILE.get() {
        drain(log);
    }
}

#[event("azcipher.log.drain_timed_out")]
#[warning("the log did not finish writing within a second; lines still queued may be lost")]
pub struct LogDrainTimedOut;

/// Waits briefly for queued log lines. A reader that stopped reading must not hold up a
/// panicking request or the exit, so a timeout queues a warning (dropped too if the queue is
/// full) instead of writing to a blocked output.
pub(crate) fn drain(log: &LogWriter) {
    if log.drain().is_err() {
        record(LogDrainTimedOut);
    }
}

#[event("azcipher.admin.token_file")]
#[info("the admin API needs a bearer token; it is in this file")]
pub struct AdminTokenFile {
    #[unredacted]
    pub path: String,
}

#[event("azcipher.admin.token_variable")]
#[info("the admin API needs a bearer token; it comes from this variable")]
pub struct AdminTokenVariable {
    #[unredacted]
    pub variable: String,
}

#[event("azcipher.admin.loopback")]
#[info(
    "the admin API listens on loopback only; pass --admin-bind same or set AZCIPHER_ADMIN_BIND to listen on the --bind address"
)]
pub struct AdminOnLoopback {
    #[unredacted]
    pub admin_addr: String,
    #[unredacted]
    pub bind: String,
}

#[event("azcipher.server.stopped")]
#[info("stopped")]
pub struct Stopped;

#[cfg(test)]
mod tests {
    use super::*;
    use data_privacy::{DataClass, Sensitive};

    #[event("azcipher.test.guard")]
    #[info("checking redaction")]
    struct Guard {
        #[unredacted]
        public: &'static str,
        token: Sensitive<&'static str>,
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn unmarked_fields_are_redacted_in_both_formats() {
        for format in [LogFormat::Json, LogFormat::Text] {
            let captured = Captured::default();
            let sink = build_sink(LineProcessor::new(format, Box::new(captured.clone())));
            emit!(
                sink,
                Guard {
                    public: "visible",
                    token: Sensitive::new("synthetic-bearer", DataClass::new("azcipher", "secret")),
                }
            );
            let text = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
            assert!(text.contains("visible") && text.contains(MASK), "{text}");
            assert!(!text.contains("synthetic-bearer"), "{text}");
        }
    }
}
