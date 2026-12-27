#![cfg(feature = "otlp")]

//! Verifies that internal non-request events stay local to stderr under strict compliance profiles
//! (`Minimized`, `Strict`) while request lifecycle lines drop their names on OTLP, and that all
//! events export with their names under `ComplianceProfile::None`.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use opentelemetry::InstrumentationScope;
use opentelemetry::logs::{LogRecord as _, Logger as _, LoggerProvider as _};
use opentelemetry::trace::{
    Event, SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogProcessor, SdkLogRecord, SdkLoggerProvider};
use opentelemetry_sdk::trace::{SpanData, SpanEvents, SpanLinks};
use oxi_telemetry::event_names::{
    ACTION_LOGGED, PROCESS_PANICKED, REQUEST_COMPLETED, REQUEST_FAILED, REQUEST_UNAVAILABLE,
    VARIABLE_IGNORED,
};
use oxi_telemetry::{
    AllowlistProjection, DroppedSignalCounters, ProjectingLogProcessor, ScrubError, ScrubProfile,
    Scrubber, project_span_data,
};

const OF_THE_PROGRAM: &str = "component.not_ready";
const NEW_LINES: [&str; 3] = [ACTION_LOGGED, PROCESS_PANICKED, VARIABLE_IGNORED];
const REQUEST_LINES: [&str; 3] = [REQUEST_COMPLETED, REQUEST_FAILED, REQUEST_UNAVAILABLE];

fn all_lines() -> Vec<&'static str> {
    let mut lines = vec![OF_THE_PROGRAM];
    lines.extend(NEW_LINES);
    lines.extend(REQUEST_LINES);
    lines
}

#[derive(Debug, Default)]
struct Reached(Arc<Mutex<Vec<String>>>);

impl LogProcessor for Reached {
    fn emit(&self, record: &mut SdkLogRecord, _scope: &InstrumentationScope) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.event_name().unwrap_or("-").to_owned());
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}

fn projection() -> Result<Arc<AllowlistProjection>, ScrubError> {
    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;
    Ok(Arc::new(AllowlistProjection::new(scrubber)))
}

fn names_of_the_records_that_leave(strict_projection: bool) -> Result<Vec<String>, ScrubError> {
    let reached = Reached::default();
    let names = Arc::clone(&reached.0);
    let processor = ProjectingLogProcessor::new(
        projection()?,
        strict_projection,
        Arc::new(DroppedSignalCounters::default()),
        reached,
    );
    let provider = SdkLoggerProvider::builder()
        .with_log_processor(processor)
        .build();
    let logger = provider.logger("shop-api");
    for name in all_lines() {
        let mut record = logger.create_log_record();
        record.set_event_name(name);
        logger.emit(record);
    }
    let names = names.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(names.clone())
}

fn names_of_the_span_events_that_leave(strict_projection: bool) -> Result<Vec<String>, ScrubError> {
    let mut events = SpanEvents::default();
    for name in all_lines() {
        events
            .events
            .push(Event::new(name, SystemTime::now(), Vec::new(), 0));
    }
    let span = SpanData {
        span_context: SpanContext::new(
            TraceId::from_bytes([1; 16]),
            SpanId::from_bytes([1; 8]),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        ),
        parent_span_id: SpanId::INVALID,
        parent_span_is_remote: false,
        span_kind: SpanKind::Internal,
        name: Cow::Borrowed("http.request"),
        start_time: SystemTime::now(),
        end_time: SystemTime::now(),
        attributes: Vec::new(),
        dropped_attributes_count: 0,
        events,
        links: SpanLinks::default(),
        status: Status::Unset,
        instrumentation_scope: InstrumentationScope::default(),
    };
    let counters = DroppedSignalCounters::default();
    let left = project_span_data(span, projection()?.as_ref(), strict_projection, &counters);
    Ok(left
        .events
        .events
        .iter()
        .map(|event| event.name.to_string())
        .collect())
}

#[test]
fn under_none_every_line_leaves_with_its_name() {
    let records = names_of_the_records_that_leave(false).expect("records");
    assert_eq!(records, all_lines());
    let events = names_of_the_span_events_that_leave(false).expect("events");
    assert_eq!(events, all_lines());
}

#[test]
fn under_strict_compliance_internal_lines_stay_local_and_request_lines_redact_name() {
    assert_eq!(
        names_of_the_records_that_leave(true).expect("records"),
        [
            OF_THE_PROGRAM,
            "[REDACTED_EVENT]",
            "[REDACTED_EVENT]",
            "[REDACTED_EVENT]"
        ]
    );
    assert_eq!(
        names_of_the_span_events_that_leave(true).expect("events"),
        ["[REDACTED_FREE_TEXT]"; 4]
    );
}
