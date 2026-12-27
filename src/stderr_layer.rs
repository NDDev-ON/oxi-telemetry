use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::sync::Arc;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

use crate::event_names::is_own_callsite;
use crate::projection::{AllowlistProjection, is_safe_event_name, validate_trace_id};

/// Span attribute carrying the active trace ID and JSON key emitted on stderr lines.
const TRACE_ID: &str = "trace_id";

/// Trace ID stored on a span's extensions so every event emitted inside it inherits the ID.
struct TraceNumber(String);

/// Extracts a valid `trace_id` from span fields.
#[derive(Default)]
struct TraceNumberOfSpan(Option<String>);

impl Visit for TraceNumberOfSpan {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == TRACE_ID {
            self.0 = validate_trace_id(value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == TRACE_ID {
            self.0 = validate_trace_id(format!("{value:?}").trim_matches('"'));
        }
    }
}

fn keep_trace_number<S>(seen: TraceNumberOfSpan, id: &Id, ctx: &Context<'_, S>)
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    if let Some(number) = seen.0
        && let Some(span) = ctx.span(id)
    {
        span.extensions_mut().replace(TraceNumber(number));
    }
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: BTreeMap<String, String>,
}

impl FieldCollector {
    fn record_pair(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_pair(field, value.to_owned());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_pair(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_pair(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_pair(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.record_pair(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.record_pair(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_pair(field, value.to_string());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_pair(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_pair(field, format!("{value:?}"));
    }
}

/// `tracing_subscriber::Layer` that runs [`AllowlistProjection`] and [`crate::Scrubber`]
/// **before** formatting or writing any event to stderr/journald.
///
/// Under strict compliance profiles (`Minimized`, `Strict`), unapproved fields on external events
/// are stripped before serialization and messages pass through
/// [`crate::Scrubber::scrub_free_text`]. Under [`crate::ComplianceProfile::None`], all fields and
/// messages still pass through [`crate::Scrubber::scrub_kv`] / [`crate::Scrubber::scrub_text`].
/// Structured events emitted by `oxi-telemetry` itself ([`crate::event_names`]) keep their bounded
/// fields on local stderr under every profile.
///
/// Explicit safe event names (`tracing::info!(name: "...")`) are emitted as `"event"`. Events
/// emitted inside any span (or child span) carrying a valid `trace_id` include `"trace_id"`.
pub struct ProjectingStderrLayer<W = fn() -> std::io::Stderr> {
    projection: Arc<AllowlistProjection>,
    strict_projection: bool,
    writer: W,
}

impl ProjectingStderrLayer<fn() -> std::io::Stderr> {
    /// Creates a projected/scrubbed layer writing JSON lines to `std::io::stderr`.
    #[must_use]
    pub fn stderr(projection: Arc<AllowlistProjection>, strict_projection: bool) -> Self {
        Self {
            projection,
            strict_projection,
            writer: std::io::stderr,
        }
    }
}

impl<W> ProjectingStderrLayer<W> {
    /// Creates a projected/scrubbed layer writing JSON lines to a custom [`MakeWriter`].
    #[must_use]
    pub fn with_writer(
        projection: Arc<AllowlistProjection>,
        strict_projection: bool,
        writer: W,
    ) -> Self {
        Self {
            projection,
            strict_projection,
            writer,
        }
    }

    fn format_event_line(&self, event: &Event<'_>, trace_number: Option<String>) -> String {
        let scrubber = self.projection.scrubber();
        let meta = event.metadata();

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let mut obj = Map::new();
        obj.insert("level".to_owned(), Value::String(meta.level().to_string()));
        obj.insert(
            "target".to_owned(),
            Value::String(scrubber.scrub_text(meta.target())),
        );

        let name = meta.name();
        if is_safe_event_name(name) && scrubber.scrub_text(name) == name {
            obj.insert("event".to_owned(), Value::String(name.to_owned()));
        }

        if let Some(number) = trace_number {
            obj.insert(TRACE_ID.to_owned(), Value::String(number));
        }

        if let Some(msg) = collector.message {
            let safe_msg = if self.strict_projection {
                scrubber.scrub_free_text(&msg)
            } else {
                scrubber.scrub_text(&msg)
            };
            obj.insert("message".to_owned(), Value::String(safe_msg));
        }

        let mut fields_obj = Map::new();
        let mut dropped_fields: usize = 0;
        let keep_only_permitted = self.strict_projection && !is_own_callsite(meta);

        for (key, raw_val) in collector.fields {
            if keep_only_permitted {
                if let Some(valid) = self.projection.validate_field(&key, &raw_val) {
                    fields_obj.insert(key, Value::String(valid));
                } else {
                    dropped_fields += 1;
                }
            } else {
                fields_obj.insert(
                    key.clone(),
                    Value::String(scrubber.scrub_kv(&key, &raw_val)),
                );
            }
        }

        obj.insert("fields".to_owned(), Value::Object(fields_obj));
        if self.strict_projection && dropped_fields > 0 {
            obj.insert(
                "dropped_fields".to_owned(),
                Value::Number(serde_json::Number::from(dropped_fields)),
            );
        }

        let mut line = Value::Object(obj).to_string();
        line.push('\n');
        line
    }
}

impl<S, W> Layer<S> for ProjectingStderrLayer<W>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'a> MakeWriter<'a> + 'static,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut seen = TraceNumberOfSpan::default();
        attrs.record(&mut seen);
        keep_trace_number(seen, id, &ctx);
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut seen = TraceNumberOfSpan::default();
        values.record(&mut seen);
        keep_trace_number(seen, id, &ctx);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let trace_number = ctx.event_scope(event).and_then(|mut scope| {
            scope.find_map(|span| span.extensions().get::<TraceNumber>().map(|n| n.0.clone()))
        });
        let line = self.format_event_line(event, trace_number);
        let mut out = self.writer.make_writer();
        let _ = out.write_all(line.as_bytes());
    }
}
