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

enum CollectedField {
    NonNegInt(i64),
    Text(String),
}

impl CollectedField {
    fn into_text(self) -> String {
        match self {
            Self::NonNegInt(n) => n.to_string(),
            Self::Text(s) => s,
        }
    }
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: BTreeMap<String, CollectedField>,
}

impl FieldCollector {
    fn record_text(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields
                .insert(field.name().to_owned(), CollectedField::Text(value));
        }
    }

    fn record_non_neg_int(&mut self, field: &Field, value: i64) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields
                .insert(field.name().to_owned(), CollectedField::NonNegInt(value));
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_text(field, value.to_owned());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_text(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if value >= 0 {
            self.record_non_neg_int(field, value);
        } else {
            self.record_text(field, value.to_string());
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if let Ok(n) = i64::try_from(value) {
            self.record_non_neg_int(field, n);
        } else {
            self.record_text(field, value.to_string());
        }
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.record_text(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.record_text(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_text(field, value.to_string());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_text(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_text(field, format!("{value:?}"));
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

        for (key, field_val) in collector.fields {
            if keep_only_permitted {
                let raw_val = field_val.into_text();
                if let Some(valid) = self.projection.validate_field(&key, &raw_val) {
                    fields_obj.insert(key, Value::String(valid));
                } else {
                    dropped_fields += 1;
                }
            } else {
                match field_val {
                    CollectedField::NonNegInt(n)
                        if !self.strict_projection
                            && scrubber.is_numeric_token_counter_key(&key) =>
                    {
                        fields_obj.insert(key, Value::Number(serde_json::Number::from(n)));
                    }
                    other => {
                        let raw_val = other.into_text();
                        let scrubbed = scrubber.scrub_kv(&key, &raw_val);
                        fields_obj.insert(key, Value::String(scrubbed));
                    }
                }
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

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use serde_json::json;
    use tracing_subscriber::layer::SubscriberExt as _;

    use crate::scrub::{GENAI_NUMERIC_TOKEN_COUNTER_KEYS, ScrubProfile, Scrubber};

    use super::*;

    #[derive(Clone, Default)]
    struct BufferMakeWriter(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufferMakeWriter {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(Arc::clone(&self.0))
        }
    }

    impl BufferMakeWriter {
        fn lines(&self) -> Result<Vec<Value>, serde_json::Error> {
            let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8_lossy(&bytes)
                .lines()
                .map(serde_json::from_str)
                .collect()
        }
    }

    struct ExternalCallsite;

    impl tracing::callsite::Callsite for ExternalCallsite {
        fn set_interest(&self, _interest: tracing::subscriber::Interest) {}

        fn metadata(&self) -> &tracing::Metadata<'_> {
            &EXTERNAL_META
        }
    }

    static EXTERNAL_CALLSITE: ExternalCallsite = ExternalCallsite;
    static EXTERNAL_META: tracing::Metadata<'static> = tracing::Metadata::new(
        "gen_ai.usage.recorded",
        "external_app::chat",
        tracing::Level::INFO,
        Some("src/chat.rs"),
        Some(42),
        Some("external_app::chat"),
        tracing::field::FieldSet::new(
            &[
                "gen_ai.usage.input_tokens",
                "gen_ai.prompt",
                "service_alias",
            ],
            tracing::callsite::Identifier(&EXTERNAL_CALLSITE),
        ),
        tracing::metadata::Kind::EVENT,
    );

    #[test]
    fn non_strict_stderr_layer_emits_non_negative_genai_counters_and_redacts_invalid_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;
        let sink = BufferMakeWriter::default();
        let layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(scrubber)),
            false,
            sink.clone(),
        );

        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
            tracing::info!(
                gen_ai.usage.input_tokens = 120_i64,
                gen_ai.usage.output_tokens = 42_u64,
                gen_ai.request.max_tokens = 0_i64,
                gen_ai.usage.cache_read.input_tokens = 16_u64,
                gen_ai.usage.cache_write.input_tokens = 8_i64,
                gen_ai.usage.cache_creation.input_tokens = 4_u64,
                gen_ai.usage.reasoning.output_tokens = 32_i64,
                gen_ai.prompt = "secret",
                api_token = 99_i64,
                rows = 5_u64,
                gen_ai.provider.name = "acme",
                "generation finished"
            );
            tracing::info!(gen_ai.usage.input_tokens = 42_u64);
            tracing::info!(gen_ai.usage.input_tokens = "120");
            tracing::info!(gen_ai.usage.input_tokens = -1_i64);
            tracing::info!(gen_ai.usage.input_tokens = 12.0_f64);
            tracing::info!(gen_ai.usage.input_tokens = u64::MAX);
            tracing::info!(gen_ai.usage.input_tokens = 120_i128);
            tracing::info!(gen_ai.usage.input_tokens = 120_u128);
            tracing::info!(gen_ai.usage.input_tokens = true);
        });

        let lines = sink.lines()?;
        assert_eq!(lines.len(), 9);

        let expected_counts: [i64; 7] = [120, 42, 0, 16, 8, 4, 32];
        for (key, expected) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().zip(expected_counts) {
            assert_eq!(
                lines[0]["fields"][*key].as_i64(),
                Some(expected),
                "expected JSON integer for '{key}'"
            );
        }
        assert_eq!(lines[0]["fields"]["gen_ai.prompt"], json!("[REDACTED]"));
        assert_eq!(lines[0]["fields"]["api_token"], json!("[REDACTED]"));
        assert_eq!(lines[0]["fields"]["rows"], json!("5"));
        assert_eq!(lines[0]["fields"]["gen_ai.provider.name"], json!("acme"));
        assert!(!lines[0].to_string().contains("secret"));

        assert_eq!(lines[1]["fields"]["gen_ai.usage.input_tokens"], json!(42));
        for line in &lines[2..] {
            assert_eq!(
                line["fields"]["gen_ai.usage.input_tokens"],
                json!("[REDACTED]")
            );
        }

        let overridden = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["gen_ai.usage.input_tokens".to_owned()],
            Vec::new(),
        )?;
        let override_sink = BufferMakeWriter::default();
        let override_layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(overridden)),
            false,
            override_sink.clone(),
        );
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(override_layer),
            || {
                tracing::info!(
                    gen_ai.usage.input_tokens = 120_i64,
                    gen_ai.usage.output_tokens = 42_u64
                );
            },
        );
        let override_lines = override_sink.lines()?;
        assert_eq!(override_lines.len(), 1);
        assert_eq!(
            override_lines[0]["fields"]["gen_ai.usage.input_tokens"],
            json!("[REDACTED]")
        );
        assert_eq!(
            override_lines[0]["fields"]["gen_ai.usage.output_tokens"],
            json!(42)
        );

        Ok(())
    }

    #[test]
    fn strict_projection_drops_genai_counters_and_prompt_and_disables_numeric_bypass()
    -> Result<(), Box<dyn std::error::Error>> {
        let input_tokens: i64 = 120;
        let prompt: &str = "secret prompt text";
        let service_alias: &str = "chat-api";
        let values: [Option<&dyn tracing::field::Value>; 3] =
            [Some(&input_tokens), Some(&prompt), Some(&service_alias)];
        let value_set = EXTERNAL_META.fields().value_set_all(&values);
        let external_event = Event::new(&EXTERNAL_META, &value_set);

        let strict_scrubber = Scrubber::new(ScrubProfile::Strict)?;
        let strict_layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(strict_scrubber)),
            true,
            BufferMakeWriter::default(),
        );
        let strict_line = strict_layer.format_event_line(&external_event, None);
        let strict_parsed: Value = serde_json::from_str(strict_line.trim())?;
        assert!(
            strict_parsed["fields"]
                .get("gen_ai.usage.input_tokens")
                .is_none()
        );
        assert!(strict_parsed["fields"].get("gen_ai.prompt").is_none());
        assert_eq!(strict_parsed["fields"]["service_alias"], json!("chat-api"));
        assert_eq!(strict_parsed["dropped_fields"], json!(2));
        assert!(!strict_line.contains("secret prompt text"));

        // Verify the same external event emits the integer counter under strict_projection = false.
        let non_strict_layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(Scrubber::new(
                ScrubProfile::SecretsDefault,
            )?)),
            false,
            BufferMakeWriter::default(),
        );
        let non_strict_line = non_strict_layer.format_event_line(&external_event, None);
        let non_strict_parsed: Value = serde_json::from_str(non_strict_line.trim())?;
        assert_eq!(
            non_strict_parsed["fields"]["gen_ai.usage.input_tokens"],
            json!(120)
        );
        assert_eq!(
            non_strict_parsed["fields"]["gen_ai.prompt"],
            json!("[REDACTED]")
        );

        // Even own callsites under strict_projection = true must not emit raw integer counters.
        let own_sink = BufferMakeWriter::default();
        let own_strict_layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(Scrubber::new(
                ScrubProfile::Strict,
            )?)),
            true,
            own_sink.clone(),
        );
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(own_strict_layer),
            || {
                tracing::info!(
                    gen_ai.usage.input_tokens = 120_i64,
                    gen_ai.prompt = "secret"
                );
            },
        );
        let own_lines = own_sink.lines()?;
        assert_eq!(own_lines.len(), 1);
        assert_eq!(
            own_lines[0]["fields"]["gen_ai.usage.input_tokens"],
            json!("[REDACTED]")
        );
        assert_eq!(own_lines[0]["fields"]["gen_ai.prompt"], json!("[REDACTED]"));

        Ok(())
    }
}
