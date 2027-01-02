#![cfg(feature = "otlp")]

//! End-to-end OTLP/HTTP protobuf integration tests covering OpenTelemetry GenAI semantic
//! convention token counters, GenAI content/session redaction, and span-link sanitization across
//! `ComplianceProfile::None`, `ComplianceProfile::Minimized`, and `ComplianceProfile::Strict`.

mod support {
    pub mod receiver;
}

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
use opentelemetry::trace::{
    Link, Span as _, SpanContext, SpanId, TraceFlags, TraceId, TraceState, Tracer as _,
    TracerProvider as _,
};
use opentelemetry::{KeyValue, Value as OtelValue};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::KeyValue as ProtoKeyValue;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoAnyValue;
use opentelemetry_proto::tonic::logs::v1::LogRecord as ProtoLogRecord;
use opentelemetry_proto::tonic::trace::v1::Span as ProtoSpan;
use oxi_telemetry::otlp::MAX_SANITIZED_SPAN_LINKS;
use oxi_telemetry::scrub::{
    GENAI_NUMERIC_TOKEN_COUNTER_KEYS, GENAI_SENSITIVE_EXACT_KEYS, GENAI_SENSITIVE_KEY_PREFIXES,
};
use oxi_telemetry::{
    AllowedDestination, ComplianceProfile, DestinationKind, OtlpConfig, ResidencyRegion,
    TelemetryConfig, TelemetryPerimeter,
};
use prost::Message as _;
use support::receiver::{Received, Receiver};

fn loopback_none_config(addr: SocketAddr) -> TelemetryConfig {
    let mut otlp = OtlpConfig::http_protobuf(format!("http://{addr}"));
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = Duration::from_secs(3);
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.enable_metrics = false;

    let mut cfg = TelemetryConfig::offline(
        "genai-otlp-svc",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    cfg.build = "0.2.0".to_owned();
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);
    cfg
}

fn loopback_isolated_config(addr: SocketAddr, compliance: ComplianceProfile) -> TelemetryConfig {
    let region = ResidencyRegion::new("region-a").expect("region-a");
    let mut otlp = OtlpConfig::http_protobuf(format!("http://{addr}"));
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = Duration::from_secs(3);
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.enable_metrics = false;

    let mut cfg = TelemetryConfig::offline(
        "genai-strict-svc",
        compliance,
        TelemetryPerimeter::Isolated {
            project_id: "tenant-a".to_owned(),
            allowed_region: region.clone(),
            allowed_destinations: vec![AllowedDestination {
                destination_id: "local-otlp".to_owned(),
                kind: DestinationKind::OtlpCollector,
                scheme: "http".to_owned(),
                host: addr.ip().to_string(),
                port: Some(addr.port()),
                region,
                operator_evidence: "policy-ref-001".to_owned(),
                project_binding: Some("tenant-a".to_owned()),
                is_shared_hub: false,
                allow_insecure_local_collector: true,
                performs_collection_storage: true,
            }],
            denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
        },
    );
    cfg.build = "0.2.0".to_owned();
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);
    cfg
}

fn decode_spans(received: &[Received]) -> Vec<ProtoSpan> {
    let mut out = Vec::new();
    for req in received.iter().filter(|r| r.path == "/v1/traces") {
        let export =
            ExportTraceServiceRequest::decode(req.body.as_slice()).expect("decode traces protobuf");
        for rs in export.resource_spans {
            for ss in rs.scope_spans {
                out.extend(ss.spans);
            }
        }
    }
    out
}

fn decode_logs(received: &[Received]) -> Vec<ProtoLogRecord> {
    let mut out = Vec::new();
    for req in received.iter().filter(|r| r.path == "/v1/logs") {
        let export =
            ExportLogsServiceRequest::decode(req.body.as_slice()).expect("decode logs protobuf");
        for rl in export.resource_logs {
            for sl in rl.scope_logs {
                out.extend(sl.log_records);
            }
        }
    }
    out
}

fn attr_map(attributes: &[ProtoKeyValue]) -> HashMap<&str, &ProtoAnyValue> {
    attributes
        .iter()
        .filter_map(|kv| Some((kv.key.as_str(), kv.value.as_ref()?.value.as_ref()?)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genai_token_counters_and_sensitive_keys_over_otlp_http_under_none() {
    let receiver = Receiver::start().await.expect("start loopback receiver");
    let cfg = loopback_none_config(receiver.addr());
    let guard = oxi_telemetry::init(&cfg).expect("init OTLP HTTP telemetry");
    let providers = guard.otlp_providers().expect("active OTLP providers");
    let tracer = providers
        .tracer_provider
        .as_ref()
        .expect("tracer provider")
        .tracer("genai-integration-tracer");
    let logger = providers
        .logger_provider
        .as_ref()
        .expect("logger provider")
        .logger("genai-integration-logger");

    let expected_counts: [i64; 7] = [0, 120, 4096, 64, 32, 16, 256];

    // 1. All 7 GenAI nonnegative integer token counters + benign metadata on span and log.
    let mut counter_span = tracer.span_builder("gen_ai.chat.counters").start(&tracer);
    let mut counter_log = logger.create_log_record();
    counter_log.set_event_name("gen_ai.chat.counters");
    for (key, count) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().zip(expected_counts) {
        counter_span.set_attribute(KeyValue::new(*key, count));
        counter_log.add_attribute(*key, AnyValue::Int(count));
    }
    counter_span.set_attribute(KeyValue::new("gen_ai.provider.name", "acme"));
    counter_span.set_attribute(KeyValue::new("gen_ai.request.model", "model-a"));
    counter_log.add_attribute("gen_ai.provider.name", AnyValue::String("acme".into()));
    counter_log.add_attribute("gen_ai.request.model", AnyValue::String("model-a".into()));
    counter_span.end();
    logger.emit(counter_log);

    // 2. Non-integer values on an allowlisted GenAI counter key must redact to "[REDACTED]".
    let bad_values: [(&str, OtelValue, AnyValue); 4] = [
        (
            "gen_ai.bad.float",
            OtelValue::F64(12.0),
            AnyValue::Double(12.0),
        ),
        ("gen_ai.bad.negative", OtelValue::I64(-1), AnyValue::Int(-1)),
        (
            "gen_ai.bad.string",
            OtelValue::String("120".into()),
            AnyValue::String("120".into()),
        ),
        (
            "gen_ai.bad.bool",
            OtelValue::Bool(true),
            AnyValue::Boolean(true),
        ),
    ];
    for (name, otel_val, log_val) in bad_values {
        let mut span = tracer.span_builder(name).start(&tracer);
        span.set_attribute(KeyValue::new("gen_ai.usage.input_tokens", otel_val));
        span.end();

        let mut rec = logger.create_log_record();
        rec.set_event_name(name);
        rec.add_attribute("gen_ai.usage.input_tokens", log_val);
        logger.emit(rec);
    }

    // 3. Wrong-case, padded, and broad non-allowlisted token keys must redact even as i64 >= 0.
    let bad_token_keys = [
        "GEN_AI.USAGE.INPUT_TOKENS",
        " gen_ai.usage.input_tokens ",
        "gen_ai.token",
        "gen_ai.api_token",
        "gen_ai.usage.tokens",
        "gen_ai.usage.input_tokens.raw",
        "api_token",
    ];
    let mut bad_keys_span = tracer.span_builder("gen_ai.bad.keys").start(&tracer);
    let mut bad_keys_log = logger.create_log_record();
    bad_keys_log.set_event_name("gen_ai.bad.keys");
    for key in bad_token_keys {
        bad_keys_span.set_attribute(KeyValue::new(key, 120_i64));
        bad_keys_log.add_attribute(key, AnyValue::Int(120));
    }
    bad_keys_span.end();
    logger.emit(bad_keys_log);

    // 4. All 18 exact and 15 prefixed GenAI sensitive content/reference/session keys plus
    // separator-normalized variants must redact with zero canary bytes on the wire.
    let mut sensitive_keys: Vec<String> = GENAI_SENSITIVE_EXACT_KEYS
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
    for prefix in GENAI_SENSITIVE_KEY_PREFIXES {
        sensitive_keys.push(format!("{prefix}0"));
    }
    sensitive_keys.push("gen_ai.content.text".to_owned());
    sensitive_keys.push("GEN_AI.PROMPT.0".to_owned());
    sensitive_keys.push("gen_ai_prompt".to_owned());
    sensitive_keys.push("gen-ai:input/messages_ref-0".to_owned());
    sensitive_keys.push("gen/ai/output/messages-ref/1".to_owned());
    sensitive_keys.push("gen_ai:system_instructions_ref:0".to_owned());
    sensitive_keys.push("gen-ai:realtime-session:id".to_owned());

    let mut sensitive_span = tracer.span_builder("gen_ai.sensitive.all").start(&tracer);
    let mut sensitive_log = logger.create_log_record();
    sensitive_log.set_event_name("gen_ai.sensitive.all");
    for (idx, key) in sensitive_keys.iter().enumerate() {
        let canary = format!("GENAI_WIRE_CANARY_{idx}_Bearer_secretVal");
        sensitive_span.set_attribute(KeyValue::new(key.clone(), canary.clone()));
        sensitive_log.add_attribute(key.clone(), AnyValue::String(canary.into()));
    }
    sensitive_span.end();
    logger.emit(sensitive_log);

    guard.shutdown().await;

    let received = receiver.received();
    for req in &received {
        let raw = String::from_utf8_lossy(&req.body);
        assert!(
            !raw.contains("GENAI_WIRE_CANARY"),
            "sensitive GenAI canary leaked on wire ({}): {raw}",
            req.path
        );
    }

    let spans = decode_spans(&received);
    let logs = decode_logs(&received);
    let redacted = ProtoAnyValue::StringValue("[REDACTED]".to_owned());

    // Assert exact IntValue preservation for all 7 counters on both span and log.
    let c_span = spans
        .iter()
        .find(|s| s.name == "gen_ai.chat.counters")
        .expect("counters span");
    let c_span_attrs = attr_map(&c_span.attributes);
    let c_log = logs
        .iter()
        .find(|l| l.event_name == "gen_ai.chat.counters")
        .expect("counters log");
    let c_log_attrs = attr_map(&c_log.attributes);
    for (key, expected) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().zip(expected_counts) {
        assert_eq!(
            c_span_attrs.get(*key),
            Some(&&ProtoAnyValue::IntValue(expected)),
            "span counter mismatch for '{key}'"
        );
        assert_eq!(
            c_log_attrs.get(*key),
            Some(&&ProtoAnyValue::IntValue(expected)),
            "log counter mismatch for '{key}'"
        );
    }
    assert_eq!(
        c_span_attrs.get("gen_ai.provider.name"),
        Some(&&ProtoAnyValue::StringValue("acme".to_owned()))
    );
    assert_eq!(
        c_log_attrs.get("gen_ai.request.model"),
        Some(&&ProtoAnyValue::StringValue("model-a".to_owned()))
    );

    // Assert all non-integer counter variants redacted on spans and logs.
    for name in [
        "gen_ai.bad.float",
        "gen_ai.bad.negative",
        "gen_ai.bad.string",
        "gen_ai.bad.bool",
    ] {
        let span = spans
            .iter()
            .find(|s| s.name == name)
            .expect("bad value span");
        assert_eq!(
            attr_map(&span.attributes).get("gen_ai.usage.input_tokens"),
            Some(&&redacted),
            "span {name} must redact"
        );
        let log = logs
            .iter()
            .find(|l| l.event_name == name)
            .expect("bad value log");
        assert_eq!(
            attr_map(&log.attributes).get("gen_ai.usage.input_tokens"),
            Some(&&redacted),
            "log {name} must redact"
        );
    }

    // Assert wrong-case and broad token keys redacted on span and log.
    let bk_span = spans
        .iter()
        .find(|s| s.name == "gen_ai.bad.keys")
        .expect("bad keys span");
    let bk_span_attrs = attr_map(&bk_span.attributes);
    let bk_log = logs
        .iter()
        .find(|l| l.event_name == "gen_ai.bad.keys")
        .expect("bad keys log");
    let bk_log_attrs = attr_map(&bk_log.attributes);
    for key in bad_token_keys {
        assert_eq!(bk_span_attrs.get(key), Some(&&redacted));
        assert_eq!(bk_log_attrs.get(key), Some(&&redacted));
    }

    // Assert all 18 exact + 15 prefixed + separator-variant GenAI sensitive keys redact on span and log.
    let sens_span = spans
        .iter()
        .find(|s| s.name == "gen_ai.sensitive.all")
        .expect("sensitive span");
    let sens_span_attrs = attr_map(&sens_span.attributes);
    let sens_log = logs
        .iter()
        .find(|l| l.event_name == "gen_ai.sensitive.all")
        .expect("sensitive log");
    let sens_log_attrs = attr_map(&sens_log.attributes);
    for key in &sensitive_keys {
        assert_eq!(
            sens_span_attrs.get(key.as_str()),
            Some(&&redacted),
            "span key '{key}' must redact"
        );
        assert_eq!(
            sens_log_attrs.get(key.as_str()),
            Some(&&redacted),
            "log key '{key}' must redact"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_scrub_keys_override_genai_token_counters_over_otlp_http() {
    let receiver = Receiver::start().await.expect("start loopback receiver");
    let mut cfg = loopback_none_config(receiver.addr());
    cfg.extra_scrub_keys = vec![
        "gen_ai.usage.input_tokens".to_owned(),
        "GEN_AI.USAGE.OUTPUT_TOKENS".to_owned(),
    ];
    let guard = oxi_telemetry::init(&cfg).expect("init OTLP HTTP telemetry");
    let providers = guard.otlp_providers().expect("active OTLP providers");
    let tracer = providers
        .tracer_provider
        .as_ref()
        .expect("tracer provider")
        .tracer("genai-override-tracer");
    let logger = providers
        .logger_provider
        .as_ref()
        .expect("logger provider")
        .logger("genai-override-logger");

    let mut span = tracer.span_builder("gen_ai.override").start(&tracer);
    span.set_attribute(KeyValue::new("gen_ai.usage.input_tokens", 120_i64));
    span.set_attribute(KeyValue::new("gen_ai.usage.output_tokens", 42_i64));
    span.set_attribute(KeyValue::new("gen_ai.request.max_tokens", 512_i64));
    span.end();

    let mut rec = logger.create_log_record();
    rec.set_event_name("gen_ai.override");
    rec.add_attribute("gen_ai.usage.input_tokens", AnyValue::Int(120));
    rec.add_attribute("gen_ai.usage.output_tokens", AnyValue::Int(42));
    rec.add_attribute("gen_ai.request.max_tokens", AnyValue::Int(512));
    logger.emit(rec);

    guard.shutdown().await;

    let received = receiver.received();
    let redacted = ProtoAnyValue::StringValue("[REDACTED]".to_owned());

    let spans = decode_spans(&received);
    let span = spans
        .iter()
        .find(|s| s.name == "gen_ai.override")
        .expect("override span");
    let s_attrs = attr_map(&span.attributes);
    assert_eq!(s_attrs.get("gen_ai.usage.input_tokens"), Some(&&redacted));
    assert_eq!(s_attrs.get("gen_ai.usage.output_tokens"), Some(&&redacted));
    assert_eq!(
        s_attrs.get("gen_ai.request.max_tokens"),
        Some(&&ProtoAnyValue::IntValue(512))
    );

    let logs = decode_logs(&received);
    let log = logs
        .iter()
        .find(|l| l.event_name == "gen_ai.override")
        .expect("override log");
    let l_attrs = attr_map(&log.attributes);
    assert_eq!(l_attrs.get("gen_ai.usage.input_tokens"), Some(&&redacted));
    assert_eq!(l_attrs.get("gen_ai.usage.output_tokens"), Some(&&redacted));
    assert_eq!(
        l_attrs.get("gen_ai.request.max_tokens"),
        Some(&&ProtoAnyValue::IntValue(512))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn none_profile_sanitizes_and_caps_span_links_over_otlp_http() {
    let receiver = Receiver::start().await.expect("start loopback receiver");
    let mut cfg = loopback_none_config(receiver.addr());
    if let Some(otlp) = cfg.otlp.as_mut() {
        otlp.enable_logs = false;
    }
    let guard = oxi_telemetry::init(&cfg).expect("init OTLP HTTP telemetry");
    let tracer = guard
        .otlp_providers()
        .expect("active OTLP providers")
        .tracer_provider
        .as_ref()
        .expect("tracer provider")
        .tracer("span-links-tracer");

    let mut links = Vec::with_capacity(21);
    let invalid_state =
        TraceState::from_key_value([("vendor", "LINK_STATE_CANARY_INVALID")]).expect("trace state");
    links.push(Link::new(
        SpanContext::new(
            TraceId::INVALID,
            SpanId::from_bytes([0xAA; 8]),
            TraceFlags::SAMPLED,
            true,
            invalid_state,
        ),
        vec![KeyValue::new("gen_ai.prompt", "LINK_SECRET_CANARY_INVALID")],
        0,
    ));

    let mut expected_valid = Vec::with_capacity(20);
    for idx in 1_u8..=20 {
        let tid = TraceId::from_bytes([idx; 16]);
        let sid = SpanId::from_bytes([idx; 8]);
        let state = TraceState::from_key_value([("vendor", format!("LINK_STATE_CANARY_{idx}"))])
            .expect("trace state");
        let ctx = SpanContext::new(tid, sid, TraceFlags::SAMPLED, true, state);
        links.push(Link::new(
            ctx,
            vec![KeyValue::new(
                "gen_ai.prompt",
                format!("LINK_SECRET_CANARY_{idx}"),
            )],
            0,
        ));
        expected_valid.push((tid.to_bytes().to_vec(), sid.to_bytes().to_vec()));
    }

    let mut span = tracer
        .span_builder("workflow.fan_in")
        .with_links(links)
        .start(&tracer);
    span.end();

    // `opentelemetry_sdk` drops `SpanContext::NONE` at span creation before `on_end`, so 20
    // valid links reach `ProjectingSpanProcessor`, which retains `MAX_SANITIZED_SPAN_LINKS` (16)
    // and strips the 4 excess links. Direct `SpanData` invalid-link dropping is covered by unit
    // tests on `project_span_data`.
    let counters = guard.otlp_counters().expect("otlp counters");
    assert_eq!(
        counters.links_stripped, 4,
        "4 excess valid links must be counted in links_stripped"
    );

    guard.shutdown().await;

    let received = receiver.received();
    for req in &received {
        let raw = String::from_utf8_lossy(&req.body);
        assert!(
            !raw.contains("LINK_SECRET_CANARY"),
            "link attribute canary leaked on wire"
        );
        assert!(
            !raw.contains("LINK_STATE_CANARY"),
            "link trace_state canary leaked on wire"
        );
    }

    let spans = decode_spans(&received);
    let fan_in = spans
        .iter()
        .find(|s| s.name == "workflow.fan_in")
        .expect("workflow.fan_in span");
    assert_eq!(fan_in.links.len(), MAX_SANITIZED_SPAN_LINKS);
    assert_eq!(fan_in.dropped_links_count, 4);

    for (link, (expected_tid, expected_sid)) in fan_in
        .links
        .iter()
        .zip(expected_valid.iter().take(MAX_SANITIZED_SPAN_LINKS))
    {
        assert_eq!(&link.trace_id, expected_tid);
        assert_eq!(&link.span_id, expected_sid);
        assert!(link.attributes.is_empty());
        assert!(link.trace_state.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimized_and_strict_profiles_strip_all_genai_attributes_and_span_links_over_otlp_http() {
    for compliance in [ComplianceProfile::Minimized, ComplianceProfile::Strict] {
        let receiver = Receiver::start().await.expect("start loopback receiver");
        let cfg = loopback_isolated_config(receiver.addr(), compliance);
        let guard = oxi_telemetry::init(&cfg).expect("init strict/minimized OTLP HTTP telemetry");
        let providers = guard.otlp_providers().expect("active OTLP providers");
        let tracer = providers
            .tracer_provider
            .as_ref()
            .expect("tracer provider")
            .tracer("strict-genai-tracer");
        let logger = providers
            .logger_provider
            .as_ref()
            .expect("logger provider")
            .logger("strict-genai-logger");

        let state =
            TraceState::from_key_value([("vendor", "STRICT_LINK_STATE_CANARY")]).expect("state");
        let links: Vec<Link> = (1_u8..=3)
            .map(|idx| {
                let ctx = SpanContext::new(
                    TraceId::from_bytes([idx; 16]),
                    SpanId::from_bytes([idx; 8]),
                    TraceFlags::SAMPLED,
                    true,
                    state.clone(),
                );
                Link::new(
                    ctx,
                    vec![KeyValue::new(
                        "gen_ai.prompt",
                        format!("STRICT_LINK_SECRET_CANARY_{idx}"),
                    )],
                    0,
                )
            })
            .collect();

        let mut span = tracer
            .span_builder("gen_ai.strict.check")
            .with_links(links)
            .start(&tracer);
        span.set_attribute(KeyValue::new("service_alias", "genai-strict-svc"));
        for (idx, key) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().enumerate() {
            span.set_attribute(KeyValue::new(*key, (idx as i64) + 10));
        }
        for key in [
            "gen_ai.prompt",
            "gen_ai.conversation.id",
            "gen_ai.realtime_session.id",
            "gen_ai.input.messages",
            "gen_ai.input.messages_ref.0",
            "gen-ai:output/messages_ref-0",
            "gen_ai.system_instructions_ref.0",
            "gen_ai.tool.call.arguments.0",
        ] {
            span.set_attribute(KeyValue::new(key, "STRICT_GENAI_SECRET_CANARY"));
        }
        span.end();

        let mut rec = logger.create_log_record();
        rec.add_attribute("service_alias", AnyValue::String("genai-strict-svc".into()));
        for (idx, key) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().enumerate() {
            rec.add_attribute(*key, AnyValue::Int((idx as i64) + 10));
        }
        rec.add_attribute(
            "gen_ai.prompt",
            AnyValue::String("STRICT_GENAI_SECRET_CANARY".into()),
        );
        rec.add_attribute(
            "gen_ai.conversation.id",
            AnyValue::String("STRICT_GENAI_SECRET_CANARY".into()),
        );
        logger.emit(rec);

        let counters = guard.otlp_counters().expect("otlp counters");
        assert_eq!(
            counters.links_stripped, 3,
            "all valid links must be stripped under {compliance}"
        );

        guard.shutdown().await;

        let received = receiver.received();
        for req in &received {
            let raw = String::from_utf8_lossy(&req.body);
            assert!(
                !raw.contains("STRICT_GENAI_SECRET_CANARY"),
                "GenAI secret leaked under {compliance}"
            );
            assert!(
                !raw.contains("STRICT_LINK_SECRET_CANARY"),
                "link attribute leaked under {compliance}"
            );
            assert!(
                !raw.contains("STRICT_LINK_STATE_CANARY"),
                "link trace_state leaked under {compliance}"
            );
        }

        let spans = decode_spans(&received);
        let exported_span = spans
            .iter()
            .find(|s| s.attributes.iter().any(|kv| kv.key == "service_alias"))
            .expect("projected span");
        assert!(
            exported_span.links.is_empty(),
            "span.links must be empty under {compliance}"
        );
        assert!(
            exported_span.attributes.iter().all(|kv| {
                let lower = kv.key.to_ascii_lowercase();
                !lower.starts_with("gen_ai") && !lower.starts_with("gen-ai")
            }),
            "zero gen_ai / separator-variant span attributes may export under {compliance}"
        );
        assert_eq!(
            exported_span.attributes.len(),
            1,
            "only allowlisted service_alias span attribute may export under {compliance}"
        );
        assert_eq!(
            attr_map(&exported_span.attributes).get("service_alias"),
            Some(&&ProtoAnyValue::StringValue("genai-strict-svc".to_owned()))
        );

        let logs = decode_logs(&received);
        let exported_log = logs
            .iter()
            .find(|l| l.attributes.iter().any(|kv| kv.key == "service_alias"))
            .expect("projected log");
        assert!(
            exported_log.attributes.iter().all(|kv| {
                let lower = kv.key.to_ascii_lowercase();
                !lower.starts_with("gen_ai") && !lower.starts_with("gen-ai")
            }),
            "zero gen_ai / separator-variant log attributes may export under {compliance}"
        );
        assert_eq!(
            exported_log.attributes.len(),
            1,
            "only allowlisted service_alias log attribute may export under {compliance}"
        );
        assert_eq!(
            attr_map(&exported_log.attributes).get("service_alias"),
            Some(&&ProtoAnyValue::StringValue("genai-strict-svc".to_owned()))
        );
    }
}
