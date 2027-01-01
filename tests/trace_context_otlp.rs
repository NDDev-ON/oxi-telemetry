#![cfg(feature = "otlp")]

//! Integration tests for transport-agnostic W3C `traceparent` extraction, remote parent
//! attachment, active-span readback, and sanitized span links over OTLP/HTTP protobuf without
//! requiring the `axum` feature.

mod support {
    pub mod receiver;
}

use std::sync::Arc;
use std::time::Duration;

use opentelemetry::trace::{
    Span as _, SpanContext, SpanId, TraceId, TraceState, Tracer as _, TracerProvider as _,
};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use oxi_telemetry::trace_context::{TRACEPARENT_HEADER_NAME, TraceParent};
use oxi_telemetry::{
    AllowlistProjection, ComplianceProfile, OtlpConfig, OtlpServiceIdentity, TelemetryConfig,
    TelemetryPerimeter, build_otlp_providers_with_endpoints,
};
use prost::Message as _;
use support::receiver::Receiver;
use tracing_subscriber::layer::SubscriberExt as _;

#[tokio::test]
async fn worker_traceparent_propagates_remote_parent_and_sanitized_link_without_axum() {
    let collector = Receiver::start().await.expect("start loopback collector");

    let mut otlp = OtlpConfig::http_protobuf(format!("http://{}", collector.addr()));
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = Duration::from_secs(3);
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.enable_traces = true;
    otlp.enable_logs = false;
    otlp.enable_metrics = false;

    let mut cfg = TelemetryConfig::offline(
        "async-worker",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    cfg.build = "0.1.0".to_owned();
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);

    let plan = cfg.validate().expect("loopback OTLP config validates");
    let mut providers = build_otlp_providers_with_endpoints(
        cfg.otlp.as_ref().expect("otlp config"),
        plan.validated_otlp_endpoints
            .as_ref()
            .expect("validated endpoints"),
        plan.compliance,
        Arc::new(AllowlistProjection::new(plan.scrubber)),
        OtlpServiceIdentity {
            service_alias: "async-worker",
            build: "0.1.0",
            slot: None,
            release_digest: None,
        },
    )
    .expect("build OTLP providers");

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent_span_id = "00f067aa0ba902b7";
    let incoming_headers: Vec<(&str, Vec<u8>)> = vec![
        (
            "TraceParent",
            format!("00-{parent_trace_id}-{parent_span_id}-01").into_bytes(),
        ),
        ("tracestate", b"vendor=stateCanary123".to_vec()),
        ("baggage", b"tenant=baggageCanary456".to_vec()),
        ("authorization", b"Bearer authCanary789".to_vec()),
    ];

    let parent = TraceParent::extract_unique(incoming_headers)
        .expect("unique valid traceparent extracts cleanly");
    assert_eq!(parent.trace_id(), parent_trace_id);
    assert_eq!(parent.span_id(), parent_span_id);
    assert_eq!(parent.trace_flags(), 0x01);
    assert!(parent.is_sampled());
    assert_eq!(
        parent.to_traceparent(),
        format!("00-{parent_trace_id}-{parent_span_id}-01")
    );

    let child_context = {
        let otel_tracer = providers
            .tracer_provider
            .as_ref()
            .expect("tracer provider")
            .tracer("async-worker");
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(otel_tracer));
        let _guard = tracing::subscriber::set_default(subscriber);

        let span = tracing::info_span!(parent: None, "worker.job");
        assert!(
            parent.attach_remote_parent(&span),
            "remote parent attaches to unstarted tracing span"
        );

        let active =
            TraceParent::from_active_span(&span).expect("active local span context is readable");
        assert_eq!(active.trace_id(), parent.trace_id());
        assert_ne!(active.span_id(), parent.span_id());
        assert!(active.is_sampled());
        assert_eq!(
            TraceParent::parse(&active.to_traceparent()),
            Some(active.clone())
        );

        span.in_scope(|| {
            tracing::info!("worker job completed");
        });
        drop(span);
        active
    };

    {
        let link = parent
            .to_sanitized_link()
            .expect("sanitized link from valid traceparent");
        assert!(link.attributes.is_empty());
        assert_eq!(*link.span_context.trace_state(), TraceState::default());

        let link_tracer = providers
            .tracer_provider
            .as_ref()
            .expect("tracer provider")
            .tracer("async-worker");
        let mut linked_span = link_tracer
            .span_builder("worker.follow_up")
            .with_links(vec![link])
            .start(&link_tracer);
        linked_span.end();
    }

    providers.shutdown_async().await;

    let received = collector.received();
    assert!(
        received.iter().any(|req| req.path == "/v1/traces"),
        "expected /v1/traces OTLP export; got {:?}",
        received.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
    );

    let mut exported_spans = Vec::new();
    for req in &received {
        for forbidden in [
            "stateCanary123",
            "baggageCanary456",
            "authCanary789",
            "tracestate",
            "baggage",
            "authorization",
        ] {
            assert!(
                !req.body
                    .windows(forbidden.len())
                    .any(|window| window.eq_ignore_ascii_case(forbidden.as_bytes())),
                "forbidden carrier data '{forbidden}' appeared on OTLP wire"
            );
        }

        if req.path == "/v1/traces" {
            let export = ExportTraceServiceRequest::decode(req.body.as_slice())
                .expect("decode OTLP traces protobuf");
            exported_spans.extend(
                export
                    .resource_spans
                    .into_iter()
                    .flat_map(|rs| rs.scope_spans)
                    .flat_map(|ss| ss.spans),
            );
        }
    }

    let expected_parent_trace = TraceId::from_hex(parent_trace_id)
        .expect("parent trace id")
        .to_bytes();
    let expected_parent_span = SpanId::from_hex(parent_span_id)
        .expect("parent span id")
        .to_bytes();
    let expected_child_span = SpanId::from_hex(child_context.span_id())
        .expect("child span id")
        .to_bytes();

    let child_span = exported_spans
        .iter()
        .find(|s| s.name == "worker.job")
        .expect("exported worker.job child span");
    assert_eq!(child_span.trace_id, expected_parent_trace);
    assert_eq!(child_span.span_id, expected_child_span);
    assert_eq!(child_span.parent_span_id, expected_parent_span);
    assert!(child_span.trace_state.is_empty());

    let linked_span = exported_spans
        .iter()
        .find(|s| s.name == "worker.follow_up")
        .expect("exported worker.follow_up linked span");
    assert_eq!(linked_span.links.len(), 1);
    let wire_link = &linked_span.links[0];
    assert_eq!(wire_link.trace_id, expected_parent_trace);
    assert_eq!(wire_link.span_id, expected_parent_span);
    assert!(wire_link.attributes.is_empty());
    assert!(wire_link.trace_state.is_empty());
}

#[test]
fn traceparent_negative_vectors_fail_closed() {
    let valid = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_vec();

    // Duplicate valid headers fail closed.
    let duplicate_valid: Vec<(&str, Vec<u8>)> = vec![
        (TRACEPARENT_HEADER_NAME, valid.clone()),
        ("TRACEPARENT", valid.clone()),
    ];
    assert!(TraceParent::extract_unique(duplicate_valid).is_none());

    // Valid + malformed duplicate fails closed.
    let duplicate_malformed: Vec<(&str, Vec<u8>)> = vec![
        (TRACEPARENT_HEADER_NAME, valid.clone()),
        (TRACEPARENT_HEADER_NAME, b"malformed".to_vec()),
    ];
    assert!(TraceParent::extract_unique(duplicate_malformed).is_none());

    // Valid + invalid UTF-8 duplicate fails closed.
    let duplicate_invalid_utf8: Vec<(&str, Vec<u8>)> = vec![
        (TRACEPARENT_HEADER_NAME, valid),
        ("Traceparent", vec![0xff, 0xfe, 0x80]),
    ];
    assert!(TraceParent::extract_unique(duplicate_invalid_utf8).is_none());

    // Single invalid UTF-8 header fails closed.
    let single_invalid_utf8: Vec<(&str, Vec<u8>)> =
        vec![(TRACEPARENT_HEADER_NAME, vec![0xc3, 0x28])];
    assert!(TraceParent::extract_unique(single_invalid_utf8).is_none());

    // All-zero trace ID, all-zero span ID, and version ff fail closed.
    for rejected in [
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "FF-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    ] {
        let headers: Vec<(&str, Vec<u8>)> =
            vec![(TRACEPARENT_HEADER_NAME, rejected.as_bytes().to_vec())];
        assert!(
            TraceParent::extract_unique(headers).is_none(),
            "expected fail-closed None for '{rejected}'"
        );
    }

    // Invalid SpanContext and spans without an OpenTelemetry layer fail closed.
    assert!(TraceParent::from_span_context(&SpanContext::NONE).is_none());
    let valid_tp = TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .expect("valid TraceParent");
    let _subscriber = tracing::subscriber::set_default(tracing_subscriber::registry());
    let unbacked_span = tracing::info_span!("worker.unbacked");
    assert!(!valid_tp.attach_remote_parent(&unbacked_span));
    assert!(TraceParent::from_active_span(&unbacked_span).is_none());
}
