#![cfg(all(feature = "otlp", feature = "sentry", feature = "axum"))]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::routing::get;
use http::{Request, StatusCode};
use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::{
    Link, SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
};
use opentelemetry::{Context as OtelContext, InstrumentationScope, KeyValue};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogProcessor, SdkLogRecord, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider, Temporality};
use opentelemetry_sdk::trace::{Span, SpanData, SpanEvents, SpanLinks, SpanProcessor};
use oxi_telemetry::{
    AllowedDestination, AllowlistProjection, ComplianceProfile, CronCheckIn, CronCheckInStatus,
    DestinationKind, DroppedSignalCounters, OtlpConfig, OtlpServiceIdentity,
    ProjectingLogProcessor, ProjectingMetricExporter, ProjectingSpanProcessor, REQUEST_ID_HEADER,
    ResidencyRegion, ScrubProfile, Scrubber, SentryConfig, TRACEPARENT_HEADER, TelemetryError,
    TelemetryHttpLayer, TelemetryPerimeter, TraceContextHeaders, build_allowlist_metric_view,
    build_otel_resource, build_otlp_providers, init_sentry_client, project_sentry_event,
    send_cron_checkin, validate_destination_with_proxy_env,
};
use sentry::protocol::{
    Breadcrumb, Context as SentryContext, Event, Exception, Frame, Map as SentryMap,
    Request as SentryRequest, Stacktrace, Thread, User, Value as SentryValue,
};
use tower::ServiceExt as _;

#[derive(Debug, Default)]
struct CapturingSpanProcessor {
    spans: Arc<Mutex<Vec<SpanData>>>,
}

impl SpanProcessor for CapturingSpanProcessor {
    fn on_start(&self, _span: &mut Span, _cx: &OtelContext) {}

    fn on_end(&self, span: SpanData) {
        if let Ok(mut guard) = self.spans.lock() {
            guard.push(span);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct CapturingLogProcessor {
    event_names: Arc<Mutex<Vec<String>>>,
    targets: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<String>>>,
    attrs: Arc<Mutex<Vec<(String, String)>>>,
}

impl LogProcessor for CapturingLogProcessor {
    fn emit(&self, data: &mut SdkLogRecord, _instrumentation: &InstrumentationScope) {
        if let Some(name) = data.event_name()
            && let Ok(mut names) = self.event_names.lock()
        {
            names.push(name.to_owned());
        }
        if let Some(target) = data.target()
            && let Ok(mut targets) = self.targets.lock()
        {
            targets.push(target.as_ref().to_owned());
        }
        if let Some(AnyValue::String(s)) = data.body()
            && let Ok(mut bodies) = self.bodies.lock()
        {
            bodies.push(s.as_str().to_owned());
        }
        if let Ok(mut out) = self.attrs.lock() {
            for (k, v) in data.attributes_iter() {
                let v_str = match v {
                    AnyValue::String(s) => s.as_str().to_owned(),
                    other => format!("{other:?}"),
                };
                out.push((k.as_str().to_owned(), v_str));
            }
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}

type CapturedAttrBatches = Arc<Mutex<Vec<Vec<(String, String)>>>>;

#[derive(Debug, Default)]
struct CapturingMetricExporter {
    exported_attrs: CapturedAttrBatches,
    exemplar_count: Arc<Mutex<usize>>,
}

impl PushMetricExporter for CapturingMetricExporter {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        if let (Ok(mut attrs_out), Ok(mut ex_count)) =
            (self.exported_attrs.lock(), self.exemplar_count.lock())
        {
            for sm in metrics.scope_metrics() {
                for m in sm.metrics() {
                    if let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() {
                        for dp in sum.data_points() {
                            *ex_count += dp.exemplars().count();
                            let mut pairs: Vec<(String, String)> = dp
                                .attributes()
                                .map(|kv| {
                                    (kv.key.as_str().to_owned(), kv.value.as_str().into_owned())
                                })
                                .collect();
                            pairs.sort();
                            attrs_out.push(pairs);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }

    fn temporality(&self) -> Temporality {
        Temporality::Cumulative
    }
}

#[test]
fn otlp_span_processor_scrubs_pd_strips_links_and_enforces_allowlist() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let counters = Arc::new(DroppedSignalCounters::default());
    let sink = CapturingSpanProcessor::default();
    let captured = Arc::clone(&sink.spans);

    let processor = ProjectingSpanProcessor::new(projection, true, Arc::clone(&counters), sink);

    let span_ctx = SpanContext::new(
        TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").expect("trace id"),
        SpanId::from_hex("00f067aa0ba902b7").expect("span id"),
        TraceFlags::SAMPLED,
        false,
        TraceState::default(),
    );

    let mut links = SpanLinks::default();
    links.links.push(Link::new(
        span_ctx.clone(),
        vec![KeyValue::new("secret_link", "Bearer linkedSecret123")],
        0,
    ));

    let span = SpanData {
        span_context: span_ctx,
        parent_span_id: SpanId::INVALID,
        parent_span_is_remote: false,
        span_kind: SpanKind::Server,
        name: Cow::Owned("GET /users card=4000-0000-0000-0002 Bearer topSecretTok".to_owned()),
        start_time: SystemTime::now(),
        end_time: SystemTime::now(),
        attributes: vec![
            KeyValue::new("service_alias", "billing-api"),
            KeyValue::new("route_template", "/v1/orders/{id}"),
            KeyValue::new("method", "GET"),
            KeyValue::new("status_class", "5xx"),
            KeyValue::new("user.card", "4000-0000-0000-0002"),
            KeyValue::new(
                "http.url",
                "https://api.tenant-a.example/orders/123456789012?token=leak",
            ),
            KeyValue::new(
                "db.statement",
                "SELECT * FROM users WHERE email='ops@example.invalid'",
            ),
        ],
        dropped_attributes_count: 0,
        events: SpanEvents::default(),
        links,
        status: Status::Error {
            description: Cow::Owned(
                "failed for passport=DOC-99887766 phone +44 (20) 7946-0958".to_owned(),
            ),
        },
        instrumentation_scope: InstrumentationScope::default(),
    };

    processor.on_end(span);

    let recorded = captured.lock().expect("lock");
    assert_eq!(recorded.len(), 1);
    let out = &recorded[0];

    assert!(out.links.links.is_empty(), "span links must be stripped");

    let attr_keys: Vec<&str> = out.attributes.iter().map(|kv| kv.key.as_str()).collect();
    assert_eq!(
        attr_keys,
        vec!["service_alias", "route_template", "method", "status_class"]
    );

    assert_eq!(out.name.as_ref(), "[REDACTED_FREE_TEXT]");
    assert_eq!(
        out.status,
        Status::Error {
            description: Cow::Borrowed("[REDACTED_FREE_TEXT]"),
        }
    );
    let summary = format!("{} {:?}", out.name, out.status);
    for canary in ["4000-0000", "topSecretTok", "DOC-99887766", "7946-0958"] {
        assert!(
            !summary.contains(canary),
            "canary '{canary}' leaked in span: {summary}"
        );
    }

    let snap = counters.snapshot();
    assert_eq!(snap.spans_processed, 1);
    assert_eq!(snap.links_stripped, 1);
    assert_eq!(snap.attributes_stripped, 3);
}

#[test]
fn otlp_log_processor_reconstructs_clean_log_record_and_scrubs_canaries() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let counters = Arc::new(DroppedSignalCounters::default());
    let sink = CapturingLogProcessor::default();
    let event_names = Arc::clone(&sink.event_names);
    let targets = Arc::clone(&sink.targets);
    let bodies = Arc::clone(&sink.bodies);
    let attrs = Arc::clone(&sink.attrs);

    let processor = ProjectingLogProcessor::new(projection, true, Arc::clone(&counters), sink);
    let provider = SdkLoggerProvider::builder()
        .with_log_processor(processor)
        .build();
    let logger = provider.logger("test-logger");

    let mut rec = logger.create_log_record();
    rec.set_event_name("customer ops@example.invalid");
    rec.set_target("catalog::reader::ops@example.invalid");
    rec.set_body(AnyValue::String(
        "card=4000-0000-0000-0002 Bearer secretToken999".into(),
    ));
    rec.add_attribute("service_alias", AnyValue::String("catalog-api".into()));
    rec.add_attribute("error_category", AnyValue::String("database".into()));
    rec.add_attribute("full_name", AnyValue::String("Alex Sample".into()));
    rec.add_attribute("cookie", AnyValue::String("sid=topsecret".into()));
    logger.emit(rec);

    let recorded_names = event_names.lock().expect("lock names");
    assert_eq!(recorded_names.as_slice(), &["[REDACTED_EVENT]".to_owned()]);
    let recorded_targets = targets.lock().expect("lock targets");
    assert!(!recorded_targets[0].contains("ops@example.invalid"));

    let recorded_bodies = bodies.lock().expect("lock bodies");
    assert_eq!(recorded_bodies.len(), 1);
    assert_eq!(recorded_bodies[0], "[REDACTED_FREE_TEXT]");

    let recorded_attrs = attrs.lock().expect("lock attrs");
    assert_eq!(
        recorded_attrs.as_slice(),
        &[
            ("service_alias".to_owned(), "catalog-api".to_owned()),
            ("error_category".to_owned(), "database".to_owned()),
        ]
    );
    assert_eq!(counters.snapshot().attributes_stripped, 2);
}

#[test]
fn sentry_before_send_strips_user_host_fingerprint_cookies_panic_locals_and_scrubs_secrets() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = AllowlistProjection::new(scrubber.clone());
    let token_canary = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");

    let mut frame_vars = SentryMap::new();
    frame_vars.insert(
        "card_local".to_owned(),
        SentryValue::String("4000-0000-0000-0002".to_owned()),
    );
    frame_vars.insert(
        "db_pass".to_owned(),
        SentryValue::String("hunter2Secret".to_owned()),
    );

    let mut req_headers = SentryMap::new();
    req_headers.insert("authorization".to_owned(), "Bearer rawAuthTok".to_owned());

    let mut extra = SentryMap::new();
    extra.insert(
        "tax_id".to_owned(),
        SentryValue::String("TAX-0000000000".to_owned()),
    );
    extra.insert(
        "service_alias".to_owned(),
        SentryValue::String("auth-api".to_owned()),
    );

    let mut ctx_map = SentryMap::new();
    ctx_map.insert(
        "full_name".to_owned(),
        SentryValue::String("Alex Sample".to_owned()),
    );

    let mut thread_vars = SentryMap::new();
    thread_vars.insert(
        "thread_card".to_owned(),
        SentryValue::String("4000-0000-0000-0002".to_owned()),
    );
    let thread_frame = Frame {
        abs_path: Some("/app/src/worker.rs".to_owned()),
        context_line: Some("let secret = \"threadSecret999\";".to_owned()),
        vars: thread_vars,
        ..Frame::default()
    };

    let mut event = Event {
        server_name: Some(Cow::Borrowed("internal-host-01.example.invalid")),
        message: Some("panic for card 4000-0000-0000-0002 passport=DOC-99887766".to_owned()),
        transaction: Some("/v1/users/123456789012?token=abc".to_owned()),
        fingerprint: Cow::Owned(vec![
            Cow::Borrowed("{{ default }}"),
            Cow::Borrowed("Alex Sample 4000-0000-0000-0002"),
        ]),
        user: Some(User {
            id: Some("user_42".to_owned()),
            email: Some("user@example.invalid".to_owned()),
            ..User::default()
        }),
        request: Some(SentryRequest {
            url: Some(
                "https://192.168.10.5/v1/users/0000000000?token=abc123"
                    .parse()
                    .expect("url"),
            ),
            cookies: Some("session=rawCookieVal".to_owned()),
            query_string: Some("token=abc123".to_owned()),
            data: Some("{\"passport\":\"DOC-99887766\"}".to_owned()),
            headers: req_headers,
            ..SentryRequest::default()
        }),
        extra,
        ..Event::default()
    };
    event.threads.values.push(Thread {
        name: Some("worker-user@example.invalid".to_owned()),
        stacktrace: Some(Stacktrace {
            frames: vec![thread_frame.clone()],
            ..Stacktrace::default()
        }),
        raw_stacktrace: Some(Stacktrace {
            frames: vec![thread_frame],
            ..Stacktrace::default()
        }),
        ..Thread::default()
    });
    event
        .tags
        .insert("service_alias".to_owned(), "auth-api".to_owned());
    event
        .tags
        .insert("route_template".to_owned(), "/v1/sessions/{id}".to_owned());
    event
        .tags
        .insert("raw_phone".to_owned(), "+44 (20) 7946-0958".to_owned());
    event
        .contexts
        .insert("custom".to_owned(), SentryContext::Other(ctx_map));
    event.breadcrumbs.values.push(Breadcrumb {
        message: Some("user Alex Sample logged in".to_owned()),
        ..Breadcrumb::default()
    });
    let mut exc_raw_vars = SentryMap::new();
    exc_raw_vars.insert(
        "raw_secret".to_owned(),
        SentryValue::String("excRawSecret999".to_owned()),
    );
    event.exception.values.push(Exception {
        ty: "CustomUserError".to_owned(),
        value: Some(format!("token={token_canary}")),
        stacktrace: Some(Stacktrace {
            frames: vec![Frame {
                abs_path: Some("/app/src/handler.rs".to_owned()),
                vars: frame_vars,
                ..Frame::default()
            }],
            ..Stacktrace::default()
        }),
        raw_stacktrace: Some(Stacktrace {
            frames: vec![Frame {
                abs_path: Some("/app/src/handler.rs".to_owned()),
                context_line: Some("let leaked = \"excRawSecret999\";".to_owned()),
                vars: exc_raw_vars,
                ..Frame::default()
            }],
            ..Stacktrace::default()
        }),
        ..Exception::default()
    });

    let sanitized = project_sentry_event(event.clone(), &projection, true).expect("event returned");
    assert!(sanitized.user.is_none());
    assert!(sanitized.server_name.is_none());
    assert_eq!(
        sanitized.fingerprint.as_ref(),
        &[Cow::Borrowed("{{ default }}")]
    );
    assert!(sanitized.breadcrumbs.values.is_empty());
    assert_eq!(sanitized.message.as_deref(), Some("[REDACTED_FREE_TEXT]"));
    assert_eq!(sanitized.transaction, None);
    let req = sanitized.request.as_ref().expect("request");
    assert!(req.cookies.is_none());
    assert!(req.data.is_none());
    assert!(req.query_string.is_none());
    assert!(req.headers.is_empty());
    assert_eq!(sanitized.exception.values[0].ty, "Error");
    assert_eq!(
        sanitized.exception.values[0].value.as_deref(),
        Some("[REDACTED_FREE_TEXT]")
    );
    assert!(
        sanitized.exception.values[0]
            .stacktrace
            .as_ref()
            .expect("st")
            .frames[0]
            .vars
            .is_empty()
    );
    assert!(
        sanitized.exception.values[0]
            .raw_stacktrace
            .as_ref()
            .expect("exc raw st")
            .frames[0]
            .vars
            .is_empty()
    );
    assert!(
        sanitized.exception.values[0]
            .raw_stacktrace
            .as_ref()
            .expect("exc raw st")
            .frames[0]
            .context_line
            .is_none()
    );
    assert!(
        sanitized.threads.values[0]
            .stacktrace
            .as_ref()
            .expect("thread st")
            .frames[0]
            .vars
            .is_empty()
    );
    assert!(
        sanitized.threads.values[0]
            .raw_stacktrace
            .as_ref()
            .expect("thread raw st")
            .frames[0]
            .context_line
            .is_none()
    );

    assert_eq!(
        sanitized.tags.get("service_alias").map(String::as_str),
        Some("auth-api")
    );
    assert_eq!(
        sanitized.tags.get("route_template").map(String::as_str),
        Some("/v1/sessions/{id}")
    );
    assert!(!sanitized.tags.contains_key("raw_phone"));

    let json = serde_json::to_string(&sanitized).expect("serialize");
    for canary in [
        "internal-host-01",
        "server_name",
        "fingerprint",
        "CustomUserError",
        "4000-0000",
        "hunter2Secret",
        "excRawSecret999",
        "threadSecret999",
        "rawAuthTok",
        "0000000000",
        "123456789012",
        "Alex Sample",
        "user@example.invalid",
        "rawCookieVal",
        "abc123",
        "DOC-99887766",
        "7946-0958",
        token_canary,
    ] {
        assert!(
            !json.contains(canary),
            "canary '{canary}' leaked in Sentry JSON: {json}"
        );
    }

    // Under non-strict compliance (`None` with `SecretsDefault`), server_name and unknown
    // exception types are STILL stripped/normalized, while custom fingerprints are scrubbed.
    let default_proj = AllowlistProjection::new(
        Scrubber::new(ScrubProfile::SecretsDefault).expect("default scrubber"),
    );
    let non_strict = project_sentry_event(event, &default_proj, false).expect("non-strict event");
    assert!(non_strict.server_name.is_none());
    assert_eq!(non_strict.exception.values[0].ty, "Error");
    assert_eq!(
        non_strict.fingerprint.as_ref(),
        &[
            Cow::Borrowed("{{ default }}"),
            Cow::Borrowed("Alex Sample 4000-0000-0000-0002"),
        ]
    );

    let valid_checkin = CronCheckIn {
        monitor_slug: "daily-digest".to_owned(),
        check_in_id: None,
        status: CronCheckInStatus::Ok,
        duration_secs: Some(1.25),
        environment: Some("production".to_owned()),
    };
    assert_eq!(
        send_cron_checkin(&valid_checkin, &scrubber).expect("noop"),
        None
    );

    let invalid_checkin = CronCheckIn {
        monitor_slug: "BAD SLUG WITH SPACES".to_owned(),
        check_in_id: None,
        status: CronCheckInStatus::Error,
        duration_secs: None,
        environment: None,
    };
    assert!(send_cron_checkin(&invalid_checkin, &scrubber).is_err());
}

#[tokio::test]
async fn axum_layer_propagates_traceparent_and_request_id_without_credentials_or_raw_uri() {
    let app = Router::new()
        .route(
            "/v1/orders/{id}",
            get(|ext: axum::Extension<TraceContextHeaders>| async move {
                format!("trace={}", ext.trace_id)
            }),
        )
        .layer(TelemetryHttpLayer::new("orders-api"));

    let incoming_trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let req = Request::builder()
        .method("GET")
        .uri("/v1/orders/123456789012?token=superSecretQuery")
        .header(
            TRACEPARENT_HEADER,
            format!("00-{incoming_trace}-00f067aa0ba902b7-01"),
        )
        .header(REQUEST_ID_HEADER, "req-test-001")
        .header("authorization", "Bearer leakNever")
        .header("cookie", "sid=secretCookie")
        .body(axum::body::Body::empty())
        .expect("build request");

    let resp = app.oneshot(req).await.expect("call router");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("req-test-001")
    );
    let tp = resp
        .headers()
        .get(&TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("traceparent echoed");
    assert!(tp.starts_with(&format!("00-{incoming_trace}-")), "tp={tp}");
    assert!(resp.headers().get("authorization").is_none());
    assert!(resp.headers().get("cookie").is_none());
}

#[test]
fn otlp_resource_is_empty_based_and_metrics_view_drops_unapproved_attributes() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let resource = build_otel_resource(
        OtlpServiceIdentity {
            service_alias: "billing-api",
            build: "1.0.0",
            slot: Some("blue"),
            release_digest: Some("sha256:abcd1234"),
        },
        &scrubber,
    );
    let mut keys: Vec<String> = resource
        .iter()
        .map(|(k, _)| k.as_str().to_owned())
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "deployment.slot",
            "service.name",
            "service.release_digest",
            "service.version",
        ],
        "Resource::builder_empty() must not pull ambient OTEL_RESOURCE_ATTRIBUTES or SDK defaults"
    );

    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let capture = CapturingMetricExporter::default();
    let exported_attrs = Arc::clone(&capture.exported_attrs);
    let exemplar_count = Arc::clone(&capture.exemplar_count);

    let guarded = ProjectingMetricExporter::new(projection, true, capture);
    let reader = PeriodicReader::builder(guarded)
        .with_interval(Duration::from_secs(60))
        .build();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(resource)
        .with_view(build_allowlist_metric_view())
        .build();

    let meter = provider.meter("billing-metrics");
    let counter = meter.u64_counter("http_requests_total").build();
    counter.add(
        1,
        &[
            KeyValue::new("service_alias", "billing-api"),
            KeyValue::new("status_class", "2xx"),
            KeyValue::new("user_card", "4000-0000-0000-0002"),
            KeyValue::new("client_ip", "10.0.0.42"),
            KeyValue::new("raw_path", "/v1/users/123456789012"),
        ],
    );
    provider.force_flush().expect("flush metrics");
    provider.shutdown().expect("shutdown metrics");

    let batches = exported_attrs.lock().expect("lock attrs");
    assert!(!batches.is_empty(), "at least one metric batch must export");
    for batch in batches.iter() {
        assert_eq!(
            batch,
            &vec![
                ("service_alias".to_owned(), "billing-api".to_owned()),
                ("status_class".to_owned(), "2xx".to_owned()),
            ]
        );
    }
    assert_eq!(*exemplar_count.lock().expect("lock exemplars"), 0);
}

#[test]
fn otlp_builder_without_tokio_runtime_and_mismatched_sentry_destination_fail_closed() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let region_a = ResidencyRegion::new("region-a").expect("region-a");
    let isolated_perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region_a.clone(),
        allowed_destinations: vec![AllowedDestination {
            destination_id: "tenant-a-otel".to_owned(),
            kind: DestinationKind::OtlpCollector,
            scheme: "https".to_owned(),
            host: "otel.tenant-a.example".to_owned(),
            port: Some(4317),
            region: region_a,
            operator_evidence: "policy-ref-001".to_owned(),
            project_binding: Some("tenant-a".to_owned()),
            is_shared_hub: false,
            allow_insecure_local_collector: false,
            performs_collection_storage: true,
        }],
        denied_hosts: Vec::new(),
    };
    let validated_otlp = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "https://otel.tenant-a.example:4317",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    )
    .expect("validated otlp");

    let no_rt_err = build_otlp_providers(
        &OtlpConfig::new("https://otel.tenant-a.example:4317"),
        &validated_otlp,
        ComplianceProfile::Strict,
        Arc::clone(&projection),
        OtlpServiceIdentity {
            service_alias: "catalog-api",
            build: "0.1.0",
            slot: None,
            release_digest: None,
        },
    )
    .err()
    .expect("build_otlp_providers without Tokio runtime must error cleanly");
    assert!(matches!(no_rt_err, TelemetryError::Init(_)));

    let sentry_err = init_sentry_client(
        &SentryConfig::new("https://0123456789abcdef0123456789abcdef@sentry.tenant-a.example/1"),
        &validated_otlp,
        ComplianceProfile::Strict,
        projection,
    )
    .err()
    .expect("mismatched ValidatedDestination must be rejected");
    assert!(matches!(sentry_err, TelemetryError::Perimeter(_)));
}
