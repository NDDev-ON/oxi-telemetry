#![cfg(feature = "otlp")]

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opentelemetry::KeyValue;
use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::{
    Link, Span as _, SpanContext, SpanId, TraceFlags, TraceId, TraceState, Tracer as _,
    TracerProvider as _,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsPartialSuccess, ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoAnyValue;
use oxi_telemetry::{
    AllowedDestination, AllowlistProjection, ComplianceProfile, DeploymentSlot, DestinationKind,
    OTLP_HTTP_CONTENT_TYPE_PROTOBUF, OtlpConfig, OtlpProtocol, OtlpServiceIdentity,
    ResidencyRegion, ScrubProfile, Scrubber, TelemetryConfig, TelemetryError, TelemetryPerimeter,
    build_otlp_providers, validate_destination_with_proxy_env,
};
use prost::Message as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    content_type: Option<String>,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct MockOtlpHttpState {
    requests: Arc<Mutex<Vec<CapturedHttpRequest>>>,
    responses: Arc<HashMap<String, Vec<u8>>>,
    notify: Arc<Notify>,
}

impl MockOtlpHttpState {
    fn with_responses(responses: HashMap<String, Vec<u8>>) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(responses),
            notify: Arc::new(Notify::new()),
        }
    }

    fn snapshot(&self) -> Vec<CapturedHttpRequest> {
        self.requests
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
    }

    fn has_paths(&self, required: &[&str]) -> bool {
        self.requests.lock().is_ok_and(|guard| {
            required
                .iter()
                .all(|path| guard.iter().any(|req| req.path == *path))
        })
    }

    async fn wait_for_paths(
        &self,
        required: &[&str],
        deadline: Duration,
    ) -> Result<Vec<CapturedHttpRequest>, String> {
        let start = Instant::now();
        loop {
            if self.has_paths(required) {
                return Ok(self.snapshot());
            }
            let Some(remaining) = deadline.checked_sub(start.elapsed()) else {
                return Err(format!(
                    "timed out after {deadline:?} waiting for paths {required:?}; received: {:?}",
                    self.snapshot()
                        .iter()
                        .map(|r| r.path.as_str())
                        .collect::<Vec<_>>()
                ));
            };
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(25)),
                self.notify.notified(),
            )
            .await;
        }
    }
}

fn parse_http_headers(header_bytes: &[u8]) -> (String, String, Option<String>, usize) {
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();

    let mut content_type = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(trimmed.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = trimmed.parse::<usize>().unwrap_or(0);
            }
        }
    }
    (method, path, content_type, content_length)
}

async fn read_one_http_request(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Option<CapturedHttpRequest> {
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let (method, path, content_type, content_length) = parse_http_headers(&buf[..header_end]);
    let total_needed = header_end + content_length;
    while buf.len() < total_needed {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = buf[header_end..total_needed].to_vec();
    buf.drain(..total_needed);
    Some(CapturedHttpRequest {
        method,
        path,
        content_type,
        body,
    })
}

async fn spawn_mock_otlp_http_server(
    state: MockOtlpHttpState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let conn_state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some(req) = read_one_http_request(&mut stream, &mut buf).await {
                    let resp_body = conn_state
                        .responses
                        .get(&req.path)
                        .cloned()
                        .unwrap_or_default();
                    if let Ok(mut guard) = conn_state.requests.lock() {
                        guard.push(req);
                    }
                    conn_state.notify.notify_waiters();

                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {OTLP_HTTP_CONTENT_TYPE_PROTOBUF}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        resp_body.len()
                    );
                    if stream.write_all(head.as_bytes()).await.is_err() {
                        break;
                    }
                    if !resp_body.is_empty() && stream.write_all(&resp_body).await.is_err() {
                        break;
                    }
                    if stream.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    Ok((addr, handle))
}

fn emit_all_three_signals(guard: &oxi_telemetry::TelemetryGuard) -> Result<(), String> {
    let providers = guard
        .otlp_providers()
        .ok_or_else(|| "missing active OTLP providers".to_owned())?;

    let logger_provider = providers
        .logger_provider
        .as_ref()
        .ok_or_else(|| "missing logger provider".to_owned())?;
    let logger = logger_provider.logger("otlp-http-test-logger");
    let mut rec = logger.create_log_record();
    rec.set_body(AnyValue::String(
        "eval completed Authorization: Bearer superSecretCanary99".into(),
    ));
    rec.add_attribute("tokens_in", AnyValue::Int(12450));
    rec.add_attribute("access_token", AnyValue::Int(456));
    logger.emit(rec);

    let tracer_provider = providers
        .tracer_provider
        .as_ref()
        .ok_or_else(|| "missing tracer provider".to_owned())?;
    let tracer = tracer_provider.tracer("otlp-http-test-tracer");
    let trace_id = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736")
        .map_err(|err| format!("trace id parse failed: {err}"))?;
    let span_id = SpanId::from_hex("00f067aa0ba902b7")
        .map_err(|err| format!("span id parse failed: {err}"))?;
    let link_ctx = SpanContext::new(
        trace_id,
        span_id,
        TraceFlags::SAMPLED,
        false,
        TraceState::default(),
    );
    let mut span = tracer
        .span_builder("llm.eval.run")
        .with_links(vec![Link::new(
            link_ctx,
            vec![KeyValue::new("secret_link", "Bearer linkedSecret")],
            0,
        )])
        .start(&tracer);
    span.set_attribute(KeyValue::new("tokens_out", 890_i64));
    span.set_attribute(KeyValue::new("api_token", "rawSecretToken"));
    span.end();

    let meter_provider = providers
        .meter_provider
        .as_ref()
        .ok_or_else(|| "missing meter provider".to_owned())?;
    let meter = meter_provider.meter("otlp-http-test-meter");
    let counter = meter.u64_counter("llm_eval_runs_total").build();
    counter.add(1, &[KeyValue::new("tokens_cached", 4000_i64)]);
    Ok(())
}

fn loopback_http_config(addr: SocketAddr, shutdown_timeout: Duration) -> TelemetryConfig {
    let mut otlp = OtlpConfig::http_protobuf(format!("http://{addr}"));
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = shutdown_timeout;
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.metrics_export_interval = Duration::from_secs(60);

    let mut cfg = TelemetryConfig::offline(
        "otlp-http-svc",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    cfg.build = "0.1.0".to_owned();
    cfg.slot = Some(DeploymentSlot::Blue);
    cfg.release_digest = Some("sha256:deadbeef01234567".to_owned());
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);
    cfg
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_traceparent_and_log_ids_match_native_otlp_spans() {
    use axum::{Extension, Router, body::Body, routing::get};
    use http::Request;
    use opentelemetry::trace::TraceContextExt as _;
    use oxi_telemetry::{
        TRACEPARENT_HEADER, TelemetryHttpLayer, TraceContextHeaders,
        build_otlp_providers_with_endpoints,
    };
    use tower::{Layer as _, ServiceExt as _};
    use tracing_subscriber::layer::SubscriberExt as _;

    let state = MockOtlpHttpState::default();
    let (addr, server) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("listener");
    let cfg = loopback_http_config(addr, Duration::from_secs(3));
    let plan = cfg.validate().expect("loopback perimeter");
    let mut providers = build_otlp_providers_with_endpoints(
        cfg.otlp.as_ref().expect("config"),
        plan.validated_otlp_endpoints.as_ref().expect("endpoints"),
        plan.compliance,
        Arc::new(AllowlistProjection::new(plan.scrubber)),
        OtlpServiceIdentity {
            service_alias: "orders-api",
            build: "test",
            slot: None,
            release_digest: None,
        },
    )
    .expect("providers");
    let tracer = providers
        .tracer_provider
        .as_ref()
        .expect("traces")
        .tracer("orders");
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .with(providers.tracing_log_bridge().expect("logs"));
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let app = Router::new()
        .route(
            "/orders/{id}",
            get(
                |Extension(ids): Extension<TraceContextHeaders>| async move {
                    let cx = opentelemetry::Context::current();
                    let span = cx.span();
                    let sc = span.span_context();
                    assert!(sc.is_valid());
                    assert_eq!(ids.trace_id, sc.trace_id().to_string());
                    assert_eq!(ids.span_id, sc.span_id().to_string());
                    (Extension(ids), ())
                },
            ),
        )
        .layer(TelemetryHttpLayer::new("orders-api"));

    let incoming = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = "00f067aa0ba902b7";
    let mut expected = Vec::new();
    for (header, has_parent, sampled) in [
        (None, false, true),
        (Some(format!("00-{incoming}-{parent}-01")), true, true),
        (Some(format!("00-{incoming}-{parent}-00")), true, false),
        (
            Some(format!("00-{incoming}-0000000000000000-01")),
            false,
            true,
        ),
    ] {
        let mut req = Request::builder()
            .uri("/orders/privateCanary?secret=queryCanary")
            .header("authorization", "Bearer authCanary")
            .header("cookie", "session=cookieCanary")
            .header("baggage", "user=baggageCanary")
            .header("tracestate", "vendor=stateCanary");
        if let Some(value) = header {
            req = req.header(TRACEPARENT_HEADER, value);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("router");
        let ids = resp
            .extensions()
            .get::<TraceContextHeaders>()
            .expect("handler IDs");
        let flags = if sampled { "01" } else { "00" };
        assert_eq!(
            resp.headers()[TRACEPARENT_HEADER],
            format!("00-{}-{}-{flags}", ids.trace_id, ids.span_id)
        );
        assert_eq!(ids.trace_id == incoming, has_parent);
        assert_ne!(ids.span_id, parent);
        if sampled {
            expected.push((ids.clone(), has_parent));
        }
    }

    let failing = TelemetryHttpLayer::new("orders-api").layer(tower::service_fn(
        |req: Request<()>| async move {
            let ids = req.extensions().get::<TraceContextHeaders>().expect("IDs");
            Err::<http::Response<()>, _>(ids.clone())
        },
    ));
    let failed_ids = failing
        .oneshot(Request::new(()))
        .await
        .expect_err("service error");
    expected.push((failed_ids, false));
    providers.shutdown_async().await;
    server.abort();

    let mut spans = Vec::new();
    let mut logs = Vec::new();
    for req in state.snapshot() {
        assert!(!String::from_utf8_lossy(&req.body).contains("Canary"));
        match req.path.as_str() {
            "/v1/traces" => {
                let export =
                    ExportTraceServiceRequest::decode(req.body.as_slice()).expect("traces");
                spans.extend(
                    export
                        .resource_spans
                        .into_iter()
                        .flat_map(|r| r.scope_spans)
                        .flat_map(|s| s.spans)
                        .filter(|s| s.name == "http.request"),
                );
            }
            "/v1/logs" => {
                let export = ExportLogsServiceRequest::decode(req.body.as_slice()).expect("logs");
                logs.extend(
                    export
                        .resource_logs
                        .into_iter()
                        .flat_map(|r| r.scope_logs)
                        .flat_map(|s| s.log_records),
                );
            }
            _ => {}
        }
    }
    assert_eq!(spans.len(), expected.len());
    for (ids, has_parent) in expected {
        let tid = TraceId::from_hex(&ids.trace_id)
            .expect("trace id")
            .to_bytes();
        let sid = SpanId::from_hex(&ids.span_id).expect("span id").to_bytes();
        let span = spans
            .iter()
            .find(|s| s.trace_id == tid && s.span_id == sid)
            .expect("native span");
        if has_parent {
            assert_eq!(
                span.parent_span_id,
                SpanId::from_hex(parent).expect("parent").to_bytes()
            );
        } else {
            assert!(span.parent_span_id.is_empty());
        }
        let log = logs
            .iter()
            .find(|l| l.trace_id == tid && l.span_id == sid)
            .expect("native log correlation");
        for attributes in [&span.attributes, &log.attributes] {
            let attr = attributes
                .iter()
                .find(|kv| kv.key == "trace_id")
                .expect("trace_id field");
            assert_eq!(
                attr.value.as_ref().and_then(|v| v.value.as_ref()),
                Some(&ProtoAnyValue::StringValue(ids.trace_id.clone()))
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_http_protobuf_exports_logs_metrics_traces_with_content_type_and_scrub_guarantees() {
    let state = MockOtlpHttpState::default();
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let cfg = loopback_http_config(addr, Duration::from_secs(3));
    let guard = oxi_telemetry::init(&cfg).expect("init OTLP HTTP telemetry");
    assert!(guard.otlp_active());

    emit_all_three_signals(&guard).expect("emit all three signals");
    guard.shutdown().await;

    let requests = state.snapshot();
    assert!(
        state.has_paths(&["/v1/logs", "/v1/metrics", "/v1/traces"]),
        "expected /v1/logs, /v1/metrics, /v1/traces; got: {:?}",
        requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
    );

    for req in &requests {
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.content_type.as_deref(),
            Some(OTLP_HTTP_CONTENT_TYPE_PROTOBUF),
            "wrong content-type on {}",
            req.path
        );
    }

    let logs_req = requests
        .iter()
        .find(|r| r.path == "/v1/logs")
        .expect("logs request");
    let decoded_logs =
        ExportLogsServiceRequest::decode(logs_req.body.as_slice()).expect("decode logs protobuf");
    assert_eq!(decoded_logs.resource_logs.len(), 1);
    let log_res = decoded_logs.resource_logs[0]
        .resource
        .as_ref()
        .expect("log resource");
    let mut res_keys: Vec<&str> = log_res
        .attributes
        .iter()
        .map(|kv| kv.key.as_str())
        .collect();
    res_keys.sort_unstable();
    assert_eq!(
        res_keys,
        vec![
            "deployment.environment.name",
            "deployment.slot",
            "service.name",
            "service.release_digest",
            "service.version",
        ],
    );
    let log_rec = decoded_logs.resource_logs[0]
        .scope_logs
        .iter()
        .flat_map(|scope| &scope.log_records)
        .find(|record| record.attributes.iter().any(|kv| kv.key == "tokens_in"))
        .expect("the record of this test");
    let log_body_str = match log_rec.body.as_ref().and_then(|v| v.value.as_ref()) {
        Some(ProtoAnyValue::StringValue(s)) => s.as_str(),
        other => panic!("unexpected log body: {other:?}"),
    };
    assert!(
        !log_body_str.contains("superSecretCanary99"),
        "secret leaked in OTLP/HTTP log body: {log_body_str}"
    );
    let log_attrs: HashMap<&str, &ProtoAnyValue> = log_rec
        .attributes
        .iter()
        .filter_map(|kv| Some((kv.key.as_str(), kv.value.as_ref()?.value.as_ref()?)))
        .collect();
    assert_eq!(
        log_attrs.get("tokens_in"),
        Some(&&ProtoAnyValue::IntValue(12450))
    );
    assert_eq!(
        log_attrs.get("access_token"),
        Some(&&ProtoAnyValue::StringValue("[REDACTED]".to_owned()))
    );

    let traces_req = requests
        .iter()
        .find(|r| r.path == "/v1/traces")
        .expect("traces request");
    let decoded_traces = ExportTraceServiceRequest::decode(traces_req.body.as_slice())
        .expect("decode traces protobuf");
    let span = decoded_traces.resource_spans[0]
        .scope_spans
        .iter()
        .flat_map(|scope| &scope.spans)
        .find(|span| span.name == "llm.eval.run")
        .expect("the span of this test");
    assert_eq!(span.links.len(), 1, "the link to the cause is kept");
    let link = &span.links[0];
    assert_eq!(
        link.trace_id,
        TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736")
            .expect("trace id")
            .to_bytes()
    );
    assert_eq!(
        link.span_id,
        SpanId::from_hex("00f067aa0ba902b7")
            .expect("span id")
            .to_bytes()
    );
    assert!(link.attributes.is_empty() && link.trace_state.is_empty());
    let span_attrs: HashMap<&str, &ProtoAnyValue> = span
        .attributes
        .iter()
        .filter_map(|kv| Some((kv.key.as_str(), kv.value.as_ref()?.value.as_ref()?)))
        .collect();
    assert_eq!(
        span_attrs.get("tokens_out"),
        Some(&&ProtoAnyValue::IntValue(890))
    );
    assert_eq!(
        span_attrs.get("api_token"),
        Some(&&ProtoAnyValue::StringValue("[REDACTED]".to_owned()))
    );

    let metrics_req = requests
        .iter()
        .find(|r| r.path == "/v1/metrics")
        .expect("metrics request");
    let decoded_metrics = ExportMetricsServiceRequest::decode(metrics_req.body.as_slice())
        .expect("decode metrics protobuf");
    let metric = decoded_metrics.resource_metrics[0]
        .scope_metrics
        .iter()
        .flat_map(|scope| &scope.metrics)
        .find(|metric| metric.name == "llm_eval_runs_total")
        .expect("the counter of this test");
    assert_eq!(metric.name, "llm_eval_runs_total");
    let Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(sum)) = &metric.data else {
        panic!("expected Sum metric data");
    };
    assert_eq!(sum.data_points.len(), 1);
    assert!(
        sum.data_points[0].exemplars.is_empty(),
        "metric exemplars MUST be empty"
    );
    let metric_attrs: HashMap<&str, &ProtoAnyValue> = sum.data_points[0]
        .attributes
        .iter()
        .filter_map(|kv| Some((kv.key.as_str(), kv.value.as_ref()?.value.as_ref()?)))
        .collect();
    assert_eq!(
        metric_attrs.get("tokens_cached"),
        Some(&&ProtoAnyValue::IntValue(4000))
    );

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_http_verbatim_signal_specific_endpoints_and_perimeter_enforcement() {
    let state = MockOtlpHttpState::default();
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let mut cfg = loopback_http_config(addr, Duration::from_secs(3));
    cfg.otlp = Some(
        OtlpConfig::http_protobuf(format!("http://{addr}"))
            .with_traces_endpoint(format!("http://{addr}/ingest/custom-traces"))
            .with_metrics_endpoint(format!("http://{addr}/ingest/custom-metrics"))
            .with_logs_endpoint(format!("http://{addr}/ingest/custom-logs")),
    );
    let guard = oxi_telemetry::init(&cfg).expect("init with verbatim signal endpoints");
    emit_all_three_signals(&guard).expect("emit all three signals");
    guard.shutdown().await;

    let requests = state.snapshot();
    assert!(
        state.has_paths(&[
            "/ingest/custom-traces",
            "/ingest/custom-metrics",
            "/ingest/custom-logs",
        ]),
        "signal-specific endpoints must be used verbatim; got: {:?}",
        requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
    );
    for req in &requests {
        assert!(
            !req.path.contains("/v1/"),
            "verbatim signal endpoint must NOT append /v1/...: {}",
            req.path
        );
    }

    let region_a = ResidencyRegion::new("region-a").expect("region-a");
    let isolated_perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region_a.clone(),
        allowed_destinations: vec![AllowedDestination {
            destination_id: "tenant-a-otel-http".to_owned(),
            kind: DestinationKind::OtlpCollector,
            scheme: "https".to_owned(),
            host: "otel.tenant-a.example".to_owned(),
            port: Some(4318),
            region: region_a,
            operator_evidence: "policy-ref-001".to_owned(),
            project_binding: Some("tenant-a".to_owned()),
            is_shared_hub: false,
            allow_insecure_local_collector: false,
            performs_collection_storage: true,
        }],
        denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
    };
    let mut isolated_cfg = TelemetryConfig::offline(
        "catalog-api",
        ComplianceProfile::Strict,
        isolated_perimeter.clone(),
    );
    isolated_cfg.enable_network = true;
    isolated_cfg.otlp = Some(
        OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
            .with_logs_endpoint("https://shared-hub.example.invalid:4318/v1/logs"),
    );
    let err = isolated_cfg
        .validate()
        .expect_err("unapproved signal-specific logs_endpoint MUST be blocked by perimeter");
    assert!(matches!(err, TelemetryError::Perimeter(_)));

    let validated_generic = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "https://otel.tenant-a.example:4318",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    )
    .expect("validated generic");
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let mismatched_err = build_otlp_providers(
        &OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
            .with_logs_endpoint("https://rogue.example.invalid:4318/v1/logs"),
        &validated_generic,
        ComplianceProfile::Strict,
        projection,
        OtlpServiceIdentity {
            service_alias: "catalog-api",
            build: "0.1.0",
            slot: None,
            release_digest: None,
        },
    )
    .err()
    .expect("mismatched signal origin must fail closed");
    assert!(matches!(mismatched_err, TelemetryError::Perimeter(_)));

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_http_partial_success_tracks_rejections_without_retrying() {
    let mut responses = HashMap::new();
    responses.insert(
        "/v1/logs".to_owned(),
        ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 3,
                error_message: "3 log records rejected".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    responses.insert(
        "/v1/metrics".to_owned(),
        ExportMetricsServiceResponse {
            partial_success: Some(ExportMetricsPartialSuccess {
                rejected_data_points: 5,
                error_message: "5 metric data points rejected".to_owned(),
            }),
        }
        .encode_to_vec(),
    );
    responses.insert(
        "/v1/traces".to_owned(),
        ExportTraceServiceResponse {
            partial_success: Some(ExportTracePartialSuccess {
                rejected_spans: 2,
                error_message: "2 spans rejected".to_owned(),
            }),
        }
        .encode_to_vec(),
    );

    let state = MockOtlpHttpState::with_responses(responses);
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let cfg = loopback_http_config(addr, Duration::from_secs(3));
    let guard = oxi_telemetry::init(&cfg).expect("init partial_success test");
    let counters = Arc::clone(&guard.otlp_providers().expect("otlp providers").counters);

    emit_all_three_signals(&guard).expect("emit all three signals");
    guard.shutdown().await;

    let requests = state.snapshot();
    let logs_hits = requests.iter().filter(|r| r.path == "/v1/logs").count();
    let metrics_hits = requests.iter().filter(|r| r.path == "/v1/metrics").count();
    let traces_hits = requests.iter().filter(|r| r.path == "/v1/traces").count();

    assert_eq!(
        logs_hits, 1,
        "HTTP 200 partial_success on /v1/logs MUST NOT be retried"
    );
    assert_eq!(
        metrics_hits, 1,
        "HTTP 200 partial_success on /v1/metrics MUST NOT be retried"
    );
    assert_eq!(
        traces_hits, 1,
        "HTTP 200 partial_success on /v1/traces MUST NOT be retried"
    );
    assert_eq!(
        counters.snapshot().export_partial_rejections,
        3 + 5 + 2,
        "export_partial_rejections must track exact rejected counts across all 3 signals"
    );

    server_handle.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn telemetry_guard_drop_inside_current_thread_runtime_never_deadlocks_or_times_out() {
    let state = MockOtlpHttpState::default();
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let shutdown_timeout = Duration::from_secs(3);
    let cfg = loopback_http_config(addr, shutdown_timeout);
    let guard = oxi_telemetry::init(&cfg).expect("init in current_thread runtime");

    emit_all_three_signals(&guard).expect("emit all three signals");

    let drop_start = Instant::now();
    drop(guard);
    let drop_elapsed = drop_start.elapsed();
    assert!(
        drop_elapsed < Duration::from_millis(1000),
        "drop(guard) inside current_thread runtime stalled for {drop_elapsed:?}"
    );

    let delivery_start = Instant::now();
    let requests = state
        .wait_for_paths(
            &["/v1/logs", "/v1/metrics", "/v1/traces"],
            Duration::from_secs(2),
        )
        .await
        .expect("all 3 OTLP/HTTP signals must arrive");
    assert!(
        delivery_start.elapsed() < shutdown_timeout,
        "flushed delivery exceeded shutdown_timeout"
    );
    for req in &requests {
        assert_eq!(
            req.content_type.as_deref(),
            Some(OTLP_HTTP_CONTENT_TYPE_PROTOBUF)
        );
    }

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telemetry_guard_drop_inside_multi_thread_runtime_flushes_cleanly_without_deadlock() {
    let state = MockOtlpHttpState::default();
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let shutdown_timeout = Duration::from_secs(3);
    let cfg = loopback_http_config(addr, shutdown_timeout);
    let guard = oxi_telemetry::init(&cfg).expect("init in multi_thread runtime");

    emit_all_three_signals(&guard).expect("emit all three signals");

    let drop_start = Instant::now();
    drop(guard);
    let drop_elapsed = drop_start.elapsed();
    assert!(
        drop_elapsed < Duration::from_millis(1500),
        "drop(guard) inside multi_thread runtime took {drop_elapsed:?} (shutdown_timeout={shutdown_timeout:?})"
    );
    assert!(
        state.has_paths(&["/v1/logs", "/v1/metrics", "/v1/traces"]),
        "all 3 signals must have arrived before drop(guard) returned on multi_thread runtime"
    );

    server_handle.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn telemetry_guard_explicit_async_shutdown_completes_deterministically_on_current_thread() {
    let state = MockOtlpHttpState::default();
    let (addr, server_handle) = spawn_mock_otlp_http_server(state.clone())
        .await
        .expect("spawn mock OTLP HTTP server");

    let shutdown_timeout = Duration::from_secs(3);
    let cfg = loopback_http_config(addr, shutdown_timeout);
    let guard = oxi_telemetry::init(&cfg).expect("init in current_thread runtime");

    emit_all_three_signals(&guard).expect("emit all three signals");

    let start = Instant::now();
    guard.shutdown().await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "guard.shutdown().await took {elapsed:?} (shutdown_timeout={shutdown_timeout:?})"
    );
    assert!(
        state.has_paths(&["/v1/logs", "/v1/metrics", "/v1/traces"]),
        "all 3 signals must have arrived the instant guard.shutdown().await returned"
    );

    server_handle.abort();
}

#[test]
fn otlp_http_protobuf_works_outside_tokio_runtime_and_flushes_on_drop() {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind std loopback");
    let addr = listener.local_addr().expect("addr");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");

    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_srv = Arc::clone(&captured);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv_thread = std::thread::spawn(move || {
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let captured_conn = Arc::clone(&captured_srv);
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match stream.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                        while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let header_end = pos + 4;
                            let (_method, path, ct, len) = parse_http_headers(&buf[..header_end]);
                            if buf.len() < header_end + len {
                                break;
                            }
                            assert_eq!(ct.as_deref(), Some(OTLP_HTTP_CONTENT_TYPE_PROTOBUF));
                            buf.drain(..header_end + len);
                            captured_conn.lock().expect("lock").push(path);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                            );
                            let _ = stream.flush();
                        }
                    }
                });
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let cfg = loopback_http_config(addr, Duration::from_secs(3));
    let guard = oxi_telemetry::init(&cfg).expect("OTLP HTTP init works outside Tokio runtime");
    emit_all_three_signals(&guard).expect("emit all three signals");
    drop(guard);

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv_thread.join();

    let paths = captured.lock().expect("lock paths");
    assert!(paths.iter().any(|p| p == "/v1/logs"), "paths={paths:?}");
    assert!(paths.iter().any(|p| p == "/v1/metrics"), "paths={paths:?}");
    assert!(paths.iter().any(|p| p == "/v1/traces"), "paths={paths:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn otlp_grpc_protocol_preserved_and_initiates_http2_without_deadlocking_current_thread() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback gRPC canary");
    let addr = listener.local_addr().expect("addr");
    let saw_h2_preface = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_h2_srv = Arc::clone(&saw_h2_preface);
    let notify = Arc::new(Notify::new());
    let notify_srv = Arc::clone(&notify);

    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 24];
            if stream.read_exact(&mut buf).await.is_ok()
                && &buf == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            {
                saw_h2_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                notify_srv.notify_waiters();
            }
        }
    });

    let mut otlp = OtlpConfig::new(format!("http://{addr}"));
    assert_eq!(otlp.protocol, OtlpProtocol::Grpc);
    otlp.export_timeout = Duration::from_millis(400);
    otlp.shutdown_timeout = Duration::from_millis(500);
    otlp.enable_metrics = false;
    otlp.enable_traces = false;

    let mut cfg = TelemetryConfig::offline(
        "otlp-grpc-svc",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);

    let guard = oxi_telemetry::init(&cfg).expect("init gRPC inside current_thread");
    let logger = guard
        .otlp_providers()
        .expect("providers")
        .logger_provider
        .as_ref()
        .expect("logger")
        .logger("grpc-test");
    let mut rec = logger.create_log_record();
    rec.set_body(AnyValue::String("grpc canary".into()));
    logger.emit(rec);

    let drop_start = Instant::now();
    drop(guard);
    assert!(
        drop_start.elapsed() < Duration::from_millis(300),
        "gRPC drop(guard) blocked current_thread"
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while !saw_h2_preface.load(std::sync::atomic::Ordering::SeqCst) {
            notify.notified().await;
        }
    })
    .await;
    assert!(
        saw_h2_preface.load(std::sync::atomic::Ordering::SeqCst),
        "OTLP/gRPC exporter must initiate HTTP/2 connection on loopback socket"
    );

    srv.abort();
}
