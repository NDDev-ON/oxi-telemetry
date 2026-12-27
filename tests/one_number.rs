#![cfg(all(feature = "otlp", feature = "axum"))]

//! End-to-end correlation proof under `ComplianceProfile::None`: spans, OTLP logs, stderr lines,
//! and HTTP response headers share one trace ID, resource attributes carry service identity from
//! `OXI_*` / `OTEL_SERVICE_NAME`, and all five `oxi-telemetry` metrics plus trace-link IDs and
//! `action.logged` export cleanly.

mod support {
    pub mod otlp;
    pub mod receiver;
}

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::{Request, StatusCode};
use opentelemetry::KeyValue;
use opentelemetry::trace::{
    Link, Span as _, SpanContext, SpanId, TraceFlags, TraceId, TraceState, Tracer as _,
    TracerProvider as _,
};
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::trace::v1::status::StatusCode as SpanStatus;
use oxi_telemetry::metrics::METRIC_NAMES;
use oxi_telemetry::{
    ComplianceProfile, DeploymentEnvironment, DeploymentSlot, OtlpConfig, TelemetryConfig,
    TelemetryPerimeter, parse_traceparent_trace_id,
};
use serde_json::Value;
use support::otlp::{Arrived, fields, text};
use support::receiver::Receiver;
use tower::ServiceExt as _;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const CHILD: &str = "OXI_TELEMETRY_ONE_NUMBER_CHILD";
const CHILD_TEST: &str = "the_program_without_strict_compliance";
const TRACE_OF_THE_ORDER: &str = "the order has the trace number ";

const RELEASE: &str = "sha256:5d41402abc4b2a76b9719d911017c592";
const SERVICE: &str = "shop-api-of-the-delivery";
const BUILD: &str = "1.4.2";
const DELIVERY: [(&str, &str); 4] = [
    ("OXI_RELEASE_DIGEST", RELEASE),
    ("OXI_DEPLOYMENT_SLOT", "blue"),
    ("OXI_ENVIRONMENT", "production"),
    ("OTEL_SERVICE_NAME", SERVICE),
];
const CAUSE_TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const CAUSE_SPAN: &str = "00f067aa0ba902b7";

#[test]
fn span_lines_and_answer_of_a_request_hold_one_number() {
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    let mut child = Command::new(std::env::current_exe().expect("this test"));
    child
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads", "1"])
        .env_clear()
        .env(CHILD, "1")
        .envs(DELIVERY);
    for kept in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "SYSTEMROOT"] {
        if let Some(value) = std::env::var_os(kept) {
            child.env(kept, value);
        }
    }
    let output = child.output().expect("child process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");

    let trace = stdout
        .lines()
        .find_map(|line| line.strip_prefix(TRACE_OF_THE_ORDER))
        .expect("the trace number of the order");
    let of_the_order: Vec<Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["trace_id"] == trace)
        .collect();
    let said: Vec<&str> = of_the_order
        .iter()
        .filter_map(|line| line["event"].as_str().or(line["message"].as_str()))
        .collect();
    assert_eq!(
        said,
        ["stock checked", "action.logged", "http.request_completed"],
        "the lines of the order on standard error:\n{stderr}"
    );
    let request_line = &of_the_order[2]["fields"];
    assert_eq!(request_line["release_digest"], RELEASE);
    assert_eq!(request_line["slot"], "blue");
    assert_eq!(request_line["build"], BUILD);
    assert_eq!(request_line["http.route"], "/orders/{id}");
}

#[test]
fn the_program_without_strict_compliance() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let trace = runtime.block_on(program()).expect("the program");
    println!("\n{TRACE_OF_THE_ORDER}{trace}");
}

async fn order() -> &'static str {
    tracing::info!("stock checked");
    oxi_telemetry::record_action("orders_create", 1);
    "saved"
}

async fn broken() -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn expect(holds: bool, what: &str) -> Outcome<()> {
    if holds { Ok(()) } else { Err(what.into()) }
}

async fn program() -> Outcome<String> {
    let collector = Receiver::start().await?;
    let mut otlp = OtlpConfig::http_protobuf(format!("http://{}", collector.addr()));
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.metrics_export_interval = Duration::from_secs(60);
    let mut config = TelemetryConfig::offline(
        "shop-api",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    config.build = BUILD.to_owned();
    config.enable_network = true;
    config.otlp = Some(otlp);
    let guard = oxi_telemetry::init(&config)?;

    let identity = guard.identity();
    expect(identity.service == SERVICE, "OTEL_SERVICE_NAME is the name")?;
    expect(identity.build == BUILD, "the build of the program")?;
    expect(identity.slot == Some(DeploymentSlot::Blue), "the slot")?;
    expect(
        identity.release_digest.as_deref() == Some(RELEASE),
        "the release",
    )?;
    expect(
        identity.environment == Some(DeploymentEnvironment::Production),
        "the environment",
    )?;
    expect(guard.metrics().is_recording(), "metrics are recorded")?;

    let app = Router::new()
        .route("/orders/{id}", get(order))
        .route("/broken", get(broken))
        .layer(guard.http_layer());
    let ask = |uri: &'static str| {
        let app = app.clone();
        async move {
            let request = Request::builder().uri(uri).body(Body::empty())?;
            Outcome::Ok(app.oneshot(request).await?)
        }
    };
    let answer = ask("/orders/7").await?;
    let trace = answer
        .headers()
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_traceparent_trace_id)
        .ok_or("an answer without a trace number")?;
    expect(
        answer.headers().get("x-request-id").map(|id| id.as_bytes()) == Some(trace.as_bytes()),
        "the request id of the answer is the trace number",
    )?;
    expect(
        ask("/broken").await?.status() == StatusCode::INTERNAL_SERVER_ERROR,
        "the defect answers 500",
    )?;

    let metrics = guard.metrics();
    metrics.events_oldest_unread_age("mail", Duration::from_secs(5));
    metrics.events_set_aside("mail", 2);
    metrics.events_set_aside("arbitrary receiver text", 1);
    metrics.db_connections_in_use(3);
    let providers = guard.otlp_providers().ok_or("no providers")?;
    let tracer = providers
        .tracer_provider
        .as_ref()
        .ok_or("no traces")?
        .tracer("shop-worker");
    let cause = SpanContext::new(
        TraceId::from_hex(CAUSE_TRACE)?,
        SpanId::from_hex(CAUSE_SPAN)?,
        TraceFlags::SAMPLED,
        true,
        TraceState::from_key_value([("vendor", "state")])?,
    );
    tracer
        .span_builder("events.relay")
        .with_links(vec![Link::new(
            cause,
            vec![KeyValue::new("customer", "sample value")],
            0,
        )])
        .start(&tracer)
        .end();

    guard.shutdown().await;
    let received = collector.received();

    let spans = support::otlp::spans(&received)?;
    let lines = support::otlp::logs(&received)?;
    let metrics = support::otlp::metrics(&received)?;
    let said = BTreeMap::from(
        [
            ("deployment.environment.name", "production"),
            ("deployment.slot", "blue"),
            ("service.name", SERVICE),
            ("service.release_digest", RELEASE),
            ("service.version", BUILD),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    let resources = spans
        .iter()
        .map(|arrived| &arrived.resource)
        .chain(lines.iter().map(|arrived| &arrived.resource))
        .chain(metrics.iter().map(|arrived| &arrived.resource));
    for resource in resources {
        expect(*resource == said, "a signal with another resource")?;
    }
    expect(
        !spans.is_empty() && !lines.is_empty() && !metrics.is_empty(),
        "all three signals arrived",
    )?;

    let of_the_order = |trace_id: &[u8]| hex(trace_id) == trace;
    let span = spans
        .iter()
        .find(|arrived| arrived.item.name == "http.request" && of_the_order(&arrived.item.trace_id))
        .ok_or("no span of the order")?;
    let on_the_span = fields(&span.item.attributes);
    for (name, value) in [
        ("service_alias", SERVICE),
        ("route_template", "/orders/{id}"),
        ("method", "GET"),
        ("status_class", "2xx"),
        ("trace_id", trace.as_str()),
        ("build", BUILD),
        ("slot", "blue"),
        ("release_digest", RELEASE),
        ("http.request.method", "GET"),
        ("http.route", "/orders/{id}"),
        ("http.response.status_code", "200"),
    ] {
        expect(
            on_the_span.get(name).map(String::as_str) == Some(value),
            &format!("the span of the order says `{name}` = `{value}`: {on_the_span:?}"),
        )?;
    }

    let mut of_order: Vec<(&str, BTreeMap<String, String>, String)> = lines
        .iter()
        .filter(|arrived| of_the_order(&arrived.item.trace_id))
        .map(|arrived| {
            (
                arrived.item.event_name.as_str(),
                fields(&arrived.item.attributes),
                text(arrived.item.body.as_ref()),
            )
        })
        .collect();
    of_order.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(b.0)));
    expect(
        of_order.len() == 3,
        &format!("three lines of the order: {of_order:?}"),
    )?;
    let (action, request, stock) = (&of_order[0], &of_order[1], &of_order[2]);
    expect(action.0 == "action.logged", "the line of the action log")?;
    expect(
        action.1.get("action").map(String::as_str) == Some("orders_create")
            && action.1.get("rows").map(String::as_str) == Some("1"),
        "the action and its rows",
    )?;
    expect(
        request.0 == "http.request_completed",
        "the line of the request has its name",
    )?;
    expect(
        request.1.get("http.route").map(String::as_str) == Some("/orders/{id}")
            && request.1.get("release_digest").map(String::as_str) == Some(RELEASE),
        "the line of the request says its route and its release",
    )?;
    expect(
        stock.2 == "stock checked",
        "the line of the handler keeps its text",
    )?;

    let failed = spans
        .iter()
        .find(|arrived| {
            fields(&arrived.item.attributes)
                .get("http.route")
                .map(String::as_str)
                == Some("/broken")
        })
        .ok_or("no span of the defect")?;
    let status = failed.item.status.clone().unwrap_or_default();
    expect(
        SpanStatus::try_from(status.code)? == SpanStatus::Error,
        "the span of a 500 is an error",
    )?;
    let on_the_failed = fields(&failed.item.attributes);
    expect(
        on_the_failed.get("error.type").map(String::as_str) == Some("500")
            && on_the_failed.get("error_category").map(String::as_str) == Some("internal"),
        "the span of a 500 says its kind",
    )?;
    let failed_line = lines
        .iter()
        .find(|arrived| arrived.item.event_name == "http.request_failed")
        .ok_or("no line of the defect")?;
    expect(
        failed_line.item.severity_text == "ERROR",
        "the line of a 500 is an error",
    )?;
    expect(
        failed_line.item.trace_id == failed.item.trace_id,
        "span and line of the defect hold one number",
    )?;

    let relay = spans
        .iter()
        .find(|arrived| arrived.item.name == "events.relay")
        .ok_or("no span of the worker")?;
    let [link] = relay.item.links.as_slice() else {
        return Err("the link to the cause did not arrive".into());
    };
    expect(
        hex(&link.trace_id) == CAUSE_TRACE && hex(&link.span_id) == CAUSE_SPAN,
        "the link holds the two numbers of its cause",
    )?;
    expect(
        link.attributes.is_empty() && link.trace_state.is_empty(),
        "the link holds nothing else",
    )?;

    the_five_metrics(&metrics)?;
    Ok(trace)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn the_five_metrics(
    metrics: &[Arrived<opentelemetry_proto::tonic::metrics::v1::Metric>],
) -> Outcome<()> {
    let mut points: BTreeMap<&str, Vec<BTreeMap<String, String>>> = BTreeMap::new();
    for arrived in metrics {
        expect(arrived.scope == "oxi-telemetry", "the scope of the metrics")?;
        let of_metric = match &arrived.item.data {
            Some(Data::Histogram(histogram)) => histogram
                .data_points
                .iter()
                .map(|point| fields(&point.attributes))
                .collect(),
            Some(Data::Gauge(gauge)) => gauge
                .data_points
                .iter()
                .map(|point| fields(&point.attributes))
                .collect(),
            Some(Data::Sum(sum)) => sum
                .data_points
                .iter()
                .map(|point| fields(&point.attributes))
                .collect(),
            other => return Err(format!("unexpected metric data kind: {other:?}").into()),
        };
        points.insert(arrived.item.name.as_str(), of_metric);
    }
    let names: Vec<&str> = points.keys().copied().collect();
    let mut promised = METRIC_NAMES.to_vec();
    promised.sort_unstable();
    expect(names == promised, &format!("the five metrics: {names:?}"))?;

    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let durations = &points["http.server.request.duration"];
    let of_the_order = BTreeMap::from([
        field("http.request.method", "GET"),
        field("http.route", "/orders/{id}"),
        field("http.response.status_code", "200"),
    ]);
    let of_the_defect = BTreeMap::from([
        field("http.request.method", "GET"),
        field("http.route", "/broken"),
        field("http.response.status_code", "500"),
        field("error.type", "500"),
    ]);
    expect(
        durations.len() == 2
            && durations.contains(&of_the_order)
            && durations.contains(&of_the_defect),
        &format!("one duration for each of the two requests: {durations:?}"),
    )?;
    let mail = BTreeMap::from([field("receiver", "mail")]);
    let other = BTreeMap::from([field("receiver", "other")]);
    expect(
        points["oxi.events.oldest_unread_age"] == [mail.clone()],
        "the age of the oldest unread event",
    )?;
    let set_aside = &points["oxi.events.set_aside"];
    expect(
        set_aside.len() == 2 && set_aside.contains(&mail) && set_aside.contains(&other),
        &format!("the events set aside: {set_aside:?}"),
    )?;
    expect(
        points["oxi.db.connections_in_use"] == [BTreeMap::new()],
        "the connections in use",
    )?;
    expect(
        points["oxi.telemetry.signals_lost"] == [BTreeMap::new()],
        "the signals lost",
    )
}
