#![cfg(all(feature = "otlp", feature = "axum", feature = "sentry"))]

//! Snapshot contract of everything leaving a program over OTLP and Sentry under the two strict
//! compliance profiles (`minimized` and `strict`), stored in `tests/snapshots/`.
//!
//! Each profile runs in an isolated child process with delivery environment variables (`OXI_*` +
//! `OTEL_SERVICE_NAME`) against two real loopback TCP sockets. In addition to exact snapshot
//! equality, assertions verify:
//! - Only the 10 `ALLOWED_EVENT_FIELDS` and 4 base resource attributes leave.
//! - Zero built-in `oxi.*` metrics leave.
//! - Zero `server_name`, `fingerprint`, or synthetic personal-name bytes leave.
//! - `guard.http_layer()` + `guard.metrics()` + `record_action` emit only the exact same contract
//!   plus bounded `slot` and `release_digest` fields on request signals.

mod support {
    pub mod otlp;
    pub mod receiver;
    pub mod sentry;
}

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::process::Command;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::{Request, StatusCode};
use opentelemetry::KeyValue;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::{
    Link, Span as _, SpanContext, SpanId, TraceFlags, TraceId, TraceState, Tracer as _,
    TracerProvider as _,
};
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::trace::v1::span::SpanKind;
use opentelemetry_proto::tonic::trace::v1::status::StatusCode as SpanStatus;
use oxi_telemetry::metrics::METRIC_NAMES;
use oxi_telemetry::{
    ALLOWED_EVENT_FIELDS, AllowedDestination, ComplianceProfile, DestinationKind, OtlpConfig,
    ResidencyRegion, SentryConfig, TelemetryConfig, TelemetryHttpLayer, TelemetryPerimeter,
    parse_traceparent_trace_id,
};
use serde_json::{Map, Value, json};
use support::receiver::Receiver;
use tower::ServiceExt as _;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const CHILD_PROFILE: &str = "OXI_TELEMETRY_SNAPSHOT_PROFILE";
const CHILD_MODE: &str = "OXI_TELEMETRY_SNAPSHOT_MODE";
const BASIC_MODE: &str = "basic";
const FULL_MODE: &str = "full";
static WITH_FULL_CALLS: AtomicBool = AtomicBool::new(false);
const CHILD_TEST: &str = "one_profile_in_a_process_of_its_own";
const BEGIN: &str = "<<<what-left";
const END: &str = "what-left>>>";

const PROFILES: [(&str, &str); 2] = [
    ("minimized", include_str!("snapshots/minimized.json")),
    ("strict", include_str!("snapshots/strict.json")),
];

const DELIVERY: [(&str, &str); 4] = [
    (
        "OXI_RELEASE_DIGEST",
        "sha256:5d41402abc4b2a76b9719d911017c592",
    ),
    ("OXI_DEPLOYMENT_SLOT", "green"),
    ("OXI_ENVIRONMENT", "staging"),
    ("OTEL_SERVICE_NAME", SERVICE),
];

const PROJECT: &str = "tenant-a";
const SERVICE: &str = "shop-api";
const PERSON: &str = "Alex Sample";
const RESOURCE_NAMES: [&str; 4] = [
    "service.name",
    "service.version",
    "deployment.slot",
    "service.release_digest",
];
const OUTSIDE: &str = "outside a request";

const REQUESTS: [(&str, &str); 5] = [
    ("order", "/orders/7?card=4111111111111111"),
    ("missing", "/nothing"),
    ("defect", "/broken"),
    ("outage", "/down"),
    ("probe", "/healthz"),
];

#[test]
fn what_leaves_under_each_strict_profile_matches_snapshot() {
    if std::env::var_os(CHILD_PROFILE).is_some() {
        return;
    }
    let mut differs = Vec::new();
    for (profile, written) in PROFILES {
        let left = run_one_profile(profile, BASIC_MODE).expect("the process of one profile");
        only_permitted_names(profile, &left);
        if left.trim() != written.trim() {
            println!("{BEGIN} {profile}\n{left}\n{END}");
            differs.push(profile);
        }
    }
    assert!(
        differs.is_empty(),
        "what leaves under {differs:?} does not match tests/snapshots; actual output printed above"
    );
}

#[test]
fn guard_http_layer_metrics_and_action_log_add_only_slot_and_release_under_strict_profiles() {
    if std::env::var_os(CHILD_PROFILE).is_some() {
        return;
    }
    for (profile, written) in PROFILES {
        let left = run_one_profile(profile, FULL_MODE).expect("the process of one profile");
        only_permitted_names(profile, &left);
        let mut left: Value = serde_json::from_str(&left).expect("JSON");
        let written: Value = serde_json::from_str(written).expect("JSON");

        let added = take_out(&mut left, &["slot", "release_digest"]);
        assert!(
            added.contains(&"green".to_owned()) && added.iter().any(|v| v.starts_with("sha256:")),
            "{profile}: request signals do not say slot and release: {added:?}"
        );
        assert_eq!(
            left, written,
            "{profile}: guard.http_layer/metrics/record_action leaked unexpected fields"
        );
    }
}

fn take_out(left: &mut Value, names: &[&str]) -> Vec<String> {
    let mut taken = Vec::new();
    match left {
        Value::Object(fields) => {
            for name in names {
                if let Some(Value::String(value)) = fields.remove(*name) {
                    taken.push(value);
                }
            }
            for value in fields.values_mut() {
                taken.extend(take_out(value, names));
            }
        }
        Value::Array(items) => {
            for item in items {
                taken.extend(take_out(item, names));
            }
        }
        _ => {}
    }
    taken
}

fn only_permitted_names(profile: &str, left: &str) {
    let names = names_that_left(left);
    assert!(!names.fields.is_empty(), "{profile}: nothing left at all");
    for (place, name) in &names.fields {
        assert!(
            ALLOWED_EVENT_FIELDS.contains(&name.as_str()),
            "{profile}: `{name}` leaves on a {place}, and it is not in ALLOWED_EVENT_FIELDS"
        );
    }
    for name in &names.resource {
        assert!(
            RESOURCE_NAMES.contains(&name.as_str()),
            "{profile}: `{name}` leaves on the resource"
        );
    }
    for name in &names.metrics {
        assert!(
            !METRIC_NAMES.contains(&name.as_str()),
            "{profile}: built-in metric `{name}` leaves"
        );
    }
    for name in &names.sentry_top_keys {
        assert!(
            name != "server_name" && name != "fingerprint",
            "{profile}: forbidden Sentry top-level key `{name}` left"
        );
    }
}

#[test]
fn one_profile_in_a_process_of_its_own() {
    let Ok(profile) = std::env::var(CHILD_PROFILE) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let left = runtime.block_on(scenario(&profile)).expect("scenario");
    println!("{BEGIN}\n{left}\n{END}");
}

fn run_one_profile(profile: &str, mode: &str) -> Outcome<String> {
    let mut child = Command::new(std::env::current_exe()?);
    child
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads", "1"])
        .env_clear()
        .env(CHILD_PROFILE, profile)
        .env(CHILD_MODE, mode)
        .envs(DELIVERY);
    for kept in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "SYSTEMROOT"] {
        if let Some(value) = std::env::var_os(kept) {
            child.env(kept, value);
        }
    }
    let output = child.output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let left = stdout
        .split_once(&format!("{BEGIN}\n"))
        .and_then(|(_, rest)| rest.split_once(&format!("\n{END}")))
        .map(|(left, _)| left.to_owned());
    match left {
        Some(left) if output.status.success() => Ok(left),
        _ => Err(format!(
            "the process for `{profile}` ended with {}:\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into()),
    }
}

struct NamesThatLeft {
    fields: Vec<(String, String)>,
    resource: Vec<String>,
    metrics: Vec<String>,
    sentry_top_keys: Vec<String>,
}

fn names_that_left(left: &str) -> NamesThatLeft {
    let left: Value = serde_json::from_str(left).unwrap_or_default();
    let names = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|fields| fields.keys().cloned().collect())
            .unwrap_or_default()
    };
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut place = |place: &str, value: &Value| {
        fields.extend(names(value).into_iter().map(|n| (place.to_owned(), n)));
    };
    for span in list(&left["spans"]) {
        place("span", &span["fields"]);
        for event in list(&span["events"]) {
            place("span event", &event["fields"]);
        }
        for link in list(&span["links"]) {
            place("link", &link["fields"]);
        }
    }
    for line in list(&left["lines"]) {
        place("line", &line["fields"]);
    }
    let mut metrics = Vec::new();
    for metric in list(&left["metrics"]) {
        metrics.extend(metric["name"].as_str().map(str::to_owned));
        for point in list(&metric["points"]) {
            place("metric", &point);
        }
    }
    let mut sentry_top_keys = Vec::new();
    for event in list(&left["sentry"]) {
        place("Sentry tag", &event["tags"]);
        place("Sentry extra", &event["extra"]);
        for context in event["contexts"].as_object().into_iter().flatten() {
            place("Sentry context", context.1);
        }
        for key in list(&event["names"]) {
            if let Some(s) = key.as_str() {
                sentry_top_keys.push(s.to_owned());
            }
        }
    }
    let resource = ["logs", "metrics", "traces"]
        .into_iter()
        .flat_map(|signal| names(&left["resource"][signal]))
        .collect();
    NamesThatLeft {
        fields,
        resource,
        metrics,
        sentry_top_keys,
    }
}

async fn order() -> &'static str {
    tracing::warn!(
        name: "component.not_ready",
        component = "storage",
        customer = PERSON,
        "storage is not ready for {PERSON}"
    );
    tracing::info!(customer = PERSON, "order saved for {PERSON}");
    if WITH_FULL_CALLS.load(Ordering::Relaxed) {
        oxi_telemetry::record_action("orders_create", 1);
    }
    "saved"
}

async fn broken() -> StatusCode {
    tracing::error!(customer = PERSON, "order of {PERSON} failed");
    tracing::error!(error = %format!("no row for {PERSON}"));
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn down() -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

fn allowed(
    kind: DestinationKind,
    addr: SocketAddr,
    region: &ResidencyRegion,
) -> AllowedDestination {
    AllowedDestination {
        destination_id: kind.as_str().to_owned(),
        kind,
        scheme: "http".to_owned(),
        host: addr.ip().to_string(),
        port: Some(addr.port()),
        region: region.clone(),
        operator_evidence: "policy-ref-001".to_owned(),
        project_binding: Some(PROJECT.to_owned()),
        is_shared_hub: false,
        allow_insecure_local_collector: true,
        performs_collection_storage: true,
    }
}

async fn scenario(profile: &str) -> Outcome<String> {
    let compliance = ComplianceProfile::from_str(profile)?;
    let collector = Receiver::start().await?;
    let sentry = Receiver::start().await?;
    let region = ResidencyRegion::new("region-a")?;

    let mut otlp = OtlpConfig::http_protobuf(format!("http://{}", collector.addr()));
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.metrics_export_interval = Duration::from_secs(60);
    let mut config = TelemetryConfig::offline(
        SERVICE,
        compliance,
        TelemetryPerimeter::Isolated {
            project_id: PROJECT.to_owned(),
            allowed_destinations: vec![
                allowed(DestinationKind::OtlpCollector, collector.addr(), &region),
                allowed(DestinationKind::SentryIngest, sentry.addr(), &region),
            ],
            allowed_region: region,
            denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
        },
    );
    config.enable_network = true;
    config.otlp = Some(otlp);
    config.sentry = Some(SentryConfig::new(format!(
        "http://public@{}/1",
        sentry.addr()
    )));
    let guard = oxi_telemetry::init(&config)?;
    if !guard.subscriber_installed() {
        return Err("this process already had a subscriber".into());
    }

    let full_calls = std::env::var(CHILD_MODE).is_ok_and(|mode| mode == FULL_MODE);
    WITH_FULL_CALLS.store(full_calls, Ordering::Relaxed);
    let layer = if full_calls {
        guard.http_layer()
    } else {
        TelemetryHttpLayer::new(SERVICE)
    };
    let app = Router::new()
        .route("/orders/{id}", get(order))
        .route("/broken", get(broken))
        .route("/down", get(down))
        .route("/healthz", get(|| async { "ok" }))
        .layer(layer);
    let mut requests = BTreeMap::new();
    for (request, uri) in REQUESTS {
        let answer = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty())?)
            .await?;
        let trace = answer
            .headers()
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_traceparent_trace_id)
            .ok_or("an answer without a trace number")?;
        requests.insert(trace, request);
    }

    let providers = guard.otlp_providers().ok_or("no providers")?;
    let fields = [
        KeyValue::new("route_template", "/orders/{id}"),
        KeyValue::new("customer", PERSON),
    ];
    let tracer = providers
        .tracer_provider
        .as_ref()
        .ok_or("no traces")?
        .tracer("shop-worker");
    let cause = SpanContext::new(
        TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736")?,
        SpanId::from_hex("00f067aa0ba902b7")?,
        TraceFlags::SAMPLED,
        true,
        TraceState::default(),
    );
    let mut span = tracer
        .span_builder("events.relay")
        .with_links(vec![Link::new(cause, fields.to_vec(), 0)])
        .start(&tracer);
    for field in fields.clone() {
        span.set_attribute(field);
    }
    span.end();
    providers
        .meter_provider
        .as_ref()
        .ok_or("no metrics")?
        .meter("shop-worker")
        .u64_counter("orders_created_total")
        .build()
        .add(1, &fields);
    if full_calls {
        let metrics = guard.metrics();
        metrics.events_oldest_unread_age("mail", Duration::from_secs(5));
        metrics.events_set_aside("mail", 2);
        metrics.db_connections_in_use(3);
    }

    guard.shutdown().await;
    for arrived in collector.received().iter().chain(&sentry.received()) {
        if String::from_utf8_lossy(&arrived.body).contains(PERSON) {
            return Err(format!(
                "the name of a person left under `{profile}` to {}",
                arrived.path
            )
            .into());
        }
    }
    let left = what_left(profile, &requests, &collector, &sentry)?;
    Ok(serde_json::to_string_pretty(&left)?)
}

struct Requests<'a>(&'a BTreeMap<String, &'static str>);

impl Requests<'_> {
    fn of_trace(&self, trace: &str) -> &'static str {
        self.0.get(trace).copied().unwrap_or(OUTSIDE)
    }

    fn of_bytes(&self, trace: &[u8]) -> &'static str {
        let hex: String = trace.iter().map(|byte| format!("{byte:02x}")).collect();
        self.of_trace(&hex)
    }

    fn order(request: &str) -> usize {
        REQUESTS
            .iter()
            .position(|(name, _)| *name == request)
            .unwrap_or(REQUESTS.len())
    }

    fn fields(&self, fields: BTreeMap<String, String>) -> Value {
        let mut steady = Map::new();
        for (name, value) in fields {
            let value = match name.as_str() {
                "trace_id" => format!("<trace of {}>", self.of_trace(&value)),
                "latency_bucket" => "<bucket>".to_owned(),
                _ => value,
            };
            steady.insert(name, Value::String(value));
        }
        Value::Object(steady)
    }
}

fn what_left(
    profile: &str,
    requests: &BTreeMap<String, &'static str>,
    collector: &Receiver,
    sentry: &Receiver,
) -> Outcome<Value> {
    let requests = Requests(requests);
    let received = collector.received();
    let mut resource = Map::new();

    let mut spans = Vec::new();
    for arrived in support::otlp::spans(&received)? {
        one_resource(&mut resource, "traces", &arrived.resource);
        let span = arrived.item;
        let request = requests.of_bytes(&span.trace_id);
        let status = span.status.clone().unwrap_or_default();
        let events: Vec<Value> = span
            .events
            .iter()
            .map(|event| {
                json!({
                    "name": event.name,
                    "fields": requests.fields(support::otlp::fields(&event.attributes)),
                })
            })
            .collect();
        let links: Vec<Value> = span
            .links
            .iter()
            .map(|link| {
                json!({ "fields": requests.fields(support::otlp::fields(&link.attributes)) })
            })
            .collect();
        spans.push((
            (Requests::order(request), span.name.clone()),
            json!({
                "request": request,
                "scope": arrived.scope,
                "name": span.name,
                "kind": SpanKind::try_from(span.kind)?.as_str_name(),
                "status": SpanStatus::try_from(status.code)?.as_str_name(),
                "status text": status.message,
                "fields": requests.fields(support::otlp::fields(&span.attributes)),
                "events": events,
                "links": links,
            }),
        ));
    }
    spans.sort_by(|a, b| a.0.cmp(&b.0));

    let mut lines = Vec::new();
    let mut sdk = BTreeSet::new();
    for arrived in support::otlp::logs(&received)? {
        one_resource(&mut resource, "logs", &arrived.resource);
        let line = arrived.item;
        if arrived.scope.starts_with("opentelemetry") {
            sdk.insert(format!("{} {}", arrived.scope, line.event_name));
            continue;
        }
        let request = requests.of_bytes(&line.trace_id);
        lines.push((
            (Requests::order(request), arrived.scope.clone()),
            json!({
                "request": request,
                "scope": arrived.scope,
                "severity": line.severity_text,
                "event": line.event_name,
                "text": support::otlp::text(line.body.as_ref()),
                "fields": requests.fields(support::otlp::fields(&line.attributes)),
            }),
        ));
    }
    lines.sort_by(|a, b| a.0.cmp(&b.0));

    let mut metrics = Vec::new();
    for arrived in support::otlp::metrics(&received)? {
        one_resource(&mut resource, "metrics", &arrived.resource);
        let metric = arrived.item;
        let points: Vec<Value> = match &metric.data {
            Some(Data::Sum(sum)) => sum
                .data_points
                .iter()
                .map(|p| requests.fields(support::otlp::fields(&p.attributes)))
                .collect(),
            Some(Data::Gauge(gauge)) => gauge
                .data_points
                .iter()
                .map(|p| requests.fields(support::otlp::fields(&p.attributes)))
                .collect(),
            Some(Data::Histogram(histogram)) => histogram
                .data_points
                .iter()
                .map(|p| requests.fields(support::otlp::fields(&p.attributes)))
                .collect(),
            other => return Err(format!("unexpected metric data kind: {other:?}").into()),
        };
        metrics.push((
            metric.name.clone(),
            json!({ "scope": arrived.scope, "name": metric.name, "points": points }),
        ));
    }
    metrics.sort_by(|a, b| a.0.cmp(&b.0));

    let events: Vec<Value> = support::sentry::events(&sentry.received())?
        .iter()
        .map(|event| sentry_event(&requests, event))
        .collect();

    Ok(json!({
        "profile": profile,
        "resource": resource,
        "spans": spans.into_iter().map(|(_, span)| span).collect::<Vec<_>>(),
        "lines": lines.into_iter().map(|(_, line)| line).collect::<Vec<_>>(),
        "lines of the SDK about itself": sdk,
        "metrics": metrics.into_iter().map(|(_, metric)| metric).collect::<Vec<_>>(),
        "sentry": events,
    }))
}

fn one_resource(
    resource: &mut Map<String, Value>,
    signal: &str,
    fields: &BTreeMap<String, String>,
) {
    let fields = json!(fields);
    let first = resource.entry(signal).or_insert_with(|| fields.clone());
    assert_eq!(*first, fields, "two resources for {signal}");
}

fn sentry_event(requests: &Requests<'_>, event: &Value) -> Value {
    let names = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|fields| fields.keys().cloned().collect())
            .unwrap_or_default()
    };
    let texts = |value: &Value| -> BTreeMap<String, String> {
        value
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, value)| {
                let text = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                (name.clone(), text)
            })
            .collect()
    };
    let tags = texts(&event["tags"]);
    let contexts: Map<String, Value> = event["contexts"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, context)| {
            let mut fields = texts(context);
            let kind = fields.remove("type").unwrap_or_default();
            (format!("{name} ({kind})"), requests.fields(fields))
        })
        .collect();
    let exceptions: Vec<Value> = event["exception"]["values"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| json!({ "type": e["type"], "value": e["value"] }))
        .collect();
    let breadcrumbs: Vec<Value> = event["breadcrumbs"]["values"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| json!({ "category": b["category"], "message": b["message"] }))
        .collect();
    json!({
        "request": tags.get("trace_id").map_or(OUTSIDE, |trace| requests.of_trace(trace)),
        "level": event["level"],
        "logger": event["logger"],
        "message": event["message"],
        "logentry": event["logentry"]["message"],
        "environment": event["environment"],
        "release": event["release"],
        "transaction": event["transaction"],
        "tags": requests.fields(tags),
        "extra": requests.fields(texts(&event["extra"])),
        "contexts": contexts,
        "exception": exceptions,
        "breadcrumbs": breadcrumbs,
        "names": names(event),
    })
}
