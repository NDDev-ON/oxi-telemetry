#![cfg(all(feature = "axum", feature = "otlp", feature = "sentry"))]

//! Loopback acceptance and regression suite verifying that Sentry transactions and spans are
//! unconditionally suppressed (including under inherited `parent_sampled = true`), ungrounded SDK
//! `contexts.trace` entries are stripped across all compliance profiles, OpenTelemetry tracing and
//! logging remain unaffected with exact W3C `trace_id` correlation, and strict projection holds.

mod support {
    pub mod receiver;
}

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;
use std::process::Command;
use std::str::FromStr as _;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::{Request, StatusCode};
use opentelemetry::trace::TraceId;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use oxi_telemetry::{
    ALLOWED_EVENT_FIELDS, AllowedDestination, ComplianceProfile, DestinationKind, OtlpConfig,
    ResidencyRegion, SentryConfig, TRACEPARENT_HEADER, TelemetryConfig, TelemetryPerimeter,
};
use prost::Message as _;
use serde_json::Value;
use support::receiver::{Received, Receiver};
use tower::ServiceExt as _;

type Outcome<T> = Result<T, Box<dyn Error>>;

const CHILD_PROFILE: &str = "OXI_TELEMETRY_SENTRY_SUPPRESS_PROFILE";
const CHILD_SCENARIO: &str = "OXI_TELEMETRY_SENTRY_SUPPRESS_SCENARIO";
const CHILD_TEST: &str = "one_scenario_in_a_process_of_its_own";

const PROFILES: [&str; 3] = ["none", "minimized", "strict"];
const SCENARIOS: [&str; 3] = ["healthy", "broken", "direct-tx"];

const FIXED_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_SPAN_ID: &str = "00f067aa0ba902b7";
const PROJECT: &str = "tenant-a";
const REPLACED_FREE_TEXT: &str = "[REDACTED_FREE_TEXT]";

const QUERY_SECRET: &str = "querySecretMarker99";
const HEADER_SECRET: &str = "headerSecretMarker99";
const COOKIE_SECRET: &str = "cookieSecretMarker99";
const EMAIL_PII: &str = "alice@tenant-a.example";

#[test]
fn sentry_transactions_suppressed_and_trace_context_stripped_across_profiles() {
    if std::env::var_os(CHILD_PROFILE).is_some() {
        return;
    }
    for profile in PROFILES {
        for scenario in SCENARIOS {
            let mut child = Command::new(std::env::current_exe().expect("this test binary"));
            child
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads", "1"])
                .env_clear()
                .env(CHILD_PROFILE, profile)
                .env(CHILD_SCENARIO, scenario);
            for kept in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "SYSTEMROOT"] {
                if let Some(value) = std::env::var_os(kept) {
                    child.env(kept, value);
                }
            }
            let output = child.output().expect("spawn isolated scenario child");
            assert!(
                output.status.success(),
                "profile=`{profile}` scenario=`{scenario}` failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn one_scenario_in_a_process_of_its_own() {
    let Ok(profile) = std::env::var(CHILD_PROFILE) else {
        return;
    };
    let scenario = std::env::var(CHILD_SCENARIO).expect("scenario env var");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime
        .block_on(run_scenario(&profile, &scenario))
        .expect("scenario execution");
}

fn expect(holds: bool, detail: &str) -> Outcome<()> {
    if holds { Ok(()) } else { Err(detail.into()) }
}

fn allow_loopback(
    id: &str,
    kind: DestinationKind,
    addr: SocketAddr,
    region: &ResidencyRegion,
) -> AllowedDestination {
    AllowedDestination {
        destination_id: id.to_owned(),
        kind,
        scheme: "http".to_owned(),
        host: addr.ip().to_string(),
        port: Some(addr.port()),
        region: region.clone(),
        operator_evidence: "policy-ref-loopback-acceptance".to_owned(),
        project_binding: Some(PROJECT.to_owned()),
        is_shared_hub: false,
        allow_insecure_local_collector: true,
        performs_collection_storage: true,
    }
}

/// Parses every item directly from raw Sentry envelope HTTP bodies without filtering item types.
fn parse_raw_sentry_envelope_items(received: &[Received]) -> Outcome<Vec<(String, Vec<u8>)>> {
    let mut items = Vec::new();
    for request in received
        .iter()
        .filter(|req| req.path.ends_with("/envelope/"))
    {
        let mut rest = request.body.as_slice();
        let _envelope_header = take_line(&mut rest);
        while let Some(line) = take_line(&mut rest) {
            if line.is_empty() {
                continue;
            }
            let header: Value = serde_json::from_slice(line)?;
            let item_type = header["type"]
                .as_str()
                .ok_or("missing item header `type` in Sentry envelope")?
                .to_owned();
            let length = header
                .get("length")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            let payload = match length {
                Some(len) => {
                    let (bytes, after) = rest.split_at(len.min(rest.len()));
                    rest = after;
                    bytes.to_vec()
                }
                None => take_line(&mut rest).unwrap_or_default().to_vec(),
            };
            items.push((item_type, payload));
        }
    }
    Ok(items)
}

fn take_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
    let line = &rest[..end];
    *rest = &rest[(end + 1).min(rest.len())..];
    Some(line)
}

fn count_by_type(items: &[(String, Vec<u8>)]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for (kind, _) in items {
        *counts.entry(kind.clone()).or_insert(0) += 1;
    }
    counts
}

fn otlp_trace_ids(received: &[Received]) -> Outcome<Vec<Vec<u8>>> {
    let mut ids = Vec::new();
    for req in received.iter().filter(|r| r.path == "/v1/traces") {
        let export = ExportTraceServiceRequest::decode(req.body.as_slice())?;
        for rs in export.resource_spans {
            for ss in rs.scope_spans {
                for span in ss.spans {
                    ids.push(span.trace_id);
                }
            }
        }
    }
    Ok(ids)
}

fn otlp_log_trace_ids(received: &[Received]) -> Outcome<Vec<Vec<u8>>> {
    let mut ids = Vec::new();
    for req in received.iter().filter(|r| r.path == "/v1/logs") {
        let export = ExportLogsServiceRequest::decode(req.body.as_slice())?;
        for rl in export.resource_logs {
            for sl in rl.scope_logs {
                for record in sl.log_records {
                    ids.push(record.trace_id);
                }
            }
        }
    }
    Ok(ids)
}

async fn run_scenario(profile: &str, scenario: &str) -> Outcome<()> {
    let compliance = ComplianceProfile::from_str(profile)?;
    let strict_projection = compliance.requires_strict_projection();
    let region = ResidencyRegion::new("region-a")?;

    let otlp_receiver = Receiver::start().await?;
    let sentry_receiver = Receiver::start().await?;

    let mut otlp = OtlpConfig::http_protobuf(format!("http://{}", otlp_receiver.addr()));
    otlp.enable_traces = true;
    otlp.enable_logs = true;
    otlp.enable_metrics = false;
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = Duration::from_secs(2);
    otlp.scheduled_delay = Duration::from_secs(60);

    let mut sentry_cfg = SentryConfig::new(format!("http://public@{}/1", sentry_receiver.addr()));
    sentry_cfg.connect_timeout = Duration::from_secs(2);
    sentry_cfg.request_timeout = Duration::from_secs(2);
    sentry_cfg.shutdown_timeout = Duration::from_secs(2);

    let mut config = TelemetryConfig::offline(
        "edge-api",
        compliance,
        TelemetryPerimeter::Isolated {
            project_id: PROJECT.to_owned(),
            allowed_region: region.clone(),
            allowed_destinations: vec![
                allow_loopback(
                    "synthetic-otlp",
                    DestinationKind::OtlpCollector,
                    otlp_receiver.addr(),
                    &region,
                ),
                allow_loopback(
                    "synthetic-sentry",
                    DestinationKind::SentryIngest,
                    sentry_receiver.addr(),
                    &region,
                ),
            ],
            denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
        },
    );
    config.build = "0.1.0".to_owned();
    config.enable_network = true;
    config.otlp = Some(otlp);
    config.sentry = Some(sentry_cfg);

    let guard = oxi_telemetry::init(&config)?;
    expect(
        guard.subscriber_installed() && guard.otlp_active() && guard.sentry_active(),
        "isolated subprocess must initialize subscriber, OTLP, and Sentry",
    )?;

    let app = Router::new()
        .route("/healthy", get(|| async { StatusCode::OK }))
        .route(
            "/broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .layer(guard.http_layer());

    let traceparent = format!("00-{FIXED_TRACE_ID}-{PARENT_SPAN_ID}-01");
    let sentry_trace = format!("{FIXED_TRACE_ID}-{PARENT_SPAN_ID}-1");
    let expected_trace_bytes = TraceId::from_hex(FIXED_TRACE_ID)?.to_bytes().to_vec();

    match scenario {
        "healthy" => {
            let req = Request::builder()
                .uri("/healthy")
                .header(TRACEPARENT_HEADER, &traceparent)
                .header("sentry-trace", &sentry_trace)
                .body(Body::empty())?;
            let resp = app.oneshot(req).await?;
            expect(
                resp.status() == StatusCode::OK,
                "GET /healthy must return 200",
            )?;

            guard.shutdown().await;

            let sentry_items = parse_raw_sentry_envelope_items(&sentry_receiver.received())?;
            let counts = count_by_type(&sentry_items);
            expect(
                counts.get("event").copied().unwrap_or(0) == 0
                    && counts.get("transaction").copied().unwrap_or(0) == 0
                    && counts.get("span").copied().unwrap_or(0) == 0
                    && sentry_items.is_empty(),
                &format!("healthy request must emit 0 Sentry envelope items, got {counts:?}"),
            )?;

            let trace_ids = otlp_trace_ids(&otlp_receiver.received())?;
            expect(
                trace_ids.iter().any(|id| id == &expected_trace_bytes),
                &format!(
                    "OTLP /v1/traces must receive healthy HTTP span with trace_id {FIXED_TRACE_ID}"
                ),
            )?;
        }
        "broken" => {
            let req = Request::builder()
                .uri(format!("/broken?secret={QUERY_SECRET}&email={EMAIL_PII}"))
                .header(TRACEPARENT_HEADER, &traceparent)
                .header("sentry-trace", &sentry_trace)
                .header("authorization", format!("Bearer {HEADER_SECRET}"))
                .header("cookie", format!("session={COOKIE_SECRET}"))
                .body(Body::empty())?;
            let resp = app.oneshot(req).await?;
            expect(
                resp.status() == StatusCode::INTERNAL_SERVER_ERROR,
                "GET /broken must return 500",
            )?;

            guard.shutdown().await;

            let sentry_received = sentry_receiver.received();
            let otlp_received = otlp_receiver.received();

            for wire_req in sentry_received.iter().chain(&otlp_received) {
                let text = String::from_utf8_lossy(&wire_req.body);
                for secret in [QUERY_SECRET, HEADER_SECRET, COOKIE_SECRET, EMAIL_PII] {
                    expect(
                        !text.contains(secret),
                        &format!(
                            "marker `{secret}` leaked in outbound payload to {} under `{profile}`",
                            wire_req.path
                        ),
                    )?;
                }
            }

            let sentry_items = parse_raw_sentry_envelope_items(&sentry_received)?;
            let counts = count_by_type(&sentry_items);
            expect(
                counts.get("event").copied().unwrap_or(0) == 1
                    && counts.get("transaction").copied().unwrap_or(0) == 0
                    && counts.get("span").copied().unwrap_or(0) == 0,
                &format!(
                    "failing request must emit exact 1 event, 0 transaction, 0 span; got {counts:?}"
                ),
            )?;

            let event_payload = sentry_items
                .iter()
                .find(|(kind, _)| kind == "event")
                .map(|(_, body)| body.as_slice())
                .ok_or("missing Sentry event item")?;
            let event: Value = serde_json::from_slice(event_payload)?;

            expect(
                event["tags"]["trace_id"].as_str() == Some(FIXED_TRACE_ID),
                &format!("Sentry event tags.trace_id must equal {FIXED_TRACE_ID}: {event}"),
            )?;
            expect(
                event.get("contexts").and_then(|c| c.get("trace")).is_none(),
                &format!("Sentry event must NOT emit ungrounded contexts.trace: {event}"),
            )?;
            expect(
                event.get("server_name").is_none() && event.get("fingerprint").is_none(),
                &format!("server_name and fingerprint must be absent: {event}"),
            )?;

            if strict_projection {
                expect(
                    event["message"].as_str() == Some(REPLACED_FREE_TEXT),
                    &format!("strict profile must replace free text message: {event}"),
                )?;
                let tags = event["tags"]
                    .as_object()
                    .ok_or("strict Sentry event missing tags object")?;
                for key in tags.keys() {
                    expect(
                        ALLOWED_EVENT_FIELDS.contains(&key.as_str()),
                        &format!("disallowed tag `{key}` left under `{profile}`: {event}"),
                    )?;
                }
            }

            let span_trace_ids = otlp_trace_ids(&otlp_received)?;
            expect(
                span_trace_ids.iter().any(|id| id == &expected_trace_bytes),
                &format!("OTLP /v1/traces must correlate with {FIXED_TRACE_ID}"),
            )?;
            let log_trace_ids = otlp_log_trace_ids(&otlp_received)?;
            expect(
                log_trace_ids.iter().any(|id| id == &expected_trace_bytes),
                &format!("OTLP /v1/logs must correlate with {FIXED_TRACE_ID}"),
            )?;
        }
        "direct-tx" => {
            let tx_ctx = sentry::TransactionContext::continue_from_headers(
                "synthetic.op",
                "http.server",
                [("sentry-trace", sentry_trace.as_str())],
            );
            expect(
                tx_ctx.sampled() == Some(true),
                "incoming sentry-trace header with -1 must parse parent_sampled = Some(true)",
            )?;

            let tx = sentry::start_transaction(tx_ctx);
            let child = tx.start_child("db.query", "SELECT 1");
            child.finish();
            tx.finish();

            guard.shutdown().await;

            let sentry_items = parse_raw_sentry_envelope_items(&sentry_receiver.received())?;
            let counts = count_by_type(&sentry_items);
            expect(
                counts.get("transaction").copied().unwrap_or(0) == 0
                    && counts.get("span").copied().unwrap_or(0) == 0
                    && counts.get("event").copied().unwrap_or(0) == 0,
                &format!(
                    "direct parent-sampled Sentry transaction must emit 0 transaction/span/event items; got {counts:?}"
                ),
            )?;
        }
        other => return Err(format!("unknown scenario `{other}`").into()),
    }

    Ok(())
}
