#![cfg(feature = "axum")]

//! Verifies HTTP request lifecycle lines emitted by `TelemetryHttpLayer`: severity, event name,
//! `ErrorCategory`, probe silence (`/healthz`, `/readyz`), `x-request-id` derivation, and trace ID
//! propagation to nested stderr lines.

mod support {
    pub mod lines;
}

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::response::IntoResponse;
use axum::routing::get;
use http::{Method, Request, Response, StatusCode, Uri};
use oxi_telemetry::{
    AllowlistProjection, ErrorCategory, PROBE_ROUTES, ProjectingStderrLayer, ScrubError,
    ScrubProfile, Scrubber, TelemetryHttpLayer, TraceContextHeaders, parse_traceparent_trace_id,
};
use serde_json::Value;
use support::lines::Lines;
use tower::{Layer as _, ServiceExt as _};
use tracing_subscriber::layer::SubscriberExt as _;

fn read_lines(
    strict_projection: bool,
) -> Result<(Lines, tracing::subscriber::DefaultGuard), ScrubError> {
    let lines = Lines::default();
    let writer = lines.clone();
    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let layer =
        ProjectingStderrLayer::with_writer(projection, strict_projection, move || writer.clone());
    let subscriber = tracing_subscriber::registry().with(layer);
    Ok((lines, tracing::subscriber::set_default(subscriber)))
}

async fn ask(app: &Router, method: Method, uri: &'static str) -> Response<Body> {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = method;
    *request.uri_mut() = Uri::from_static(uri);
    match app.clone().oneshot(request).await {
        Ok(answer) => answer,
        Err(never) => match never {},
    }
}

fn shop() -> Router {
    Router::new()
        .route("/orders/{id}", get(|| async { "order" }))
        .route(
            "/stock",
            get(|| async {
                tracing::info!("stock checked");
                tracing::info_span!("stock.reserve")
                    .in_scope(|| tracing::warn!(name: "stock.low", "only one left"));
                "stock"
            }),
        )
        .route(
            "/broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route(
            "/also-broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route("/not-built", get(|| async { StatusCode::NOT_IMPLEMENTED }))
        .route("/down", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
        .route("/gateway", get(|| async { StatusCode::BAD_GATEWAY }))
        .route(
            "/store-down",
            get(|| async {
                let mut answer = StatusCode::SERVICE_UNAVAILABLE.into_response();
                answer.extensions_mut().insert(ErrorCategory::Database);
                answer
            }),
        )
        .route(
            "/healthz",
            get(|ids: axum::Extension<TraceContextHeaders>| async move { ids.trace_id.clone() })
                .post(|| async { "posted" }),
        )
        .route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
        .layer(TelemetryHttpLayer::new("shop-api"))
}

fn told(lines: &Lines) -> Vec<(String, String, String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    lines
        .read()
        .iter()
        .map(|line| {
            (
                text(&line["level"]),
                text(&line["event"]),
                text(&line["fields"]["error_category"]),
                text(&line["fields"]["repeated"]),
            )
        })
        .collect()
}

fn line(level: &str, event: &str, kind: &str, repeated: &str) -> (String, String, String, String) {
    (
        level.to_owned(),
        event.to_owned(),
        kind.to_owned(),
        repeated.to_owned(),
    )
}

#[tokio::test]
async fn an_answer_below_500_is_one_info_line_and_says_its_kind_from_400_up() {
    let (lines, _subscriber) = read_lines(true).expect("lines");
    let app = shop();
    ask(&app, Method::GET, "/orders/7").await;
    ask(&app, Method::GET, "/nothing").await;
    ask(&app, Method::DELETE, "/orders/7").await;
    assert_eq!(
        told(&lines),
        [
            line("INFO", "http.request_completed", "-", "-"),
            line("INFO", "http.request_completed", "not_found", "-"),
            line("INFO", "http.request_completed", "unknown", "-"),
        ]
    );
    let written = lines.read();
    assert_eq!(written[0]["fields"]["route_template"], "/orders/{id}");
    assert_eq!(written[1]["fields"]["route_template"], "/<unmatched>");
    assert_eq!(written[2]["fields"]["status_class"], "4xx");
}

#[tokio::test]
async fn a_defect_is_one_error_line_for_its_route_and_status_and_warn_lines_after() {
    let (lines, _subscriber) = read_lines(true).expect("lines");
    let app = shop();
    for _ in 0..3 {
        ask(&app, Method::GET, "/broken").await;
    }
    ask(&app, Method::GET, "/also-broken").await;
    ask(&app, Method::GET, "/not-built").await;
    ask(&app, Method::GET, "/broken").await;
    assert_eq!(
        told(&lines),
        [
            line("ERROR", "http.request_failed", "internal", "-"),
            line("WARN", "http.request_failed", "internal", "1"),
            line("WARN", "http.request_failed", "internal", "2"),
            line("ERROR", "http.request_failed", "internal", "-"),
            line("ERROR", "http.request_failed", "internal", "-"),
            line("WARN", "http.request_failed", "internal", "3"),
        ]
    );
    for written in lines.read() {
        let fields = &written["fields"];
        assert_eq!(fields["status_class"], "5xx");
        assert_eq!(fields["service_alias"], "shop-api");
        assert!(fields["route_template"].is_string() && fields["trace_id"].is_string());
    }
}

#[tokio::test]
async fn an_outage_is_one_error_line_for_the_whole_service() {
    let (lines, _subscriber) = read_lines(true).expect("lines");
    let app = shop();
    ask(&app, Method::GET, "/down").await;
    ask(&app, Method::GET, "/gateway").await;
    ask(&app, Method::GET, "/store-down").await;
    ask(&app, Method::GET, "/down").await;
    assert_eq!(
        told(&lines),
        [
            line("ERROR", "http.request_unavailable", "unknown", "-"),
            line("WARN", "http.request_unavailable", "upstream", "1"),
            line("WARN", "http.request_unavailable", "database", "2"),
            line("WARN", "http.request_unavailable", "unknown", "3"),
        ]
    );
}

#[tokio::test]
async fn a_request_that_ends_without_an_answer_is_a_defect() {
    let (lines, _subscriber) = read_lines(true).expect("lines");
    let failing = TelemetryHttpLayer::new("shop-api").layer(tower::service_fn(
        |_request: Request<()>| async { Err::<Response<()>, _>("the connection broke") },
    ));
    for _ in 0..2 {
        let ended = failing.clone().oneshot(Request::new(())).await;
        assert_eq!(ended.err(), Some("the connection broke"));
    }
    assert_eq!(
        told(&lines),
        [
            line("ERROR", "http.request_failed", "internal", "-"),
            line("WARN", "http.request_failed", "internal", "1"),
        ]
    );
    assert_eq!(lines.read()[0]["fields"]["status_class"], "error");
}

#[tokio::test]
async fn a_probe_gets_its_ids_and_no_line_whatever_it_answers() {
    let (lines, _subscriber) = read_lines(false).expect("lines");
    let app = shop();
    assert_eq!(PROBE_ROUTES, ["/healthz", "/readyz"]);

    let alive = ask(&app, Method::GET, "/healthz").await;
    let trace = alive.headers()["traceparent"]
        .to_str()
        .expect("traceparent");
    let trace = parse_traceparent_trace_id(trace).expect("trace number");
    assert_eq!(alive.headers()["x-request-id"], trace.as_str());
    let seen_by_the_handler = axum::body::to_bytes(alive.into_body(), 64)
        .await
        .expect("body");
    assert_eq!(seen_by_the_handler, trace.as_bytes());

    let not_ready = ask(&app, Method::GET, "/readyz").await;
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(not_ready.headers().contains_key("x-request-id"));
    ask(&app, Method::HEAD, "/healthz").await;
    assert_eq!(told(&lines), [], "a probe wrote a line");

    ask(&app, Method::POST, "/healthz").await;
    assert_eq!(
        told(&lines),
        [line("INFO", "http.request_completed", "-", "-")]
    );
}

#[tokio::test]
async fn a_request_has_one_number_unless_the_caller_sent_an_id() {
    let (_lines, _subscriber) = read_lines(false).expect("lines");
    let app = shop();
    let plain = ask(&app, Method::GET, "/orders/7").await;
    let trace = plain.headers()["traceparent"]
        .to_str()
        .expect("traceparent");
    assert_eq!(
        plain.headers()["x-request-id"],
        parse_traceparent_trace_id(trace)
            .expect("trace number")
            .as_str()
    );

    let sent = Request::builder()
        .uri("/orders/7")
        .header("x-request-id", "from-the-proxy-1")
        .body(Body::empty())
        .expect("request");
    let answer = app.oneshot(sent).await.expect("answer");
    assert_eq!(answer.headers()["x-request-id"], "from-the-proxy-1");
}

#[tokio::test]
async fn every_line_written_inside_a_request_carries_its_trace_number() {
    let (lines, _subscriber) = read_lines(true).expect("lines");
    tracing::info!("before any request");
    let answer = ask(&shop(), Method::GET, "/stock").await;
    let trace = answer.headers()["traceparent"]
        .to_str()
        .expect("traceparent");
    let trace = parse_traceparent_trace_id(trace).expect("trace number");
    tracing::info_span!("job", trace_id = "not a valid trace id")
        .in_scope(|| tracing::info!("in a span without a number"));

    let written = lines.read();
    let said: Vec<(&str, Option<&str>)> = written
        .iter()
        .map(|line| {
            let name = line["event"].as_str().or(line["message"].as_str());
            (name.unwrap_or("-"), line["trace_id"].as_str())
        })
        .collect();
    assert_eq!(
        said,
        [
            ("before any request", None),
            ("stock checked", Some(trace.as_str())),
            ("stock.low", Some(trace.as_str())),
            ("http.request_completed", Some(trace.as_str())),
            ("in a span without a number", None),
        ]
    );
}

#[test]
fn a_status_says_a_kind_of_error_only_as_far_as_it_can() {
    let kinds = [
        (200, None),
        (399, None),
        (400, Some(ErrorCategory::Validation)),
        (401, Some(ErrorCategory::Auth)),
        (403, Some(ErrorCategory::Forbidden)),
        (404, Some(ErrorCategory::NotFound)),
        (405, Some(ErrorCategory::Unknown)),
        (408, Some(ErrorCategory::Timeout)),
        (409, Some(ErrorCategory::Conflict)),
        (422, Some(ErrorCategory::Validation)),
        (429, Some(ErrorCategory::RateLimited)),
        (500, Some(ErrorCategory::Internal)),
        (501, Some(ErrorCategory::Internal)),
        (502, Some(ErrorCategory::Upstream)),
        (503, Some(ErrorCategory::Unknown)),
        (504, Some(ErrorCategory::Timeout)),
        (599, Some(ErrorCategory::Internal)),
        (600, None),
    ];
    for (status, kind) in kinds {
        assert_eq!(ErrorCategory::from_http_status(status), kind, "{status}");
    }
}
