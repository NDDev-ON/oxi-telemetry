#![cfg(all(feature = "axum", feature = "sentry"))]

//! Verifies that repeated 5xx failures under load spend one Sentry event per failure run instead
//! of exhausting Sentry quotas.

mod support {
    pub mod receiver;
    pub mod sentry;
}

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::{Request, StatusCode};
use oxi_telemetry::{ComplianceProfile, SentryConfig, TelemetryConfig, TelemetryPerimeter};
use serde_json::Value;
use support::receiver::Receiver;
use tower::ServiceExt as _;

const REQUESTS: usize = 1_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_thousand_failed_requests_are_one_sentry_event_for_each_failure() {
    let sentry = Receiver::start().await.expect("a socket for Sentry");
    let mut config = TelemetryConfig::offline(
        "shop-api",
        ComplianceProfile::None,
        TelemetryPerimeter::SharedInfra,
    );
    config.enable_network = true;
    config.sentry = Some(SentryConfig::new(format!(
        "http://public@{}/1",
        sentry.addr()
    )));
    let guard = oxi_telemetry::init(&config).expect("telemetry starts");
    assert!(guard.sentry_active() && guard.subscriber_installed());
    let service = guard.identity().service.clone();

    let app = Router::new()
        .route("/orders", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
        .route("/users", get(|| async { StatusCode::BAD_GATEWAY }))
        .route("/files", get(|| async { StatusCode::GATEWAY_TIMEOUT }))
        .route(
            "/broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route(
            "/also-broken",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route("/not-built", get(|| async { StatusCode::NOT_IMPLEMENTED }))
        .layer(guard.http_layer());
    let ask = |uri: &'static str| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            app.oneshot(request).await.expect("answer").status()
        }
    };

    for request in 0..REQUESTS {
        let route = ["/orders", "/users", "/files"][request % 3];
        assert!(ask(route).await.is_server_error());
    }
    for _ in 0..REQUESTS {
        assert_eq!(ask("/broken").await, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(ask("/also-broken").await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ask("/not-built").await, StatusCode::NOT_IMPLEMENTED);
    for _ in 0..REQUESTS {
        assert_eq!(ask("/nothing").await, StatusCode::NOT_FOUND);
    }

    guard.shutdown().await;
    let events = support::sentry::events(&sentry.received()).expect("envelopes");
    fn text(value: &Value) -> &str {
        value.as_str().unwrap_or("-")
    }
    let told: Vec<(&str, &str)> = events
        .iter()
        .map(|event| {
            (
                text(&event["message"]),
                text(&event["tags"]["route_template"]),
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            ("http request unavailable", "/orders"),
            ("http request failed", "/broken"),
            ("http request failed", "/also-broken"),
            ("http request failed", "/not-built"),
        ],
        "{} requests met a failure",
        2 * REQUESTS + 2
    );
    for event in &events {
        let tags = &event["tags"];
        assert_eq!(tags["service_alias"], service.as_str());
        assert_eq!(tags["status_class"], "5xx");
        assert!(tags["error_category"].is_string() && tags["trace_id"].is_string());
    }
}
