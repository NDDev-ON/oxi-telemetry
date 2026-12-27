#![cfg(feature = "sentry")]

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use oxi_telemetry::{
    AllowlistProjection, AwsLcSentryTransportFactory, ProjectingStderrLayer, ScrubProfile,
    Scrubber, build_sentry_tracing_layers,
};
use tracing_subscriber::fmt::MakeWriter as _;
use tracing_subscriber::layer::SubscriberExt as _;

#[test]
fn sentry_skips_sdk_export_failures_but_keeps_other_errors_and_breadcrumbs() {
    static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let projection = Arc::new(AllowlistProjection::new(
        Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber"),
    ));
    let local =
        ProjectingStderrLayer::with_writer(Arc::clone(&projection), false, || OUTPUT.make_writer());
    let (tx, rx) = mpsc::channel();
    let timeout = Duration::from_secs(1);
    let options = sentry::ClientOptions::new()
        .dsn("http://public@127.0.0.1:1/1")
        .transport(AwsLcSentryTransportFactory::new(timeout, timeout).expect("transport"))
        .before_send(move |event| {
            tx.send(event).expect("capture error before transport");
            None
        });
    sentry::Hub::main().bind_client(Some(Arc::new(sentry::Client::with_options(options))));
    let subscriber = tracing_subscriber::registry()
        .with(local)
        .with(build_sentry_tracing_layers());
    tracing::subscriber::set_global_default(subscriber).expect("isolated subscriber");

    #[cfg(feature = "otlp")]
    fail_log_export(projection).expect("loopback log export");
    #[cfg(not(feature = "otlp"))]
    tracing::error!(name: "BatchLogProcessor.ExportError", target: "opentelemetry_sdk", "logs");
    tracing::error!(name: "PeriodicReader.ExportError", target: "opentelemetry_sdk", "metrics");
    tracing::error!(name: "BatchSpanProcessor.ExportError", target: "opentelemetry_sdk::trace", "spans");
    let output = String::from_utf8(OUTPUT.lock().expect("local output").clone()).expect("utf8");
    assert!(output.lines().any(|line| {
        let event: serde_json::Value = serde_json::from_str(line).expect("local JSON");
        event["target"] == "opentelemetry_sdk"
            && event["event"] == "BatchLogProcessor.ExportError"
            && event["level"] == "ERROR"
    }));
    assert!(rx.try_recv().is_err(), "SDK export failure reached Sentry");

    tracing::warn!(target: "opentelemetry_sdk", "still a breadcrumb");
    tracing::error!(name: "BatchLogProcessor.ExportError", target: "orders", "app error");
    tracing::error!(name: "BatchLogProcessor.ExportError", target: "opentelemetry_sdk_extra", "similar prefix");
    tracing::error!(name: "BatchLogProcessor.ExportError", target: "orders::opentelemetry_sdk", "nested name");
    tracing::error!(name: "InstrumentCreationFailed", target: "opentelemetry_sdk", "other SDK error");

    let events = rx.try_iter().collect::<Vec<_>>();
    let targets = events
        .iter()
        .map(|e| e.logger.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(
        targets,
        [
            Some("orders"),
            Some("opentelemetry_sdk_extra"),
            Some("orders::opentelemetry_sdk"),
            Some("opentelemetry_sdk"),
        ]
    );
    assert!(events[0].breadcrumbs.values.iter().any(|crumb| {
        crumb.category.as_deref() == Some("opentelemetry_sdk")
            && crumb.message.as_deref() == Some("still a breadcrumb")
    }));
}

#[cfg(feature = "otlp")]
fn fail_log_export(projection: Arc<AllowlistProjection>) -> Result<(), Box<dyn std::error::Error>> {
    use opentelemetry::logs::{Logger as _, LoggerProvider as _};
    use oxi_telemetry::{
        ComplianceProfile, OtlpConfig, OtlpServiceIdentity, TelemetryPerimeter,
        build_otlp_providers_with_endpoints, validate_otlp_endpoints,
    };

    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let mut config = OtlpConfig::http_protobuf(format!("http://{addr}"));
    config.enable_metrics = false;
    config.enable_traces = false;
    config.export_timeout = Duration::from_millis(250);
    let endpoints = validate_otlp_endpoints(
        &config,
        &TelemetryPerimeter::SharedInfra,
        ComplianceProfile::None,
        &[],
    )?;
    let mut providers = build_otlp_providers_with_endpoints(
        &config,
        &endpoints,
        ComplianceProfile::None,
        projection,
        OtlpServiceIdentity {
            service_alias: "orders",
            build: "test",
            slot: None,
            release_digest: None,
        },
    )?;
    let provider = providers
        .logger_provider
        .as_ref()
        .ok_or("missing logger provider")?;
    let logger = provider.logger("orders");
    logger.emit(logger.create_log_record());
    assert!(provider.force_flush().is_err());
    providers.shutdown_gracefully();
    Ok(())
}
