#![cfg(all(feature = "otlp", feature = "sentry"))]

//! Raw wire-byte verification across `None`, `Minimized`, `Strict`, and `None` with
//! `ScrubProfile::Strict`: inspects the actual HTTP bodies posted by the real Sentry client and
//! real OTLP exporter to loopback TCP sockets.
//!
//! Verifies four marker classes:
//! - Exception types derived from custom `Debug` output on an error chain (never emitted).
//! - Exception display values (replaced under `Minimized`, `Strict`, and `None` + `Strict` scrub).
//! - Host names (`server_name`), both explicit and SDK-auto-detected (never emitted).
//! - Runtime-constructed span names (`otel.name` and formatted names; replaced under `Minimized`,
//!   `Strict`, and `None` + `Strict` scrub).
//! - Zero `fingerprint` keys emitted on the wire.

mod support {
    pub mod receiver;
    pub mod sentry;
}

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::process::Command;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry::trace::{Span as _, Tracer as _, TracerProvider as _};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use oxi_telemetry::{
    AllowedDestination, AwsLcSentryTransportFactory, ComplianceProfile, DestinationKind,
    OtlpConfig, ResidencyRegion, ScrubProfile, TelemetryConfig, TelemetryPerimeter,
    project_sentry_event,
};
use prost::Message as _;
use serde_json::Value;
use support::receiver::Receiver;

type Outcome<T> = Result<T, Box<dyn Error>>;

const CHILD_PROFILE: &str = "OXI_TELEMETRY_RAW_PROFILE";
const CHILD_TEST: &str = "one_profile_in_a_process_of_its_own";
const STRICT_SCRUB_WITHOUT_COMPLIANCE: &str = "none-strict-scrub";
const PROFILES: [&str; 4] = [
    "none",
    "minimized",
    "strict",
    STRICT_SCRUB_WITHOUT_COMPLIANCE,
];

const TYPE_OUTER: &str = "typemarkerouter";
const TYPE_INNER: &str = "typemarkerinner";
const VALUE_OUTER: &str = "valuemarkerouter";
const VALUE_INNER: &str = "valuemarkerinner";
const HOST: &str = "hostmarkerserver";
const SPAN: &str = "spanmarkerpatient";
const HOST_KEY: &str = "\"server_name\"";
const FINGERPRINT_KEY: &str = "fingerprint";
const NEVER: [&str; 5] = [TYPE_OUTER, TYPE_INNER, HOST, HOST_KEY, FINGERPRINT_KEY];
const TEXTS: [&str; 3] = [VALUE_OUTER, VALUE_INNER, SPAN];
const NAMED_IN_THE_CODE: &str = "orders.relay";
const REPLACED: &str = "[REDACTED_FREE_TEXT]";
const PROJECT: &str = "tenant-a";

#[test]
fn no_marker_is_in_the_bytes_that_leave_under_any_profile() {
    if std::env::var_os(CHILD_PROFILE).is_some() {
        return;
    }
    for profile in PROFILES {
        let mut child = Command::new(std::env::current_exe().expect("this test"));
        child
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads", "1"])
            .env_clear()
            .env(CHILD_PROFILE, profile);
        for kept in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "SYSTEMROOT"] {
            if let Some(value) = std::env::var_os(kept) {
                child.env(kept, value);
            }
        }
        let output = child.output().expect("child process");
        assert!(
            output.status.success(),
            "`{profile}`:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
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
    runtime.block_on(program(&profile)).expect("the program");
}

struct AlreadyRegistered(TokenRefused);

impl fmt::Debug for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TYPE_OUTER} could not be registered")
    }
}

impl fmt::Display for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{VALUE_OUTER} is already registered")
    }
}

impl Error for AlreadyRegistered {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

struct TokenRefused;

impl fmt::Debug for TokenRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TYPE_INNER} was refused")
    }
}

impl fmt::Display for TokenRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the token of {VALUE_INNER} was refused")
    }
}

impl Error for TokenRefused {}

fn allowed(addr: SocketAddr, region: &ResidencyRegion) -> AllowedDestination {
    AllowedDestination {
        destination_id: "collector".to_owned(),
        kind: DestinationKind::OtlpCollector,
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

fn expect(holds: bool, what: &str) -> Outcome<()> {
    if holds { Ok(()) } else { Err(what.into()) }
}

fn chain(event: &Value, part: &str) -> Vec<String> {
    event["exception"]["values"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|exception| exception[part].as_str().map(str::to_owned))
        .collect()
}

async fn program(profile: &str) -> Outcome<()> {
    let strict_scrub = profile == STRICT_SCRUB_WITHOUT_COMPLIANCE;
    let compliance = if strict_scrub {
        ComplianceProfile::None
    } else {
        ComplianceProfile::from_str(profile)?
    };
    let strict_projection = compliance.requires_strict_projection();
    let replaced = strict_projection || strict_scrub;
    let strict_profile = strict_scrub || compliance == ComplianceProfile::Strict;
    let region = ResidencyRegion::new("region-a")?;

    let collector = Receiver::start().await?;
    let mut otlp = OtlpConfig::http_protobuf(format!("http://{}", collector.addr()));
    otlp.enable_logs = false;
    otlp.enable_metrics = false;
    otlp.scheduled_delay = Duration::from_secs(60);
    let mut config = TelemetryConfig::offline(
        "shop-api",
        compliance,
        TelemetryPerimeter::Isolated {
            project_id: PROJECT.to_owned(),
            allowed_destinations: vec![allowed(collector.addr(), &region)],
            allowed_region: region,
            denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
        },
    );
    if strict_scrub {
        config.scrub_profile = Some(ScrubProfile::Strict);
    }
    config.enable_network = true;
    config.otlp = Some(otlp);
    let guard = oxi_telemetry::init(&config)?;
    expect(
        guard.subscriber_installed(),
        "the process has one subscriber",
    )?;

    tracing::info_span!("orders.relay").in_scope(|| ());
    tracing::info_span!("lookup", otel.name = %format!("GET /patients/{SPAN}")).in_scope(|| ());
    let tracer = guard
        .otlp_providers()
        .and_then(|providers| providers.tracer_provider.as_ref())
        .ok_or("no traces")?
        .tracer("shop-worker");
    tracer
        .span_builder(format!("relay for {SPAN}"))
        .start(&tracer)
        .end();

    let with_a_host = Receiver::start().await?;
    let with_its_own_host = Receiver::start().await?;
    let timeout = Duration::from_secs(3);
    let client = |receiver: &Receiver,
                  host: Option<&'static str>|
     -> Outcome<Arc<sentry::Client>> {
        let projection = Arc::new(guard.projection().clone());
        let mut options = sentry::ClientOptions::new()
            .dsn(&format!("http://public@{}/1", receiver.addr()))
            .transport(AwsLcSentryTransportFactory::new(timeout, timeout)?)
            .before_send(move |event| project_sentry_event(event, &projection, strict_projection));
        if let Some(host) = host {
            options = options.server_name(host);
        }
        Ok(Arc::new(sentry::Client::with_options(
            sentry::apply_defaults(options),
        )))
    };
    let of_the_error = client(&with_a_host, Some(HOST))?;
    let of_the_message = client(&with_its_own_host, None)?;
    sentry::Hub::new(Some(Arc::clone(&of_the_error)), Arc::default())
        .capture_error(&AlreadyRegistered(TokenRefused));
    sentry::Hub::new(Some(Arc::clone(&of_the_message)), Arc::default())
        .capture_message("a fixed text", sentry::Level::Info);
    tokio::task::spawn_blocking(move || {
        of_the_error.close(Some(timeout));
        of_the_message.close(Some(timeout));
    })
    .await?;
    guard.shutdown().await;

    let to_collector = collector.received();
    let chained = with_a_host.received();
    let plain = with_its_own_host.received();
    expect(
        !to_collector.is_empty() && !chained.is_empty() && !plain.is_empty(),
        "all three sockets got something",
    )?;
    let mut arrived: Vec<&str> = Vec::new();
    for request in to_collector.iter().chain(&chained).chain(&plain) {
        let bytes = String::from_utf8_lossy(&request.body).to_lowercase();
        if let Some(marker) = NEVER.iter().find(|marker| bytes.contains(**marker)) {
            return Err(format!(
                "`{marker}` is in the bytes that left under `{profile}` to {}",
                request.path
            )
            .into());
        }
        arrived.extend(TEXTS.into_iter().filter(|text| bytes.contains(*text)));
    }
    arrived.sort_unstable();
    arrived.dedup();
    if replaced {
        expect(
            arrived.is_empty(),
            &format!("under `{profile}` a text is in the bytes that left: {arrived:?}"),
        )?;
    } else {
        expect(
            arrived.len() == TEXTS.len(),
            &format!("under `none` every plain text arrives cleaned: {arrived:?}"),
        )?;
    }

    let events = support::sentry::events(&chained)?;
    let [of_the_chain] = events.as_slice() else {
        return Err(format!("one event of the chained error: {events:?}").into());
    };
    expect(
        chain(of_the_chain, "type") == ["Error", "Error"],
        &format!("the types of the chain under `{profile}`: {of_the_chain}"),
    )?;
    let cleaned = [
        format!("the token of {VALUE_INNER} was refused"),
        format!("{VALUE_OUTER} is already registered"),
    ];
    let values = chain(of_the_chain, "value");
    expect(
        if replaced {
            values == [REPLACED, REPLACED]
        } else {
            values == cleaned
        },
        &format!("the values of the chain under `{profile}`: {values:?}"),
    )?;

    let events = support::sentry::events(&plain)?;
    let [of_the_text] = events.as_slice() else {
        return Err(format!("one event of the plain message: {events:?}").into());
    };
    expect(
        of_the_text["message"].is_string() && of_the_text["exception"]["values"].is_null(),
        &format!("a message and no exception: {of_the_text}"),
    )?;
    for event in [of_the_chain, of_the_text] {
        expect(
            event.get("server_name").is_none() && event.get("fingerprint").is_none(),
            &format!("no host name and no fingerprint under `{profile}`: {event}"),
        )?;
    }

    let mut names = Vec::new();
    for request in to_collector.iter().filter(|r| r.path == "/v1/traces") {
        let export = ExportTraceServiceRequest::decode(request.body.as_slice())?;
        let spans = export
            .resource_spans
            .into_iter()
            .flat_map(|resource| resource.scope_spans)
            .flat_map(|scope| scope.spans);
        names.extend(spans.map(|span| span.name));
    }
    names.sort();
    let mut expected = if strict_profile {
        vec![REPLACED.to_owned(); 3]
    } else if replaced {
        vec![
            REPLACED.to_owned(),
            REPLACED.to_owned(),
            NAMED_IN_THE_CODE.to_owned(),
        ]
    } else {
        vec![
            format!("GET /patients/{SPAN}"),
            NAMED_IN_THE_CODE.to_owned(),
            format!("relay for {SPAN}"),
        ]
    };
    expected.sort();
    expect(
        names == expected,
        &format!("the span names under `{profile}`: {names:?}"),
    )
}
