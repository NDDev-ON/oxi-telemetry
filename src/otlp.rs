use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::trace::{SpanContext, Status, TraceState};
use opentelemetry::{
    Array, Context as OtelContext, InstrumentationScope, Key, KeyValue, Value as OtelValue,
};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response, ResponseBodyTooLarge};
use opentelemetry_otlp::{
    Protocol as OtlpWireProtocol, WithExportConfig, WithHttpConfig, WithTonicConfig,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{
    BatchConfigBuilder as LogBatchConfigBuilder, BatchLogProcessor, LogProcessor, SdkLogRecord,
    SdkLogger, SdkLoggerProvider,
};
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{
    BatchConfigBuilder as SpanBatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider, Span,
    SpanData, SpanLinks, SpanProcessor,
};
use prost::Message as _;
use tonic::transport::ClientTlsConfig;
use url::Url;

use crate::compliance::{ComplianceProfile, TransferDecision};
use crate::error::{PerimeterError, TelemetryError, TlsError};
use crate::event_names::{is_request_line, stays_local_under_strict};
use crate::identity::ServiceIdentity;
use crate::perimeter::{
    DestinationKind, TelemetryPerimeter, ValidatedDestination, validate_destination_with_proxy_env,
};
use crate::projection::{AllowlistProjection, is_safe_event_name};
use crate::scrub::{REPLACED_TEXT, Scrubber};
use crate::tls::{ClientTlsIdentity, ClientTlsOptions, build_aws_lc_client_config_with_options};

mod metric_export;

pub use metric_export::{ProjectingMetricExporter, build_allowlist_metric_view};

/// Default OTLP export timeout.
pub const DEFAULT_OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default OTLP/HTTP TCP/TLS connect timeout.
pub const DEFAULT_OTLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Default OTLP graceful shutdown deadline.
pub const DEFAULT_OTLP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
/// Default OTLP batch queue capacity.
pub const DEFAULT_OTLP_MAX_QUEUE_SIZE: usize = 2048;
/// Default OTLP export batch size.
pub const DEFAULT_OTLP_MAX_BATCH_SIZE: usize = 512;
/// Default OTLP batch scheduled flush interval.
pub const DEFAULT_OTLP_SCHEDULED_DELAY: Duration = Duration::from_secs(5);
/// Default OTLP metrics export interval.
pub const DEFAULT_OTLP_METRICS_INTERVAL: Duration = Duration::from_secs(30);
/// Maximum buffered OTLP/HTTP response body size (4 MiB).
pub const MAX_OTLP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of sanitized span links retained per span under [`ComplianceProfile::None`].
pub const MAX_SANITIZED_SPAN_LINKS: usize = 16;
/// Canonical MIME content type for OTLP/HTTP binary protobuf payloads.
pub const OTLP_HTTP_CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
/// Standard resource attribute describing the deployment environment.
pub(crate) const RESOURCE_ENVIRONMENT: &str = "deployment.environment.name";

/// Standard OpenTelemetry environment variable selecting the OTLP transport protocol.
pub const OTEL_EXPORTER_OTLP_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
/// Standard OpenTelemetry environment variable selecting the generic OTLP collector endpoint.
pub const OTEL_EXPORTER_OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
/// Signal-specific verbatim OTLP traces endpoint environment variable.
pub const OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT";
/// Signal-specific verbatim OTLP metrics endpoint environment variable.
pub const OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
/// Signal-specific verbatim OTLP logs endpoint environment variable.
pub const OTEL_EXPORTER_OTLP_LOGS_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT";
/// Signal-specific OTLP traces protocol environment variable.
pub const OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL";
/// Signal-specific OTLP metrics protocol environment variable.
pub const OTEL_EXPORTER_OTLP_METRICS_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL";
/// Signal-specific OTLP logs protocol environment variable.
pub const OTEL_EXPORTER_OTLP_LOGS_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL";
/// Standard OpenTelemetry environment variable pointing to a custom PEM CA certificate file.
pub const OTEL_EXPORTER_OTLP_CERTIFICATE: &str = "OTEL_EXPORTER_OTLP_CERTIFICATE";
/// Standard OpenTelemetry environment variable pointing to a client mTLS PEM certificate file.
pub const OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE: &str = "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE";
/// Standard OpenTelemetry environment variable pointing to a client mTLS PEM private key file.
pub const OTEL_EXPORTER_OTLP_CLIENT_KEY: &str = "OTEL_EXPORTER_OTLP_CLIENT_KEY";

/// Supported OTLP binary protobuf wire protocols.
///
/// JSON OTLP (`http/json`) and unknown protocol values are rejected fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtlpProtocol {
    /// OTLP/HTTP with binary protobuf encoding (`http/protobuf`, `application/x-protobuf`).
    HttpProtobuf,
    /// OTLP/gRPC with binary protobuf encoding (`grpc`, tonic + AWS-LC TLS).
    Grpc,
}

impl OtlpProtocol {
    /// Canonical `OTEL_EXPORTER_OTLP_PROTOCOL` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpProtobuf => "http/protobuf",
            Self::Grpc => "grpc",
        }
    }

    /// Parses an `OTEL_EXPORTER_OTLP_PROTOCOL` environment value fail-closed.
    ///
    /// Accepts only `"http/protobuf"` and `"grpc"`; explicitly rejects `"http/json"`
    /// and any unrecognized or empty value.
    pub fn parse_env(raw: &str) -> Result<Self, TelemetryError> {
        match raw.trim() {
            "http/protobuf" => Ok(Self::HttpProtobuf),
            "grpc" => Ok(Self::Grpc),
            other if other.eq_ignore_ascii_case("http/json") => Err(TelemetryError::Init(
                "unsupported OTEL_EXPORTER_OTLP_PROTOCOL 'http/json'; only binary protobuf ('http/protobuf' or 'grpc') is permitted"
                    .to_owned(),
            )),
            other => Err(TelemetryError::Init(format!(
                "invalid OTEL_EXPORTER_OTLP_PROTOCOL '{other}'; expected 'http/protobuf' or 'grpc'"
            ))),
        }
    }
}

impl fmt::Display for OtlpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OtlpProtocol {
    type Err = TelemetryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse_env(raw)
    }
}

/// Telemetry signal routed over OTLP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtlpSignal {
    Traces,
    Metrics,
    Logs,
}

impl OtlpSignal {
    /// Canonical lowercase signal label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Metrics => "metrics",
            Self::Logs => "logs",
        }
    }

    /// Official OTLP/HTTP signal path suffix appended to generic endpoints.
    #[must_use]
    pub const fn http_path(self) -> &'static str {
        match self {
            Self::Traces => "/v1/traces",
            Self::Metrics => "/v1/metrics",
            Self::Logs => "/v1/logs",
        }
    }
}

/// Resolved per-signal OTLP endpoint URLs before perimeter validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOtlpEndpoints {
    pub traces: Option<String>,
    pub metrics: Option<String>,
    pub logs: Option<String>,
}

/// Perimeter-validated per-signal OTLP destinations produced by [`validate_otlp_endpoints`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOtlpEndpoints {
    pub traces: Option<ValidatedDestination>,
    pub metrics: Option<ValidatedDestination>,
    pub logs: Option<ValidatedDestination>,
}

impl ValidatedOtlpEndpoints {
    /// Returns the first populated validated destination (traces, metrics, then logs).
    #[must_use]
    pub fn first(&self) -> Option<&ValidatedDestination> {
        self.traces
            .as_ref()
            .or(self.metrics.as_ref())
            .or(self.logs.as_ref())
    }
}

/// Configuration for OTLP HTTP/protobuf (`http/protobuf`) or gRPC (`grpc`) traces, logs, and metrics export.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OtlpConfig {
    /// Generic OTLP collector endpoint (e.g. `https://otel.tenant-a.example:4318` for HTTP/protobuf
    /// or `https://otel.tenant-a.example:4317` for gRPC).
    pub endpoint: String,
    /// OTLP wire protocol (`OtlpProtocol::HttpProtobuf` or `OtlpProtocol::Grpc`).
    pub protocol: OtlpProtocol,
    /// Optional verbatim signal-specific traces endpoint (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`).
    pub traces_endpoint: Option<String>,
    /// Optional verbatim signal-specific metrics endpoint (`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`).
    pub metrics_endpoint: Option<String>,
    /// Optional verbatim signal-specific logs endpoint (`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`).
    pub logs_endpoint: Option<String>,
    /// Per-RPC / per-HTTP-request export timeout.
    pub export_timeout: Duration,
    /// Graceful flush/shutdown deadline executed off Tokio workers.
    pub shutdown_timeout: Duration,
    /// Bounded queue size for batch span and log processors.
    pub max_queue_size: usize,
    /// Maximum batch size per export RPC.
    pub max_export_batch_size: usize,
    /// Maximum delay before flushing a non-full batch.
    pub scheduled_delay: Duration,
    /// Metrics periodic export interval.
    pub metrics_export_interval: Duration,
    /// Enable OTLP traces pipeline.
    pub enable_traces: bool,
    /// Enable OTLP logs pipeline (`OpenTelemetryTracingBridge`).
    pub enable_logs: bool,
    /// Enable OTLP metrics pipeline.
    pub enable_metrics: bool,
    /// Optional custom CA root bundle and client mTLS identity (defaults to `webpki-roots` only
    /// with no client certificate).
    pub tls: ClientTlsOptions,
}

impl OtlpConfig {
    /// Creates a bounded default OTLP configuration for the given gRPC endpoint.
    ///
    /// Uses `OtlpProtocol::Grpc` by default for `:4317` callers. Use [`Self::http_protobuf`] or
    /// [`Self::from_env`] for OTLP/HTTP binary protobuf (`http/protobuf`).
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            protocol: OtlpProtocol::Grpc,
            traces_endpoint: None,
            metrics_endpoint: None,
            logs_endpoint: None,
            export_timeout: DEFAULT_OTLP_EXPORT_TIMEOUT,
            shutdown_timeout: DEFAULT_OTLP_SHUTDOWN_TIMEOUT,
            max_queue_size: DEFAULT_OTLP_MAX_QUEUE_SIZE,
            max_export_batch_size: DEFAULT_OTLP_MAX_BATCH_SIZE,
            scheduled_delay: DEFAULT_OTLP_SCHEDULED_DELAY,
            metrics_export_interval: DEFAULT_OTLP_METRICS_INTERVAL,
            enable_traces: true,
            enable_logs: true,
            enable_metrics: true,
            tls: ClientTlsOptions::default(),
        }
    }

    /// Creates a bounded OTLP/HTTP binary protobuf (`http/protobuf`) configuration for `endpoint`.
    #[must_use]
    pub fn http_protobuf(endpoint: impl Into<String>) -> Self {
        Self::new(endpoint).with_protocol(OtlpProtocol::HttpProtobuf)
    }

    /// Sets the OTLP wire protocol (`OtlpProtocol::HttpProtobuf` or `OtlpProtocol::Grpc`).
    #[must_use]
    pub const fn with_protocol(mut self, protocol: OtlpProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Configures a verbatim signal-specific traces endpoint (never appends `/v1/traces`).
    #[must_use]
    pub fn with_traces_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.traces_endpoint = Some(endpoint.into());
        self
    }

    /// Configures a verbatim signal-specific metrics endpoint (never appends `/v1/metrics`).
    #[must_use]
    pub fn with_metrics_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.metrics_endpoint = Some(endpoint.into());
        self
    }

    /// Configures a verbatim signal-specific logs endpoint (never appends `/v1/logs`).
    #[must_use]
    pub fn with_logs_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.logs_endpoint = Some(endpoint.into());
        self
    }

    /// Replaces the client TLS options used by both OTLP/HTTP and OTLP/gRPC exporters.
    #[must_use]
    pub fn with_tls_options(mut self, tls: ClientTlsOptions) -> Self {
        self.tls = tls;
        self
    }

    /// Adds one or more custom PEM-encoded CA certificates in addition to `webpki-roots`.
    #[must_use]
    pub fn with_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.tls = self.tls.with_custom_ca_pem(pem);
        self
    }

    /// Trusts ONLY the provided custom PEM-encoded CA certificates (disabling `webpki-roots`).
    #[must_use]
    pub fn with_only_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.tls = self.tls.with_only_custom_ca_pem(pem);
        self
    }

    /// Configures an optional client mTLS certificate chain and zeroized private key identity.
    #[must_use]
    pub fn with_client_identity(mut self, identity: ClientTlsIdentity) -> Self {
        self.tls = self.tls.with_client_identity(identity);
        self
    }

    /// Reads standard `OTEL_EXPORTER_OTLP_*` environment variables fail-closed.
    ///
    /// - Validates `OTEL_EXPORTER_OTLP_PROTOCOL` (and any signal-specific protocol overrides)
    ///   even when no endpoint is configured, rejecting `http/json` and unknown protocols.
    /// - Reads optional `OTEL_EXPORTER_OTLP_CERTIFICATE` (exclusive custom CA bundle replacing
    ///   `webpki-roots` per the OpenTelemetry exporter specification),
    ///   `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, and `OTEL_EXPORTER_OTLP_CLIENT_KEY` file paths
    ///   fail-closed, rejecting half-configured client identities, unreadable/empty/oversized
    ///   files, malformed PEM bundles, and mismatched client certificate/key pairs.
    /// - Defaults to [`OtlpProtocol::HttpProtobuf`] when `OTEL_EXPORTER_OTLP_PROTOCOL` is unset.
    /// - Returns `Ok(None)` when neither `OTEL_EXPORTER_OTLP_ENDPOINT` nor any signal-specific
    ///   endpoint env var is configured (no implicit loopback fallback).
    pub fn from_env() -> Result<Option<Self>, TelemetryError> {
        Self::from_env_with(|var| std::env::var(var).ok())
    }

    /// Same as [`Self::from_env`] with an injectable environment lookup for deterministic testing.
    pub fn from_env_with<F>(env_lookup: F) -> Result<Option<Self>, TelemetryError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let lookup_non_empty = |var: &str| -> Option<String> {
            env_lookup(var).and_then(|val| {
                let trimmed = val.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            })
        };

        let explicit_generic_protocol = match lookup_non_empty(OTEL_EXPORTER_OTLP_PROTOCOL) {
            Some(raw) => Some(OtlpProtocol::parse_env(&raw)?),
            None => None,
        };

        let mut resolved_protocol = explicit_generic_protocol;
        for var in [
            OTEL_EXPORTER_OTLP_TRACES_PROTOCOL,
            OTEL_EXPORTER_OTLP_METRICS_PROTOCOL,
            OTEL_EXPORTER_OTLP_LOGS_PROTOCOL,
        ] {
            if let Some(raw) = lookup_non_empty(var) {
                let parsed = OtlpProtocol::parse_env(&raw)?;
                if let Some(existing) = resolved_protocol
                    && existing != parsed
                {
                    return Err(TelemetryError::Init(format!(
                        "conflicting OTLP protocol '{parsed}' in {var} (expected '{existing}')"
                    )));
                }
                resolved_protocol = Some(parsed);
            }
        }

        let protocol = resolved_protocol.unwrap_or(OtlpProtocol::HttpProtobuf);

        let ca_cert_path = lookup_non_empty(OTEL_EXPORTER_OTLP_CERTIFICATE);
        let client_cert_path = lookup_non_empty(OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE);
        let client_key_path = lookup_non_empty(OTEL_EXPORTER_OTLP_CLIENT_KEY);

        let mut tls = ClientTlsOptions::default();
        let mut tls_configured = false;
        if let Some(ca_path) = ca_cert_path {
            tls = tls.with_only_custom_ca_file(&ca_path)?;
            tls_configured = true;
        }
        match (client_cert_path, client_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let identity = ClientTlsIdentity::from_pem_files(&cert_path, &key_path)?;
                tls = tls.with_client_identity(identity);
                tls_configured = true;
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(TlsError::IncompleteClientIdentity.into());
            }
            (None, None) => {}
        }
        if tls_configured {
            tls.validate()?;
        }

        let generic_endpoint = lookup_non_empty(OTEL_EXPORTER_OTLP_ENDPOINT);
        let traces_endpoint = lookup_non_empty(OTEL_EXPORTER_OTLP_TRACES_ENDPOINT);
        let metrics_endpoint = lookup_non_empty(OTEL_EXPORTER_OTLP_METRICS_ENDPOINT);
        let logs_endpoint = lookup_non_empty(OTEL_EXPORTER_OTLP_LOGS_ENDPOINT);

        if generic_endpoint.is_none()
            && traces_endpoint.is_none()
            && metrics_endpoint.is_none()
            && logs_endpoint.is_none()
        {
            return Ok(None);
        }

        let has_generic = generic_endpoint.is_some();
        let mut cfg = Self::new(generic_endpoint.unwrap_or_default())
            .with_protocol(protocol)
            .with_tls_options(tls);
        cfg.traces_endpoint = traces_endpoint;
        cfg.metrics_endpoint = metrics_endpoint;
        cfg.logs_endpoint = logs_endpoint;
        if !has_generic {
            cfg.enable_traces = cfg.traces_endpoint.is_some();
            cfg.enable_metrics = cfg.metrics_endpoint.is_some();
            cfg.enable_logs = cfg.logs_endpoint.is_some();
        }
        Ok(Some(cfg))
    }

    /// Resolves the final endpoint URL for `signal` per the official OTLP exporter specification.
    ///
    /// - Signal-specific endpoints (`traces_endpoint`, `metrics_endpoint`, `logs_endpoint`) are
    ///   returned **verbatim as-is** (never appending `/v1/...`).
    /// - Generic endpoints under [`OtlpProtocol::HttpProtobuf`] trim trailing `/` on the path and
    ///   append `/v1/traces`, `/v1/metrics`, or `/v1/logs` respectively.
    /// - Generic endpoints under [`OtlpProtocol::Grpc`] are returned verbatim without path suffixing.
    pub fn resolve_endpoint_for(&self, signal: OtlpSignal) -> Result<String, TelemetryError> {
        let signal_override = match signal {
            OtlpSignal::Traces => self.traces_endpoint.as_deref(),
            OtlpSignal::Metrics => self.metrics_endpoint.as_deref(),
            OtlpSignal::Logs => self.logs_endpoint.as_deref(),
        };

        if let Some(raw) = signal_override {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(PerimeterError::InvalidEndpoint {
                    kind: DestinationKind::OtlpCollector.as_str(),
                    reason: format!("OTLP {} endpoint override is empty", signal.as_str()),
                }
                .into());
            }
            return Ok(trimmed.to_owned());
        }

        let base = self.endpoint.trim();
        if base.is_empty() {
            return Err(PerimeterError::InvalidEndpoint {
                kind: DestinationKind::OtlpCollector.as_str(),
                reason: format!(
                    "OTLP {} endpoint is empty and no generic endpoint is configured",
                    signal.as_str()
                ),
            }
            .into());
        }

        match self.protocol {
            OtlpProtocol::HttpProtobuf => append_otlp_http_signal_path(base, signal),
            OtlpProtocol::Grpc => Ok(base.to_owned()),
        }
    }

    /// Resolves final endpoint URLs for all enabled signals.
    pub fn resolve_endpoints(&self) -> Result<ResolvedOtlpEndpoints, TelemetryError> {
        let traces = if self.enable_traces {
            Some(self.resolve_endpoint_for(OtlpSignal::Traces)?)
        } else {
            None
        };
        let metrics = if self.enable_metrics {
            Some(self.resolve_endpoint_for(OtlpSignal::Metrics)?)
        } else {
            None
        };
        let logs = if self.enable_logs {
            Some(self.resolve_endpoint_for(OtlpSignal::Logs)?)
        } else {
            None
        };
        Ok(ResolvedOtlpEndpoints {
            traces,
            metrics,
            logs,
        })
    }
}

fn append_otlp_http_signal_path(
    generic_endpoint: &str,
    signal: OtlpSignal,
) -> Result<String, TelemetryError> {
    let mut parsed = Url::parse(generic_endpoint).map_err(|_| PerimeterError::InvalidEndpoint {
        kind: DestinationKind::OtlpCollector.as_str(),
        reason: "URL could not be parsed".to_owned(),
    })?;
    let trimmed_path = parsed.path().trim_end_matches('/');
    let resolved_path = format!("{trimmed_path}{}", signal.http_path());
    parsed.set_path(&resolved_path);
    Ok(parsed.to_string())
}

/// Resolves every enabled OTLP signal endpoint and validates each one through [`TelemetryPerimeter`].
pub fn validate_otlp_endpoints(
    config: &OtlpConfig,
    perimeter: &TelemetryPerimeter,
    compliance: ComplianceProfile,
    transfer_decisions: &[TransferDecision],
) -> Result<ValidatedOtlpEndpoints, TelemetryError> {
    validate_otlp_endpoints_with_proxy_env(
        config,
        perimeter,
        compliance,
        transfer_decisions,
        |var| std::env::var(var).ok(),
    )
}

/// Same as [`validate_otlp_endpoints`] with an injectable environment lookup for deterministic testing.
pub fn validate_otlp_endpoints_with_proxy_env<F>(
    config: &OtlpConfig,
    perimeter: &TelemetryPerimeter,
    compliance: ComplianceProfile,
    transfer_decisions: &[TransferDecision],
    env_lookup: F,
) -> Result<ValidatedOtlpEndpoints, TelemetryError>
where
    F: Fn(&str) -> Option<String>,
{
    let resolved = config.resolve_endpoints()?;
    let validate_opt =
        |raw: Option<String>| -> Result<Option<ValidatedDestination>, TelemetryError> {
            match raw {
                Some(url) => Ok(Some(validate_destination_with_proxy_env(
                    perimeter,
                    compliance,
                    &url,
                    DestinationKind::OtlpCollector,
                    transfer_decisions,
                    &env_lookup,
                )?)),
                None => Ok(None),
            }
        };

    Ok(ValidatedOtlpEndpoints {
        traces: validate_opt(resolved.traces)?,
        metrics: validate_opt(resolved.metrics)?,
        logs: validate_opt(resolved.logs)?,
    })
}

/// Snapshot of atomic counters tracking scrubbed, stripped, and partially rejected telemetry items.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedSignalsSnapshot {
    pub attributes_stripped: u64,
    pub links_stripped: u64,
    pub spans_processed: u64,
    pub logs_processed: u64,
    pub export_partial_rejections: u64,
}

/// Lock-free counters for observability of scrubbing, projection drops, and collector partial rejections.
#[derive(Debug, Default)]
pub struct DroppedSignalCounters {
    attributes_stripped: AtomicU64,
    links_stripped: AtomicU64,
    spans_processed: AtomicU64,
    logs_processed: AtomicU64,
    export_partial_rejections: AtomicU64,
}

impl DroppedSignalCounters {
    /// Returns a consistent point-in-time snapshot of drop/strip/rejection counters.
    #[must_use]
    pub fn snapshot(&self) -> DroppedSignalsSnapshot {
        DroppedSignalsSnapshot {
            attributes_stripped: self.attributes_stripped.load(Ordering::Relaxed),
            links_stripped: self.links_stripped.load(Ordering::Relaxed),
            spans_processed: self.spans_processed.load(Ordering::Relaxed),
            logs_processed: self.logs_processed.load(Ordering::Relaxed),
            export_partial_rejections: self.export_partial_rejections.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn inc_attributes_stripped(&self, count: u64) {
        self.attributes_stripped.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn inc_links_stripped(&self, count: u64) {
        self.links_stripped.fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn inc_spans_processed(&self) {
        self.spans_processed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_logs_processed(&self) {
        self.logs_processed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_export_partial_rejections(&self, count: u64) {
        self.export_partial_rejections
            .fetch_add(count, Ordering::Relaxed);
    }
}

/// Decodes an OTLP/HTTP protobuf `Export{Trace,Metrics,Logs}ServiceResponse` payload and returns
/// the number of rejected items reported in `partial_success` (`0` on full success or invalid/empty body).
#[must_use]
pub fn parse_otlp_partial_success_rejections(signal: OtlpSignal, body: &[u8]) -> u64 {
    if body.is_empty() {
        return 0;
    }
    let rejected_i64 = match signal {
        OtlpSignal::Traces => {
            use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse;
            ExportTraceServiceResponse::decode(body)
                .ok()
                .and_then(|resp| resp.partial_success)
                .map_or(0, |ps| ps.rejected_spans)
        }
        OtlpSignal::Metrics => {
            use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceResponse;
            ExportMetricsServiceResponse::decode(body)
                .ok()
                .and_then(|resp| resp.partial_success)
                .map_or(0, |ps| ps.rejected_data_points)
        }
        OtlpSignal::Logs => {
            use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceResponse;
            ExportLogsServiceResponse::decode(body)
                .ok()
                .and_then(|resp| resp.partial_success)
                .map_or(0, |ps| ps.rejected_log_records)
        }
    };
    u64::try_from(rejected_i64).unwrap_or(0)
}

/// Shared lightweight Tokio runtime dedicated to OTLP network I/O so exporter transport tasks
/// never contend with or deadlock the caller's Tokio runtime during drop or shutdown.
fn shared_telemetry_runtime() -> Result<&'static tokio::runtime::Runtime, TelemetryError> {
    static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("oxi-telemetry-io")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|err| format!("failed to build shared telemetry Tokio runtime: {err}"))
    })
    .as_ref()
    .map_err(|msg| TelemetryError::Init(msg.clone()))
}

fn effective_export_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_OTLP_EXPORT_TIMEOUT
    } else {
        timeout
    }
}

fn effective_shutdown_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_OTLP_SHUTDOWN_TIMEOUT
    } else {
        timeout
    }
}

fn build_hardened_otlp_http_client(
    export_timeout: Duration,
    tls_options: &ClientTlsOptions,
) -> Result<reqwest::Client, TelemetryError> {
    let tls = build_aws_lc_client_config_with_options(&[b"http/1.1"], tls_options)?;
    let request_timeout = effective_export_timeout(export_timeout);
    let connect_timeout = request_timeout.min(DEFAULT_OTLP_CONNECT_TIMEOUT);
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|err| TelemetryError::Init(format!("build OTLP HTTP AWS-LC client failed: {err}")))
}

/// Hardened async OTLP/HTTP protobuf client backed by `reqwest::Client` (`rustls` + AWS-LC,
/// redirects disabled, `.no_proxy()`, bounded 4 MiB response cap) executing on
/// [`shared_telemetry_runtime`] with HTTP 2xx `partial_success` non-retry accounting.
#[derive(Debug)]
struct TokioOtlpHttpClient {
    client: reqwest::Client,
    rt_handle: tokio::runtime::Handle,
    signal: OtlpSignal,
    counters: Arc<DroppedSignalCounters>,
}

impl TokioOtlpHttpClient {
    fn new(
        client: reqwest::Client,
        rt_handle: tokio::runtime::Handle,
        signal: OtlpSignal,
        counters: Arc<DroppedSignalCounters>,
    ) -> Self {
        Self {
            client,
            rt_handle,
            signal,
            counters,
        }
    }

    async fn execute_request(
        client: reqwest::Client,
        signal: OtlpSignal,
        counters: Arc<DroppedSignalCounters>,
        request: Request<Bytes>,
    ) -> Result<Response<Bytes>, HttpError> {
        let (parts, body) = request.into_parts();

        let content_type = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        if content_type != Some(OTLP_HTTP_CONTENT_TYPE_PROTOBUF) {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "OTLP/HTTP exporter requires Content-Type '{OTLP_HTTP_CONTENT_TYPE_PROTOBUF}', got {content_type:?}"
                ),
            )));
        }

        let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
            .map_err(|err| Box::new(err) as HttpError)?;
        let url = parts.uri.to_string();
        let mut req_builder = client.request(method, url).body(body);
        for (name, val) in &parts.headers {
            req_builder = req_builder.header(name, val);
        }

        let mut resp = req_builder
            .send()
            .await
            .map_err(|err| Box::new(err) as HttpError)?;
        let status = resp.status();
        let headers = resp.headers().clone();

        if let Some(len) = resp.content_length()
            && len > MAX_OTLP_RESPONSE_BYTES as u64
        {
            return Err(Box::new(ResponseBodyTooLarge::new()));
        }

        let mut resp_body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| Box::new(err) as HttpError)?
        {
            if resp_body.len().saturating_add(chunk.len()) > MAX_OTLP_RESPONSE_BYTES {
                return Err(Box::new(ResponseBodyTooLarge::new()));
            }
            resp_body.extend_from_slice(&chunk);
        }

        if status.is_success() && !resp_body.is_empty() {
            let rejected = parse_otlp_partial_success_rejections(signal, &resp_body);
            if rejected > 0 {
                counters.inc_export_partial_rejections(rejected);
            }
        }

        let mut builder = Response::builder().status(status);
        if let Some(hdrs) = builder.headers_mut() {
            *hdrs = headers;
        }
        builder
            .body(Bytes::from(resp_body))
            .map_err(|err| Box::new(err) as HttpError)
    }
}

impl HttpClient for TokioOtlpHttpClient {
    fn send_bytes<'a, 'b>(
        &'a self,
        request: Request<Bytes>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, HttpError>> + Send + 'b>>
    where
        'a: 'b,
        Self: 'b,
    {
        let client = self.client.clone();
        let rt_handle = self.rt_handle.clone();
        let signal = self.signal;
        let counters = Arc::clone(&self.counters);
        Box::pin(async move {
            rt_handle
                .spawn(Self::execute_request(client, signal, counters, request))
                .await
                .map_err(|err| Box::new(err) as HttpError)?
        })
    }
}

/// Scrubs a single OpenTelemetry `KeyValue` attribute using the active [`Scrubber`].
#[must_use]
pub fn scrub_otel_key_value(kv: KeyValue, scrubber: &Scrubber) -> KeyValue {
    let key = kv.key.as_str();
    if scrubber.is_numeric_token_counter_key(key) && matches!(kv.value, OtelValue::I64(n) if n >= 0)
    {
        return kv;
    }
    if scrubber.is_sensitive_key(key) {
        return KeyValue::new(kv.key, "[REDACTED]");
    }
    let cleaned_val = match kv.value {
        OtelValue::String(s) => OtelValue::String(scrubber.scrub_text(s.as_str()).into()),
        OtelValue::Array(Array::String(items)) => OtelValue::Array(Array::String(
            items
                .into_iter()
                .map(|s| scrubber.scrub_text(s.as_str()).into())
                .collect(),
        )),
        other => other,
    };
    KeyValue::new(kv.key, cleaned_val)
}

fn project_otel_attribute(
    kv: KeyValue,
    projection: &AllowlistProjection,
    strict_projection: bool,
    counters: &DroppedSignalCounters,
) -> Option<KeyValue> {
    let key = kv.key.as_str();
    if strict_projection {
        if !AllowlistProjection::is_allowed_field(key) {
            counters.inc_attributes_stripped(1);
            return None;
        }
        let OtelValue::String(raw) = &kv.value else {
            counters.inc_attributes_stripped(1);
            return None;
        };
        match projection.validate_field(key, raw.as_str()) {
            Some(valid) => Some(KeyValue::new(kv.key, valid)),
            None => {
                counters.inc_attributes_stripped(1);
                None
            }
        }
    } else {
        Some(scrub_otel_key_value(kv, projection.scrubber()))
    }
}

fn sanitize_span_links(links: &mut SpanLinks, counters: &DroppedSignalCounters) {
    let incoming = std::mem::take(&mut links.links);
    let mut retained = Vec::with_capacity(incoming.len().min(MAX_SANITIZED_SPAN_LINKS));
    let mut dropped_links: u32 = 0;

    for mut link in incoming {
        if !link.span_context.is_valid() || retained.len() >= MAX_SANITIZED_SPAN_LINKS {
            dropped_links = dropped_links.saturating_add(1);
            continue;
        }

        counters.inc_attributes_stripped(link.attributes.len() as u64);
        link.attributes.clear();
        let cause = &link.span_context;
        link.span_context = SpanContext::new(
            cause.trace_id(),
            cause.span_id(),
            cause.trace_flags(),
            cause.is_remote(),
            TraceState::default(),
        );
        retained.push(link);
    }

    if dropped_links > 0 {
        counters.inc_links_stripped(u64::from(dropped_links));
        links.dropped_count = links.dropped_count.saturating_add(dropped_links);
    }
    links.links = retained;
}

/// Scrubs and projects an OpenTelemetry [`SpanData`] before queuing/exporting.
///
/// Under strict compliance profiles (`Minimized`, `Strict`), replaces runtime-constructed span
/// names (`Cow::Owned`), strips all `span.links`, drops local-only events, replaces span-event
/// names and error descriptions, and restricts attributes strictly to
/// [`crate::ALLOWED_EVENT_FIELDS`]. Under [`ComplianceProfile::None`], retains up to
/// [`MAX_SANITIZED_SPAN_LINKS`] valid correlation links with empty attributes and empty
/// `TraceState` (dropping invalid and excess links and recording them in
/// `span.links.dropped_count` and [`DroppedSignalCounters`]), and scrubs names, events, and
/// attributes through the active [`Scrubber`].
#[must_use]
pub fn project_span_data(
    mut span: SpanData,
    projection: &AllowlistProjection,
    strict_projection: bool,
    counters: &DroppedSignalCounters,
) -> SpanData {
    counters.inc_spans_processed();

    span.name = projection.span_name(std::mem::take(&mut span.name), strict_projection);

    if strict_projection {
        let stripped_links = span.links.links.len() as u64;
        if stripped_links > 0 {
            counters.inc_links_stripped(stripped_links);
            span.links = SpanLinks::default();
        }
    } else {
        sanitize_span_links(&mut span.links, counters);
    }

    span.attributes = span
        .attributes
        .into_iter()
        .filter_map(|kv| project_otel_attribute(kv, projection, strict_projection, counters))
        .collect();

    if strict_projection {
        span.events
            .events
            .retain(|event| !stays_local_under_strict(&event.name));
    }
    for event in &mut span.events.events {
        event.name = Cow::Owned(projection.text_on_the_way_out(strict_projection, &event.name));
        event.attributes = std::mem::take(&mut event.attributes)
            .into_iter()
            .filter_map(|kv| project_otel_attribute(kv, projection, strict_projection, counters))
            .collect();
    }

    if let Status::Error { description } = &span.status {
        span.status = Status::Error {
            description: Cow::Owned(projection.text_on_the_way_out(strict_projection, description)),
        };
    }

    span
}

/// `SpanProcessor` wrapper applying [`AllowlistProjection`] and [`Scrubber`] before batch queuing.
#[derive(Debug)]
pub struct ProjectingSpanProcessor<P> {
    projection: Arc<AllowlistProjection>,
    strict_projection: bool,
    counters: Arc<DroppedSignalCounters>,
    next: P,
}

impl<P> ProjectingSpanProcessor<P> {
    /// Wraps a downstream [`SpanProcessor`] with mandatory projection and scrubbing.
    #[must_use]
    pub fn new(
        projection: Arc<AllowlistProjection>,
        strict_projection: bool,
        counters: Arc<DroppedSignalCounters>,
        next: P,
    ) -> Self {
        Self {
            projection,
            strict_projection,
            counters,
            next,
        }
    }
}

impl<P: SpanProcessor> SpanProcessor for ProjectingSpanProcessor<P> {
    fn on_start(&self, span: &mut Span, cx: &OtelContext) {
        self.next.on_start(span, cx);
    }

    fn on_end(&self, span: SpanData) {
        let cleaned = project_span_data(
            span,
            &self.projection,
            self.strict_projection,
            &self.counters,
        );
        self.next.on_end(cleaned);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.next.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.next.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.next.set_resource(resource);
    }
}

/// Sanitization mode for text inside an outbound log record.
#[derive(Clone, Copy)]
enum Text {
    /// Structured attribute value: scrub secrets and strict patterns.
    Scrubbed,
    /// Log body under `ComplianceProfile::None`: scrub or replace according to `ScrubProfile`.
    Free,
    /// Log body under strict compliance (`Minimized` / `Strict`): always replace.
    Replaced,
}

fn scrub_any_value(val: &AnyValue, scrubber: &Scrubber, text: Text) -> AnyValue {
    match val {
        AnyValue::String(s) => {
            let cleaned = match text {
                Text::Scrubbed => scrubber.scrub_text(s.as_str()),
                Text::Free => scrubber.scrub_free_text(s.as_str()),
                Text::Replaced => REPLACED_TEXT.to_owned(),
            };
            AnyValue::String(cleaned.into())
        }
        AnyValue::ListAny(items) => AnyValue::ListAny(Box::new(
            items
                .iter()
                .map(|v| scrub_any_value(v, scrubber, text))
                .collect(),
        )),
        AnyValue::Map(map) => {
            let cleaned = map
                .iter()
                .map(|(k, v)| {
                    if scrubber.is_numeric_token_counter_key(k.as_str())
                        && matches!(v, AnyValue::Int(n) if *n >= 0)
                    {
                        (k.clone(), v.clone())
                    } else if scrubber.is_sensitive_key(k.as_str()) {
                        (k.clone(), AnyValue::String("[REDACTED]".into()))
                    } else {
                        (k.clone(), scrub_any_value(v, scrubber, text))
                    }
                })
                .collect();
            AnyValue::Map(Box::new(cleaned))
        }
        other => other.clone(),
    }
}

/// Reconstructs a clean [`SdkLogRecord`] from `source`, scrubbing `event_name`, `target`,
/// and `body` and projecting/scrubbing attributes before forwarding downstream. Under strict
/// compliance profiles (`Minimized`, `Strict`), log bodies are replaced unconditionally.
pub fn project_log_record(
    source: &SdkLogRecord,
    factory: &SdkLogger,
    projection: &AllowlistProjection,
    strict_projection: bool,
    counters: &DroppedSignalCounters,
) -> SdkLogRecord {
    let scrubber = projection.scrubber();
    counters.inc_logs_processed();

    let mut clean = factory.create_log_record();
    if let Some(name) = source.event_name() {
        let safe = if scrubber.scrub_text(name) != name
            || (strict_projection && (!is_safe_event_name(name) || is_request_line(name)))
        {
            "[REDACTED_EVENT]"
        } else {
            name
        };
        clean.set_event_name(safe);
    }
    if let Some(target) = source.target() {
        clean.set_target(Cow::Owned(scrubber.scrub_text(target.as_ref())));
    }
    if let Some(ts) = source.timestamp() {
        clean.set_timestamp(ts);
    }
    if let Some(obs) = source.observed_timestamp() {
        clean.set_observed_timestamp(obs);
    }
    if let Some(sev_text) = source.severity_text() {
        clean.set_severity_text(sev_text);
    }
    if let Some(sev_num) = source.severity_number() {
        clean.set_severity_number(sev_num);
    }
    if let Some(tc) = source.trace_context() {
        clean.set_trace_context(tc.trace_id, tc.span_id, tc.trace_flags);
    }
    if let Some(body) = source.body() {
        let text = if strict_projection {
            Text::Replaced
        } else {
            Text::Free
        };
        clean.set_body(scrub_any_value(body, scrubber, text));
    }

    for (k, v) in source.attributes_iter() {
        let key_str = k.as_str();
        if strict_projection {
            if !AllowlistProjection::is_allowed_field(key_str) {
                counters.inc_attributes_stripped(1);
                continue;
            }
            if let AnyValue::String(raw) = v
                && let Some(valid) = projection.validate_field(key_str, raw.as_str())
            {
                clean.add_attribute(
                    Key::from(key_str.to_owned()),
                    AnyValue::String(valid.into()),
                );
            } else {
                counters.inc_attributes_stripped(1);
            }
        } else if scrubber.is_numeric_token_counter_key(key_str)
            && matches!(v, AnyValue::Int(n) if *n >= 0)
        {
            clean.add_attribute(k.clone(), v.clone());
        } else if scrubber.is_sensitive_key(key_str) {
            clean.add_attribute(k.clone(), AnyValue::String("[REDACTED]".into()));
        } else {
            clean.add_attribute(k.clone(), scrub_any_value(v, scrubber, Text::Scrubbed));
        }
    }

    clean
}

/// `LogProcessor` wrapper reconstructing scrubbed/projected [`SdkLogRecord`]s before queuing.
pub struct ProjectingLogProcessor<P> {
    projection: Arc<AllowlistProjection>,
    strict_projection: bool,
    counters: Arc<DroppedSignalCounters>,
    record_factory: SdkLogger,
    next: P,
}

impl<P: fmt::Debug> fmt::Debug for ProjectingLogProcessor<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectingLogProcessor")
            .field("strict_projection", &self.strict_projection)
            .field("next", &self.next)
            .finish()
    }
}

impl<P> ProjectingLogProcessor<P> {
    /// Wraps a downstream [`LogProcessor`] with mandatory projection and scrubbing.
    #[must_use]
    pub fn new(
        projection: Arc<AllowlistProjection>,
        strict_projection: bool,
        counters: Arc<DroppedSignalCounters>,
        next: P,
    ) -> Self {
        let scratch_provider = SdkLoggerProvider::builder().build();
        let record_factory = scratch_provider.logger("oxi-telemetry-projector");
        Self {
            projection,
            strict_projection,
            counters,
            record_factory,
            next,
        }
    }
}

impl<P: LogProcessor> LogProcessor for ProjectingLogProcessor<P> {
    fn emit(&self, data: &mut SdkLogRecord, instrumentation: &InstrumentationScope) {
        if self.strict_projection && data.event_name().is_some_and(stays_local_under_strict) {
            return;
        }
        let mut clean = project_log_record(
            data,
            &self.record_factory,
            &self.projection,
            self.strict_projection,
            &self.counters,
        );
        self.next.emit(&mut clean, instrumentation);
        *data = clean;
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.next.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.next.shutdown_with_timeout(timeout)
    }

    fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
        self.next.event_enabled(level, target, name)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.next.set_resource(resource);
    }
}

/// Active OTLP providers and drop counters managed by [`crate::TelemetryGuard`].
pub struct OtlpProviders {
    pub tracer_provider: Option<SdkTracerProvider>,
    pub logger_provider: Option<SdkLoggerProvider>,
    pub meter_provider: Option<SdkMeterProvider>,
    pub counters: Arc<DroppedSignalCounters>,
    pub shutdown_timeout: Duration,
}

fn shutdown_providers_parallel(
    meter: Option<SdkMeterProvider>,
    logger: Option<SdkLoggerProvider>,
    tracer: Option<SdkTracerProvider>,
    timeout: Duration,
) {
    std::thread::scope(|scope| {
        if let Some(m) = meter {
            let _ = std::thread::Builder::new()
                .name("oxi-otlp-meter-stop".to_owned())
                .spawn_scoped(scope, move || {
                    let _ = m.shutdown_with_timeout(timeout);
                });
        }
        if let Some(l) = logger {
            let _ = std::thread::Builder::new()
                .name("oxi-otlp-log-stop".to_owned())
                .spawn_scoped(scope, move || {
                    let _ = l.shutdown_with_timeout(timeout);
                });
        }
        if let Some(t) = tracer {
            let _ = t.shutdown_with_timeout(timeout);
        }
    });
}

fn spawn_bounded_shutdown(
    meter: Option<SdkMeterProvider>,
    logger: Option<SdkLoggerProvider>,
    tracer: Option<SdkTracerProvider>,
    timeout: Duration,
    wait_for_completion: bool,
) {
    let join_deadline = timeout.saturating_add(Duration::from_millis(250));
    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
    let spawn_res = std::thread::Builder::new()
        .name("oxi-otlp-shutdown".to_owned())
        .spawn(move || {
            shutdown_providers_parallel(meter, logger, tracer, timeout);
            let _ = tx.send(());
        });
    if spawn_res.is_ok() && wait_for_completion {
        let _ = rx.recv_timeout(join_deadline);
    }
}

impl OtlpProviders {
    /// Creates an `OpenTelemetryTracingBridge` layer if OTLP logs are active.
    #[must_use]
    pub fn tracing_log_bridge(
        &self,
    ) -> Option<OpenTelemetryTracingBridge<SdkLoggerProvider, SdkLogger>> {
        self.logger_provider
            .as_ref()
            .map(OpenTelemetryTracingBridge::new)
    }

    /// Asynchronously flushes and shuts down all active OTLP providers off Tokio worker threads.
    pub async fn shutdown_async(&mut self) {
        let tracer = self.tracer_provider.take();
        let logger = self.logger_provider.take();
        let meter = self.meter_provider.take();
        if tracer.is_none() && logger.is_none() && meter.is_none() {
            return;
        }
        let timeout = effective_shutdown_timeout(self.shutdown_timeout);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let spawn_res = std::thread::Builder::new()
            .name("oxi-otlp-shutdown".to_owned())
            .spawn(move || {
                shutdown_providers_parallel(meter, logger, tracer, timeout);
                let _ = tx.send(());
            });
        if spawn_res.is_ok() {
            let _ = rx.await;
        }
    }

    /// Gracefully flushes and shuts down all active OTLP providers without deadlocking Tokio workers.
    ///
    /// - On a current-thread Tokio runtime, detaches the bounded OS shutdown thread so the single
    ///   runtime thread is never blocked or deadlocked; use [`Self::shutdown_async`] (or
    ///   [`crate::TelemetryGuard::shutdown`]) to await completion deterministically.
    /// - On a multi-thread Tokio runtime or outside Tokio, runs parallel shutdown on a bounded
    ///   OS helper thread with a hard join deadline while all OTLP I/O executes on the isolated
    ///   telemetry runtime.
    pub fn shutdown_gracefully(&mut self) {
        let tracer = self.tracer_provider.take();
        let logger = self.logger_provider.take();
        let meter = self.meter_provider.take();
        if tracer.is_none() && logger.is_none() && meter.is_none() {
            return;
        }
        let timeout = effective_shutdown_timeout(self.shutdown_timeout);

        match tokio::runtime::Handle::try_current() {
            Ok(handle)
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::CurrentThread
                ) =>
            {
                spawn_bounded_shutdown(meter, logger, tracer, timeout, false);
            }
            Ok(_) | Err(_) => {
                spawn_bounded_shutdown(meter, logger, tracer, timeout, true);
            }
        }
    }
}

/// Bounded service identity attached to OpenTelemetry `Resource` attributes.
#[derive(Debug, Clone, Copy)]
pub struct OtlpServiceIdentity<'a> {
    pub service_alias: &'a str,
    pub build: &'a str,
    pub slot: Option<&'a str>,
    pub release_digest: Option<&'a str>,
}

/// Builds an explicit empty-base OpenTelemetry [`Resource`] without running `EnvResourceDetector`,
/// ensuring ambient `OTEL_RESOURCE_ATTRIBUTES` can never leak unscrubbed into exports.
#[must_use]
pub fn build_otel_resource(identity: OtlpServiceIdentity<'_>, scrubber: &Scrubber) -> Resource {
    let mut builder = Resource::builder_empty()
        .with_attribute(KeyValue::new(
            "service.name",
            scrubber.scrub_text(identity.service_alias),
        ))
        .with_attribute(KeyValue::new(
            "service.version",
            scrubber.scrub_text(identity.build),
        ));
    if let Some(slot_val) = identity.slot {
        builder = builder.with_attribute(KeyValue::new("deployment.slot", slot_val.to_owned()));
    }
    if let Some(digest) = identity.release_digest {
        builder = builder.with_attribute(KeyValue::new(
            "service.release_digest",
            scrubber.scrub_text(digest),
        ));
    }
    builder.build()
}

pub(crate) fn validate_otlp_tls_for_endpoints(
    tls: &ClientTlsOptions,
    endpoints: &ValidatedOtlpEndpoints,
) -> Result<(), TelemetryError> {
    tls.validate()?;
    if tls.is_customized() {
        for dest in [
            endpoints.traces.as_ref(),
            endpoints.metrics.as_ref(),
            endpoints.logs.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if dest.scheme != "https" {
                return Err(TlsError::ClientConfigBuild(format!(
                    "custom TLS options (custom CA or client mTLS) cannot be used with insecure '{}://' OTLP destination '{}'",
                    dest.scheme, dest.host
                ))
                .into());
            }
        }
    }
    Ok(())
}

fn tonic_tls_for(
    validated: &ValidatedDestination,
    tls: &ClientTlsOptions,
) -> Result<Option<ClientTlsConfig>, TelemetryError> {
    let _ = build_aws_lc_client_config_with_options(&[b"h2"], tls)?;

    if validated.scheme != "https" {
        if tls.is_customized() {
            return Err(TlsError::ClientConfigBuild(format!(
                "custom TLS options (custom CA or client mTLS) cannot be used with insecure '{}://' OTLP destination '{}'",
                validated.scheme, validated.host
            ))
            .into());
        }
        return Ok(None);
    }

    let domain = validated
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let mut cfg = ClientTlsConfig::new().domain_name(domain);
    if !tls.replace_webpki_roots {
        cfg = cfg.with_webpki_roots();
    }
    if let Some(ca_pem) = &tls.custom_ca_pem {
        cfg = cfg.ca_certificate(tonic::transport::Certificate::from_pem(ca_pem));
    }
    if let Some(identity) = &tls.client_identity {
        cfg = cfg.identity(tonic::transport::Identity::from_pem(
            identity.cert_chain_pem(),
            identity.private_key_pem(),
        ));
    }
    Ok(Some(cfg))
}

fn derive_single_origin_endpoint(
    config: &OtlpConfig,
    validated: &ValidatedDestination,
    signal: OtlpSignal,
) -> Result<ValidatedDestination, TelemetryError> {
    let resolved = config.resolve_endpoint_for(signal)?;
    let parsed = Url::parse(&resolved).map_err(|_| PerimeterError::InvalidEndpoint {
        kind: DestinationKind::OtlpCollector.as_str(),
        reason: format!("resolved OTLP {} URL could not be parsed", signal.as_str()),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PerimeterError::InvalidEndpoint {
            kind: DestinationKind::OtlpCollector.as_str(),
            reason: "embedded credentials in endpoint URL are forbidden".to_owned(),
        }
        .into());
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let port = parsed.port_or_known_default().unwrap_or(0);
    if scheme != validated.scheme || host != validated.host || port != validated.port {
        return Err(PerimeterError::InvalidEndpoint {
            kind: DestinationKind::OtlpCollector.as_str(),
            reason: format!(
                "OTLP {} endpoint origin ({scheme}://{host}:{port}) does not match perimeter-validated destination ({}://{}:{}); use validate_otlp_endpoints + build_otlp_providers_with_endpoints for multi-origin signal endpoints",
                signal.as_str(),
                validated.scheme,
                validated.host,
                validated.port
            ),
        }
        .into());
    }
    Ok(validated.with_canonical_url(parsed.to_string()))
}

/// Builds bounded OTLP HTTP/protobuf or gRPC trace, log, and metric providers against a single
/// already perimeter-validated destination.
///
/// For multi-origin signal-specific endpoints (`traces_endpoint`, `metrics_endpoint`,
/// `logs_endpoint` targeting distinct hosts/ports), validate with [`validate_otlp_endpoints`]
/// and call [`build_otlp_providers_with_endpoints`] (or [`crate::init`]).
///
/// Fails closed cleanly (without panicking) if [`OtlpProtocol::Grpc`] is invoked outside an
/// active Tokio runtime.
pub fn build_otlp_providers(
    config: &OtlpConfig,
    validated: &ValidatedDestination,
    compliance: ComplianceProfile,
    projection: Arc<AllowlistProjection>,
    identity: OtlpServiceIdentity<'_>,
) -> Result<OtlpProviders, TelemetryError> {
    if validated.kind != DestinationKind::OtlpCollector {
        return Err(TelemetryError::Init(format!(
            "expected OtlpCollector validated destination, got '{}'",
            validated.kind.as_str()
        )));
    }

    let validated_endpoints = ValidatedOtlpEndpoints {
        traces: if config.enable_traces {
            Some(derive_single_origin_endpoint(
                config,
                validated,
                OtlpSignal::Traces,
            )?)
        } else {
            None
        },
        metrics: if config.enable_metrics {
            Some(derive_single_origin_endpoint(
                config,
                validated,
                OtlpSignal::Metrics,
            )?)
        } else {
            None
        },
        logs: if config.enable_logs {
            Some(derive_single_origin_endpoint(
                config,
                validated,
                OtlpSignal::Logs,
            )?)
        } else {
            None
        },
    };

    build_otlp_providers_with_endpoints(
        config,
        &validated_endpoints,
        compliance,
        projection,
        identity,
    )
}

/// Builds bounded OTLP HTTP/protobuf (`http/protobuf`) or gRPC (`grpc`) trace, log, and metric
/// providers against per-signal perimeter-validated destinations from [`validate_otlp_endpoints`].
///
/// Fails closed cleanly (without panicking) if [`OtlpProtocol::Grpc`] is invoked outside an
/// active Tokio runtime or if any enabled signal lacks a validated `OtlpCollector` destination.
pub fn build_otlp_providers_with_endpoints(
    config: &OtlpConfig,
    validated_endpoints: &ValidatedOtlpEndpoints,
    compliance: ComplianceProfile,
    projection: Arc<AllowlistProjection>,
    identity: OtlpServiceIdentity<'_>,
) -> Result<OtlpProviders, TelemetryError> {
    let resource = build_otel_resource(identity, projection.scrubber());
    build_providers(
        config,
        validated_endpoints,
        compliance,
        projection,
        resource,
    )
}

/// Builds the OpenTelemetry `Resource` from a resolved [`ServiceIdentity`].
///
/// Includes `deployment.environment.name` only under [`ComplianceProfile::None`].
pub(crate) fn resource_of(
    identity: &ServiceIdentity,
    compliance: ComplianceProfile,
    scrubber: &Scrubber,
) -> Resource {
    let known = OtlpServiceIdentity {
        service_alias: &identity.service,
        build: &identity.build,
        slot: Some(identity.slot_or_unknown()),
        release_digest: Some(identity.release_or_unknown()),
    };
    let resource = build_otel_resource(known, scrubber);
    if compliance.requires_strict_projection() {
        return resource;
    }
    let environment = KeyValue::new(RESOURCE_ENVIRONMENT, identity.environment_or_unknown());
    let known = resource
        .iter()
        .map(|(name, value)| KeyValue::new(name.clone(), value.clone()));
    Resource::builder_empty()
        .with_attributes(known)
        .with_attribute(environment)
        .build()
}

pub(crate) fn build_providers(
    config: &OtlpConfig,
    validated_endpoints: &ValidatedOtlpEndpoints,
    compliance: ComplianceProfile,
    projection: Arc<AllowlistProjection>,
    resource: Resource,
) -> Result<OtlpProviders, TelemetryError> {
    validate_otlp_tls_for_endpoints(&config.tls, validated_endpoints)?;

    for dest in [
        validated_endpoints.traces.as_ref(),
        validated_endpoints.metrics.as_ref(),
        validated_endpoints.logs.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if dest.kind != DestinationKind::OtlpCollector {
            return Err(TelemetryError::Init(format!(
                "expected OtlpCollector validated destination, got '{}'",
                dest.kind.as_str()
            )));
        }
    }

    let any_enabled = config.enable_traces || config.enable_logs || config.enable_metrics;
    if any_enabled
        && config.protocol == OtlpProtocol::Grpc
        && tokio::runtime::Handle::try_current().is_err()
    {
        return Err(TelemetryError::Init(
            "OTLP gRPC (tonic) exporter requires an active Tokio runtime".to_owned(),
        ));
    }

    let strict_projection = compliance.requires_strict_projection();
    let counters = Arc::new(DroppedSignalCounters::default());
    let export_timeout = effective_export_timeout(config.export_timeout);
    let shutdown_timeout = effective_shutdown_timeout(config.shutdown_timeout);

    let rt = if any_enabled {
        Some(shared_telemetry_runtime()?)
    } else {
        None
    };

    let shared_http_client = if any_enabled && config.protocol == OtlpProtocol::HttpProtobuf {
        Some(build_hardened_otlp_http_client(
            export_timeout,
            &config.tls,
        )?)
    } else {
        None
    };

    let tracer_provider = if config.enable_traces {
        let dest = validated_endpoints.traces.as_ref().ok_or_else(|| {
            TelemetryError::Init("missing perimeter-validated OTLP traces destination".to_owned())
        })?;
        let rt = rt.ok_or_else(|| {
            TelemetryError::Init("missing shared telemetry runtime for traces".to_owned())
        })?;
        let exporter = match config.protocol {
            OtlpProtocol::HttpProtobuf => {
                let client = shared_http_client.clone().ok_or_else(|| {
                    TelemetryError::Init("missing OTLP HTTP client for traces".to_owned())
                })?;
                let http_client = TokioOtlpHttpClient::new(
                    client,
                    rt.handle().clone(),
                    OtlpSignal::Traces,
                    Arc::clone(&counters),
                );
                opentelemetry_otlp::SpanExporter::builder()
                    .with_http()
                    .with_http_client(http_client)
                    .with_protocol(OtlpWireProtocol::HttpBinary)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout)
                    .build()
            }
            OtlpProtocol::Grpc => {
                let _entered = rt.enter();
                let mut builder = opentelemetry_otlp::SpanExporter::builder()
                    .with_tonic()
                    .with_protocol(OtlpWireProtocol::Grpc)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout);
                if let Some(tls) = tonic_tls_for(dest, &config.tls)? {
                    builder = builder.with_tls_config(tls);
                }
                builder.build()
            }
        }
        .map_err(|err| TelemetryError::Init(format!("OTLP span exporter build failed: {err}")))?;
        let batch_cfg = SpanBatchConfigBuilder::default()
            .with_max_queue_size(config.max_queue_size.max(1))
            .with_max_export_batch_size(config.max_export_batch_size.max(1))
            .with_scheduled_delay(config.scheduled_delay)
            .build();
        let batch = BatchSpanProcessor::builder(exporter)
            .with_batch_config(batch_cfg)
            .build();
        let processor = ProjectingSpanProcessor::new(
            Arc::clone(&projection),
            strict_projection,
            Arc::clone(&counters),
            batch,
        );
        Some(
            SdkTracerProvider::builder()
                .with_span_processor(processor)
                .with_resource(resource.clone())
                .build(),
        )
    } else {
        None
    };

    let logger_provider = if config.enable_logs {
        let dest = validated_endpoints.logs.as_ref().ok_or_else(|| {
            TelemetryError::Init("missing perimeter-validated OTLP logs destination".to_owned())
        })?;
        let rt = rt.ok_or_else(|| {
            TelemetryError::Init("missing shared telemetry runtime for logs".to_owned())
        })?;
        let exporter = match config.protocol {
            OtlpProtocol::HttpProtobuf => {
                let client = shared_http_client.clone().ok_or_else(|| {
                    TelemetryError::Init("missing OTLP HTTP client for logs".to_owned())
                })?;
                let http_client = TokioOtlpHttpClient::new(
                    client,
                    rt.handle().clone(),
                    OtlpSignal::Logs,
                    Arc::clone(&counters),
                );
                opentelemetry_otlp::LogExporter::builder()
                    .with_http()
                    .with_http_client(http_client)
                    .with_protocol(OtlpWireProtocol::HttpBinary)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout)
                    .build()
            }
            OtlpProtocol::Grpc => {
                let _entered = rt.enter();
                let mut builder = opentelemetry_otlp::LogExporter::builder()
                    .with_tonic()
                    .with_protocol(OtlpWireProtocol::Grpc)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout);
                if let Some(tls) = tonic_tls_for(dest, &config.tls)? {
                    builder = builder.with_tls_config(tls);
                }
                builder.build()
            }
        }
        .map_err(|err| TelemetryError::Init(format!("OTLP log exporter build failed: {err}")))?;
        let batch_cfg = LogBatchConfigBuilder::default()
            .with_max_queue_size(config.max_queue_size.max(1))
            .with_max_export_batch_size(config.max_export_batch_size.max(1))
            .with_scheduled_delay(config.scheduled_delay)
            .build();
        let batch = BatchLogProcessor::builder(exporter)
            .with_batch_config(batch_cfg)
            .build();
        let processor = ProjectingLogProcessor::new(
            Arc::clone(&projection),
            strict_projection,
            Arc::clone(&counters),
            batch,
        );
        Some(
            SdkLoggerProvider::builder()
                .with_log_processor(processor)
                .with_resource(resource.clone())
                .build(),
        )
    } else {
        None
    };

    let meter_provider = if config.enable_metrics {
        let dest = validated_endpoints.metrics.as_ref().ok_or_else(|| {
            TelemetryError::Init("missing perimeter-validated OTLP metrics destination".to_owned())
        })?;
        let rt = rt.ok_or_else(|| {
            TelemetryError::Init("missing shared telemetry runtime for metrics".to_owned())
        })?;
        let raw_exporter = match config.protocol {
            OtlpProtocol::HttpProtobuf => {
                let client = shared_http_client.ok_or_else(|| {
                    TelemetryError::Init("missing OTLP HTTP client for metrics".to_owned())
                })?;
                let http_client = TokioOtlpHttpClient::new(
                    client,
                    rt.handle().clone(),
                    OtlpSignal::Metrics,
                    Arc::clone(&counters),
                );
                opentelemetry_otlp::MetricExporter::builder()
                    .with_http()
                    .with_http_client(http_client)
                    .with_protocol(OtlpWireProtocol::HttpBinary)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout)
                    .build()
            }
            OtlpProtocol::Grpc => {
                let _entered = rt.enter();
                let mut builder = opentelemetry_otlp::MetricExporter::builder()
                    .with_tonic()
                    .with_protocol(OtlpWireProtocol::Grpc)
                    .with_endpoint(dest.canonical_url.clone())
                    .with_timeout(export_timeout);
                if let Some(tls) = tonic_tls_for(dest, &config.tls)? {
                    builder = builder.with_tls_config(tls);
                }
                builder.build()
            }
        }
        .map_err(|err| TelemetryError::Init(format!("OTLP metric exporter build failed: {err}")))?;
        let guarded_exporter =
            ProjectingMetricExporter::new(Arc::clone(&projection), strict_projection, raw_exporter);
        let interval = if config.metrics_export_interval.is_zero() {
            DEFAULT_OTLP_METRICS_INTERVAL
        } else {
            config.metrics_export_interval
        };
        let reader = PeriodicReader::builder(guarded_exporter)
            .with_interval(interval)
            .build();
        let mut meter_builder = SdkMeterProvider::builder()
            .with_reader(reader)
            .with_resource(resource);
        if strict_projection {
            meter_builder = meter_builder.with_view(build_allowlist_metric_view());
        }
        Some(meter_builder.build())
    } else {
        None
    };

    Ok(OtlpProviders {
        tracer_provider,
        logger_provider,
        meter_provider,
        counters,
        shutdown_timeout,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::SystemTime;

    use opentelemetry::trace::{
        Event as OtelEvent, Link, SpanContext, SpanId, SpanKind, TraceFlags, TraceId, TraceState,
    };
    use opentelemetry_sdk::trace::SpanEvents;

    use crate::scrub::{
        GENAI_NUMERIC_TOKEN_COUNTER_KEYS, GENAI_SENSITIVE_EXACT_KEYS, GENAI_SENSITIVE_KEY_PREFIXES,
        ScrubProfile,
    };

    use super::metric_export::validate_datapoint_attributes;
    use super::*;

    fn sample_span(attrs: Vec<KeyValue>, event_attrs: Vec<KeyValue>) -> SpanData {
        let span_ctx = SpanContext::new(
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").expect("trace id"),
            SpanId::from_hex("00f067aa0ba902b7").expect("span id"),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        let mut events = SpanEvents::default();
        events.events.push(OtelEvent::new(
            "eval.usage",
            SystemTime::now(),
            event_attrs,
            0,
        ));
        SpanData {
            span_context: span_ctx,
            parent_span_id: SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Internal,
            name: Cow::Borrowed("eval.run"),
            start_time: SystemTime::now(),
            end_time: SystemTime::now(),
            attributes: attrs,
            dropped_attributes_count: 0,
            events,
            links: SpanLinks::default(),
            status: Status::Unset,
            instrumentation_scope: InstrumentationScope::default(),
        }
    }

    #[test]
    fn project_log_record_preserves_non_negative_token_counters_and_redacts_invalid_or_other_tokens()
     {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
        let projection = AllowlistProjection::new(scrubber);
        let counters = DroppedSignalCounters::default();
        let provider = SdkLoggerProvider::builder().build();
        let factory = provider.logger("unit-test");
        let secret_canary = concat!("sk-", "test-secret-canary-1234567890");

        let mut rec = factory.create_log_record();
        rec.add_attribute("tokens_in", AnyValue::Int(12450));
        rec.add_attribute("tokens_out", AnyValue::Int(890));
        rec.add_attribute("tokens_cached", AnyValue::Int(4000));
        rec.add_attribute("input_tokens", AnyValue::Int(0));
        rec.add_attribute("output_tokens", AnyValue::Int(0));
        rec.add_attribute("cache_read_tokens", AnyValue::Int(12));
        rec.add_attribute("cache_creation_tokens", AnyValue::Int(34));
        rec.add_attribute("token", AnyValue::Int(123));
        rec.add_attribute("access_token", AnyValue::Int(456));
        rec.add_attribute("api_token", AnyValue::String("abc".into()));
        rec.add_attribute("auth_token", AnyValue::Int(0));

        let clean = project_log_record(&rec, &factory, &projection, false, &counters);
        let attrs: HashMap<String, AnyValue> = clean
            .attributes_iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.clone()))
            .collect();

        assert_eq!(attrs.get("tokens_in"), Some(&AnyValue::Int(12450)));
        assert_eq!(attrs.get("tokens_out"), Some(&AnyValue::Int(890)));
        assert_eq!(attrs.get("tokens_cached"), Some(&AnyValue::Int(4000)));
        assert_eq!(attrs.get("input_tokens"), Some(&AnyValue::Int(0)));
        assert_eq!(attrs.get("output_tokens"), Some(&AnyValue::Int(0)));
        assert_eq!(attrs.get("cache_read_tokens"), Some(&AnyValue::Int(12)));
        assert_eq!(attrs.get("cache_creation_tokens"), Some(&AnyValue::Int(34)));

        let redacted = AnyValue::String("[REDACTED]".into());
        assert_eq!(attrs.get("token"), Some(&redacted));
        assert_eq!(attrs.get("access_token"), Some(&redacted));
        assert_eq!(attrs.get("api_token"), Some(&redacted));
        assert_eq!(attrs.get("auth_token"), Some(&redacted));

        let mut nested_map = HashMap::new();
        nested_map.insert(Key::from("count"), AnyValue::Int(12450));
        for bad_val in [
            AnyValue::String(secret_canary.into()),
            AnyValue::String("12450".into()),
            AnyValue::Int(-1),
            AnyValue::Double(12.5),
            AnyValue::Boolean(true),
            AnyValue::ListAny(Box::new(vec![AnyValue::Int(12450)])),
            AnyValue::Map(Box::new(nested_map)),
            AnyValue::Bytes(Box::new(vec![1, 2, 3])),
        ] {
            let mut bad_rec = factory.create_log_record();
            bad_rec.add_attribute("tokens_in", bad_val);
            let bad_clean = project_log_record(&bad_rec, &factory, &projection, false, &counters);
            let val = bad_clean
                .attributes_iter()
                .find(|(k, _)| k.as_str() == "tokens_in")
                .map(|(_, v)| v.clone());
            assert_eq!(val, Some(redacted.clone()));
        }

        let strict_extra = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["tokens_in".to_owned()],
            Vec::new(),
        )
        .expect("scrubber");
        let extra_proj = AllowlistProjection::new(strict_extra);
        let mut extra_rec = factory.create_log_record();
        extra_rec.add_attribute("tokens_in", AnyValue::Int(123));
        extra_rec.add_attribute("tokens_out", AnyValue::Int(890));
        let extra_clean = project_log_record(&extra_rec, &factory, &extra_proj, false, &counters);
        let extra_attrs: HashMap<String, AnyValue> = extra_clean
            .attributes_iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.clone()))
            .collect();
        assert_eq!(extra_attrs.get("tokens_in"), Some(&redacted));
        assert_eq!(extra_attrs.get("tokens_out"), Some(&AnyValue::Int(890)));

        let strict_scrubber = Scrubber::new(ScrubProfile::Strict).expect("strict scrubber");
        let strict_proj = AllowlistProjection::new(strict_scrubber);
        let strict_clean = project_log_record(&rec, &factory, &strict_proj, true, &counters);
        assert_eq!(strict_clean.attributes_iter().count(), 0);
    }

    #[test]
    fn scrub_any_value_map_preserves_non_negative_token_counters_and_redacts_all_else() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
        let secret_canary = concat!("sk-", "test-secret-canary-1234567890");
        let redacted = AnyValue::String("[REDACTED]".into());

        let mut map = HashMap::new();
        map.insert(Key::from("tokens_in"), AnyValue::Int(12450));
        map.insert(Key::from("tokens_out"), AnyValue::Int(890));
        map.insert(Key::from("tokens_cached"), AnyValue::Int(4000));
        map.insert(Key::from("input_tokens"), AnyValue::Int(0));
        map.insert(Key::from("token"), AnyValue::Int(123));
        map.insert(Key::from("access_token"), AnyValue::Int(456));
        map.insert(Key::from("api_token"), AnyValue::String("abc".into()));
        map.insert(Key::from("auth_token"), AnyValue::Int(0));

        let AnyValue::Map(cleaned) =
            scrub_any_value(&AnyValue::Map(Box::new(map)), &scrubber, Text::Scrubbed)
        else {
            panic!("expected AnyValue::Map");
        };
        assert_eq!(
            cleaned.get(&Key::from("tokens_in")),
            Some(&AnyValue::Int(12450))
        );
        assert_eq!(
            cleaned.get(&Key::from("tokens_out")),
            Some(&AnyValue::Int(890))
        );
        assert_eq!(
            cleaned.get(&Key::from("tokens_cached")),
            Some(&AnyValue::Int(4000))
        );
        assert_eq!(
            cleaned.get(&Key::from("input_tokens")),
            Some(&AnyValue::Int(0))
        );
        assert_eq!(cleaned.get(&Key::from("token")), Some(&redacted));
        assert_eq!(cleaned.get(&Key::from("access_token")), Some(&redacted));
        assert_eq!(cleaned.get(&Key::from("api_token")), Some(&redacted));
        assert_eq!(cleaned.get(&Key::from("auth_token")), Some(&redacted));

        for bad_val in [
            AnyValue::String(secret_canary.into()),
            AnyValue::Int(-1),
            AnyValue::Double(12.5),
            AnyValue::Boolean(true),
            AnyValue::ListAny(Box::new(vec![AnyValue::Int(1)])),
            AnyValue::Map(Box::default()),
        ] {
            let mut bad_map = HashMap::new();
            bad_map.insert(Key::from("tokens_in"), bad_val);
            let AnyValue::Map(out) =
                scrub_any_value(&AnyValue::Map(Box::new(bad_map)), &scrubber, Text::Scrubbed)
            else {
                panic!("expected AnyValue::Map");
            };
            assert_eq!(out.get(&Key::from("tokens_in")), Some(&redacted));
        }

        let extra_scrubber = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["tokens_in".to_owned()],
            Vec::new(),
        )
        .expect("scrubber");
        let mut extra_map = HashMap::new();
        extra_map.insert(Key::from("tokens_in"), AnyValue::Int(123));
        let AnyValue::Map(extra_out) = scrub_any_value(
            &AnyValue::Map(Box::new(extra_map)),
            &extra_scrubber,
            Text::Scrubbed,
        ) else {
            panic!("expected AnyValue::Map");
        };
        assert_eq!(extra_out.get(&Key::from("tokens_in")), Some(&redacted));
    }

    #[test]
    fn span_and_metric_attribute_helpers_preserve_only_non_negative_token_counters() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
        let projection = AllowlistProjection::new(scrubber.clone());
        let counters = DroppedSignalCounters::default();
        let secret_canary = concat!("sk-", "test-secret-canary-1234567890");
        let redacted = OtelValue::String("[REDACTED]".into());

        let span = sample_span(
            vec![
                KeyValue::new("tokens_in", 12450_i64),
                KeyValue::new("tokens_out", 890_i64),
                KeyValue::new("tokens_cached", 4000_i64),
                KeyValue::new("input_tokens", 0_i64),
                KeyValue::new("token", 123_i64),
                KeyValue::new("access_token", 456_i64),
                KeyValue::new("api_token", "abc"),
                KeyValue::new("auth_token", 0_i64),
            ],
            vec![
                KeyValue::new("tokens_in", 12450_i64),
                KeyValue::new("tokens_out", -1_i64),
                KeyValue::new("tokens_cached", 12.5_f64),
                KeyValue::new("input_tokens", true),
                KeyValue::new("output_tokens", OtelValue::Array(Array::I64(vec![1]))),
                KeyValue::new("cache_read_tokens", secret_canary),
            ],
        );

        let projected = project_span_data(span.clone(), &projection, false, &counters);
        let span_attrs: HashMap<String, OtelValue> = projected
            .attributes
            .into_iter()
            .map(|kv| (kv.key.as_str().to_owned(), kv.value))
            .collect();
        assert_eq!(span_attrs.get("tokens_in"), Some(&OtelValue::I64(12450)));
        assert_eq!(span_attrs.get("tokens_out"), Some(&OtelValue::I64(890)));
        assert_eq!(span_attrs.get("tokens_cached"), Some(&OtelValue::I64(4000)));
        assert_eq!(span_attrs.get("input_tokens"), Some(&OtelValue::I64(0)));
        assert_eq!(span_attrs.get("token"), Some(&redacted));
        assert_eq!(span_attrs.get("access_token"), Some(&redacted));
        assert_eq!(span_attrs.get("api_token"), Some(&redacted));
        assert_eq!(span_attrs.get("auth_token"), Some(&redacted));

        let event_attrs: HashMap<String, OtelValue> = projected.events.events[0]
            .attributes
            .clone()
            .into_iter()
            .map(|kv| (kv.key.as_str().to_owned(), kv.value))
            .collect();
        assert_eq!(event_attrs.get("tokens_in"), Some(&OtelValue::I64(12450)));
        assert_eq!(event_attrs.get("tokens_out"), Some(&redacted));
        assert_eq!(event_attrs.get("tokens_cached"), Some(&redacted));
        assert_eq!(event_attrs.get("input_tokens"), Some(&redacted));
        assert_eq!(event_attrs.get("output_tokens"), Some(&redacted));
        assert_eq!(event_attrs.get("cache_read_tokens"), Some(&redacted));

        for bad_kv in [
            KeyValue::new("tokens_in", secret_canary),
            KeyValue::new("tokens_in", -1_i64),
            KeyValue::new("tokens_in", 12.5_f64),
            KeyValue::new("tokens_in", true),
            KeyValue::new("tokens_in", OtelValue::Array(Array::I64(vec![1]))),
        ] {
            let cleaned = scrub_otel_key_value(bad_kv, &scrubber);
            assert_eq!(cleaned.value, redacted);
        }

        let extra_scrubber = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["tokens_in".to_owned()],
            Vec::new(),
        )
        .expect("scrubber");
        assert_eq!(
            scrub_otel_key_value(KeyValue::new("tokens_in", 123_i64), &extra_scrubber).value,
            redacted
        );

        let strict_proj =
            AllowlistProjection::new(Scrubber::new(ScrubProfile::Strict).expect("strict scrubber"));
        let strict_span = project_span_data(span, &strict_proj, true, &counters);
        assert!(strict_span.attributes.is_empty());

        let ok_metric_attrs = [
            KeyValue::new("tokens_in", 12450_i64),
            KeyValue::new("tokens_out", 890_i64),
            KeyValue::new("tokens_cached", 4000_i64),
            KeyValue::new("input_tokens", 0_i64),
        ];
        assert!(validate_datapoint_attributes(ok_metric_attrs.iter(), &projection, false).is_ok());
        assert!(validate_datapoint_attributes(ok_metric_attrs.iter(), &strict_proj, true).is_err());

        for bad_attr in [
            KeyValue::new("tokens_in", secret_canary),
            KeyValue::new("tokens_in", -1_i64),
            KeyValue::new("tokens_in", 12.5_f64),
            KeyValue::new("tokens_in", true),
            KeyValue::new("tokens_in", OtelValue::Array(Array::I64(vec![1]))),
            KeyValue::new("token", 123_i64),
            KeyValue::new("access_token", 456_i64),
            KeyValue::new("api_token", "abc"),
            KeyValue::new("auth_token", 0_i64),
        ] {
            assert!(
                validate_datapoint_attributes(std::iter::once(&bad_attr), &projection, false)
                    .is_err(),
                "metric attribute {bad_attr:?} must be blocked"
            );
        }

        let extra_proj = AllowlistProjection::new(extra_scrubber);
        let overridden = KeyValue::new("tokens_in", 123_i64);
        assert!(
            validate_datapoint_attributes(std::iter::once(&overridden), &extra_proj, false)
                .is_err()
        );
    }

    #[test]
    fn otlp_protocol_parse_env_accepts_protobuf_and_grpc_and_rejects_json_and_unknown() {
        assert_eq!(
            OtlpProtocol::parse_env("http/protobuf").expect("http/protobuf"),
            OtlpProtocol::HttpProtobuf
        );
        assert_eq!(
            OtlpProtocol::parse_env("  http/protobuf \n").expect("trimmed http/protobuf"),
            OtlpProtocol::HttpProtobuf
        );
        assert_eq!(
            OtlpProtocol::parse_env("grpc").expect("grpc"),
            OtlpProtocol::Grpc
        );
        assert_eq!(
            OtlpProtocol::parse_env(" grpc ").expect("trimmed grpc"),
            OtlpProtocol::Grpc
        );
        assert_eq!(OtlpProtocol::HttpProtobuf.as_str(), "http/protobuf");
        assert_eq!(OtlpProtocol::Grpc.as_str(), "grpc");
        assert_eq!(OtlpProtocol::HttpProtobuf.to_string(), "http/protobuf");
        assert_eq!(
            "grpc".parse::<OtlpProtocol>().expect("from_str grpc"),
            OtlpProtocol::Grpc
        );

        for invalid in [
            "http/json",
            "HTTP/JSON",
            "HTTP/PROTOBUF",
            "GRPC",
            "http/proto",
            "grpc-web",
            "",
            "   ",
        ] {
            let err = OtlpProtocol::parse_env(invalid)
                .expect_err("unsupported or malformed protocol must fail closed");
            assert!(
                matches!(err, TelemetryError::Init(_)),
                "unexpected error variant for '{invalid}': {err:?}"
            );
        }
    }

    #[test]
    fn otlp_config_from_env_resolves_defaults_overrides_and_fails_closed() {
        assert!(
            OtlpConfig::from_env_with(|_| None)
                .expect("empty env")
                .is_none()
        );

        assert!(
            OtlpConfig::from_env_with(|k| {
                (k == OTEL_EXPORTER_OTLP_PROTOCOL).then(|| "http/json".to_owned())
            })
            .is_err()
        );

        assert!(
            OtlpConfig::from_env_with(|k| match k {
                OTEL_EXPORTER_OTLP_ENDPOINT =>
                    Some("https://otel.tenant-a.example:4318".to_owned()),
                OTEL_EXPORTER_OTLP_LOGS_PROTOCOL => Some("http/json".to_owned()),
                _ => None,
            })
            .is_err()
        );

        assert!(
            OtlpConfig::from_env_with(|k| match k {
                OTEL_EXPORTER_OTLP_PROTOCOL => Some("http/protobuf".to_owned()),
                OTEL_EXPORTER_OTLP_TRACES_PROTOCOL => Some("grpc".to_owned()),
                OTEL_EXPORTER_OTLP_ENDPOINT =>
                    Some("https://otel.tenant-a.example:4318".to_owned()),
                _ => None,
            })
            .is_err()
        );

        let default_http = OtlpConfig::from_env_with(|k| {
            (k == OTEL_EXPORTER_OTLP_ENDPOINT)
                .then(|| "https://otel.tenant-a.example:4318".to_owned())
        })
        .expect("default http env")
        .expect("some config");
        assert_eq!(default_http.protocol, OtlpProtocol::HttpProtobuf);
        assert!(default_http.enable_traces);
        assert!(default_http.enable_metrics);
        assert!(default_http.enable_logs);

        let grpc_cfg = OtlpConfig::from_env_with(|k| match k {
            OTEL_EXPORTER_OTLP_PROTOCOL => Some("grpc".to_owned()),
            OTEL_EXPORTER_OTLP_ENDPOINT => Some("https://otel.tenant-a.example:4317".to_owned()),
            _ => None,
        })
        .expect("grpc env")
        .expect("some config");
        assert_eq!(grpc_cfg.protocol, OtlpProtocol::Grpc);

        let logs_only = OtlpConfig::from_env_with(|k| {
            (k == OTEL_EXPORTER_OTLP_LOGS_ENDPOINT)
                .then(|| "https://logs.tenant-a.example:4318/custom/logs".to_owned())
        })
        .expect("logs only env")
        .expect("some config");
        assert_eq!(logs_only.protocol, OtlpProtocol::HttpProtobuf);
        assert!(!logs_only.enable_traces);
        assert!(!logs_only.enable_metrics);
        assert!(logs_only.enable_logs);
        let resolved = logs_only.resolve_endpoints().expect("resolve logs only");
        assert_eq!(resolved.traces, None);
        assert_eq!(resolved.metrics, None);
        assert_eq!(
            resolved.logs.as_deref(),
            Some("https://logs.tenant-a.example:4318/custom/logs")
        );
    }

    #[test]
    fn otlp_endpoint_resolution_follows_official_exporter_spec() {
        let grpc = OtlpConfig::new("https://otel.tenant-a.example:4317");
        assert_eq!(grpc.protocol, OtlpProtocol::Grpc);
        let grpc_resolved = grpc.resolve_endpoints().expect("grpc endpoints");
        assert_eq!(
            grpc_resolved.traces.as_deref(),
            Some("https://otel.tenant-a.example:4317")
        );
        assert_eq!(
            grpc_resolved.metrics.as_deref(),
            Some("https://otel.tenant-a.example:4317")
        );
        assert_eq!(
            grpc_resolved.logs.as_deref(),
            Some("https://otel.tenant-a.example:4317")
        );

        for base in [
            "https://otel.tenant-a.example:4318",
            "https://otel.tenant-a.example:4318/",
            "https://otel.tenant-a.example:4318///",
        ] {
            let cfg = OtlpConfig::http_protobuf(base);
            let res = cfg.resolve_endpoints().expect("http endpoints");
            assert_eq!(
                res.traces.as_deref(),
                Some("https://otel.tenant-a.example:4318/v1/traces")
            );
            assert_eq!(
                res.metrics.as_deref(),
                Some("https://otel.tenant-a.example:4318/v1/metrics")
            );
            assert_eq!(
                res.logs.as_deref(),
                Some("https://otel.tenant-a.example:4318/v1/logs")
            );
        }

        let prefixed =
            OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318/proxy/?tenant=a");
        assert_eq!(
            prefixed
                .resolve_endpoint_for(OtlpSignal::Logs)
                .expect("prefixed logs"),
            "https://otel.tenant-a.example:4318/proxy/v1/logs?tenant=a"
        );

        let with_overrides = OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318/")
            .with_traces_endpoint("https://otel.tenant-a.example:4318/custom/traces")
            .with_metrics_endpoint("https://otel.tenant-a.example:4318/custom/metrics")
            .with_logs_endpoint("https://otel.tenant-a.example:4318/ingest");
        let ov_res = with_overrides.resolve_endpoints().expect("overrides");
        assert_eq!(
            ov_res.traces.as_deref(),
            Some("https://otel.tenant-a.example:4318/custom/traces")
        );
        assert_eq!(
            ov_res.metrics.as_deref(),
            Some("https://otel.tenant-a.example:4318/custom/metrics")
        );
        assert_eq!(
            ov_res.logs.as_deref(),
            Some("https://otel.tenant-a.example:4318/ingest")
        );

        let blank_override = OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
            .with_logs_endpoint("   ");
        assert!(blank_override.resolve_endpoints().is_err());

        let empty_generic = OtlpConfig::http_protobuf("");
        assert!(empty_generic.resolve_endpoints().is_err());
    }

    #[test]
    fn parse_otlp_partial_success_rejections_decodes_all_three_signals() {
        use opentelemetry_proto::tonic::collector::logs::v1::{
            ExportLogsPartialSuccess, ExportLogsServiceResponse,
        };
        use opentelemetry_proto::tonic::collector::metrics::v1::{
            ExportMetricsPartialSuccess, ExportMetricsServiceResponse,
        };
        use opentelemetry_proto::tonic::collector::trace::v1::{
            ExportTracePartialSuccess, ExportTraceServiceResponse,
        };

        let logs_body = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 4,
                error_message: "4 records dropped".to_owned(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Logs, &logs_body),
            4
        );

        let metrics_body = ExportMetricsServiceResponse {
            partial_success: Some(ExportMetricsPartialSuccess {
                rejected_data_points: 9,
                error_message: "9 data points dropped".to_owned(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Metrics, &metrics_body),
            9
        );

        let traces_body = ExportTraceServiceResponse {
            partial_success: Some(ExportTracePartialSuccess {
                rejected_spans: 2,
                error_message: "2 spans dropped".to_owned(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Traces, &traces_body),
            2
        );

        let warning_only = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 0,
                error_message: "warning only".to_owned(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Logs, &warning_only),
            0
        );

        let negative_body = ExportTraceServiceResponse {
            partial_success: Some(ExportTracePartialSuccess {
                rejected_spans: -3,
                error_message: String::new(),
            }),
        }
        .encode_to_vec();
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Traces, &negative_body),
            0
        );

        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Logs, &[]),
            0
        );
        assert_eq!(
            parse_otlp_partial_success_rejections(OtlpSignal::Traces, &[0xFF, 0xFF, 0xFF]),
            0
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tokio_otlp_http_client_enforces_protobuf_content_type_and_response_size_cap() {
        let client =
            build_hardened_otlp_http_client(Duration::from_secs(2), &ClientTlsOptions::default())
                .expect("http client");
        let rt = shared_telemetry_runtime().expect("shared rt");
        let counters = Arc::new(DroppedSignalCounters::default());
        let otlp_client = TokioOtlpHttpClient::new(
            client,
            rt.handle().clone(),
            OtlpSignal::Logs,
            Arc::clone(&counters),
        );

        let bad_req = Request::builder()
            .method(http::Method::POST)
            .uri("http://127.0.0.1:1/v1/logs")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from_static(b"{}"))
            .expect("request");
        let ct_err = otlp_client
            .send_bytes(bad_req)
            .await
            .expect_err("application/json must be rejected");
        assert!(
            ct_err.to_string().contains(OTLP_HTTP_CONTENT_TYPE_PROTOBUF),
            "unexpected error: {ct_err}"
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let oversized = MAX_OTLP_RESPONSE_BYTES + 1;
                let resp_head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {oversized}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp_head.as_bytes()).await;
            }
        });

        let ok_req = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{addr}/v1/logs"))
            .header(http::header::CONTENT_TYPE, OTLP_HTTP_CONTENT_TYPE_PROTOBUF)
            .body(Bytes::new())
            .expect("request");
        let size_err = otlp_client
            .send_bytes(ok_req)
            .await
            .expect_err("oversized response must be rejected");
        assert!(
            size_err.downcast_ref::<ResponseBodyTooLarge>().is_some(),
            "expected ResponseBodyTooLarge, got: {size_err}"
        );
        let _ = server.await;
    }

    #[test]
    fn genai_counters_and_sensitive_keys_enforce_fail_closed_scrub_across_otlp_helpers()
    -> Result<(), Box<dyn std::error::Error>> {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault)?;
        let projection = AllowlistProjection::new(scrubber.clone());
        let counters = DroppedSignalCounters::default();
        let provider = SdkLoggerProvider::builder().build();
        let factory = provider.logger("genai-unit-test");
        let redacted_otel = OtelValue::String("[REDACTED]".into());
        let redacted_log = AnyValue::String("[REDACTED]".into());

        // All 7 canonical GenAI numeric token counters preserve non-negative i64 values.
        let mut log_rec = factory.create_log_record();
        let mut ok_metric_attrs = Vec::new();
        for (idx, key) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().enumerate() {
            let count = (idx as i64) * 10;
            let cleaned_kv = scrub_otel_key_value(KeyValue::new(*key, count), &scrubber);
            assert_eq!(cleaned_kv.value, OtelValue::I64(count));
            log_rec.add_attribute(*key, AnyValue::Int(count));
            ok_metric_attrs.push(KeyValue::new(*key, count));

            for bad_otel in [
                KeyValue::new(*key, -1_i64),
                KeyValue::new(*key, 12.0_f64),
                KeyValue::new(*key, 12.5_f64),
                KeyValue::new(*key, "120"),
                KeyValue::new(*key, true),
                KeyValue::new(*key, OtelValue::Array(Array::I64(vec![120]))),
            ] {
                assert_eq!(
                    scrub_otel_key_value(bad_otel.clone(), &scrubber).value,
                    redacted_otel,
                    "bad OTLP attribute value must redact for '{key}'"
                );
                assert!(
                    validate_datapoint_attributes(std::iter::once(&bad_otel), &projection, false)
                        .is_err(),
                    "bad metric datapoint attribute must be blocked for '{key}'"
                );
            }

            for bad_log in [
                AnyValue::Int(-1),
                AnyValue::Double(12.0),
                AnyValue::String("120".into()),
                AnyValue::Boolean(true),
                AnyValue::ListAny(Box::new(vec![AnyValue::Int(120)])),
            ] {
                let mut rec = factory.create_log_record();
                rec.add_attribute(*key, bad_log);
                let clean = project_log_record(&rec, &factory, &projection, false, &counters);
                let got = clean
                    .attributes_iter()
                    .find(|(k, _)| k.as_str() == *key)
                    .map(|(_, v)| v.clone());
                assert_eq!(got, Some(redacted_log.clone()));
            }
        }

        let clean_log = project_log_record(&log_rec, &factory, &projection, false, &counters);
        let log_attrs: HashMap<String, AnyValue> = clean_log
            .attributes_iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.clone()))
            .collect();
        for (idx, key) in GENAI_NUMERIC_TOKEN_COUNTER_KEYS.iter().enumerate() {
            assert_eq!(log_attrs.get(*key), Some(&AnyValue::Int((idx as i64) * 10)));
        }
        assert!(validate_datapoint_attributes(ok_metric_attrs.iter(), &projection, false).is_ok());

        // Wrong-case, padded, and broad non-allowlisted GenAI token keys fail closed.
        for bad_key in [
            "GEN_AI.USAGE.INPUT_TOKENS",
            " gen_ai.usage.input_tokens ",
            "gen_ai.token",
            "gen_ai.api_token",
            "gen_ai.usage.tokens",
            "gen_ai.usage.input_tokens.raw",
        ] {
            let kv = KeyValue::new(bad_key, 120_i64);
            assert_eq!(
                scrub_otel_key_value(kv.clone(), &scrubber).value,
                redacted_otel
            );
            assert!(
                validate_datapoint_attributes(std::iter::once(&kv), &projection, false).is_err()
            );

            let mut rec = factory.create_log_record();
            rec.add_attribute(bad_key, AnyValue::Int(120));
            let clean = project_log_record(&rec, &factory, &projection, false, &counters);
            let got = clean
                .attributes_iter()
                .find(|(k, _)| k.as_str() == bad_key)
                .map(|(_, v)| v.clone());
            assert_eq!(got, Some(redacted_log.clone()));
        }

        // Caller extra_keys override takes precedence fail-closed.
        let extra_scrubber = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec![
                "gen_ai.usage.input_tokens".to_owned(),
                "GEN_AI.USAGE.OUTPUT_TOKENS".to_owned(),
            ],
            Vec::new(),
        )?;
        let extra_proj = AllowlistProjection::new(extra_scrubber.clone());
        for denied_key in ["gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"] {
            let kv = KeyValue::new(denied_key, 120_i64);
            assert_eq!(
                scrub_otel_key_value(kv.clone(), &extra_scrubber).value,
                redacted_otel
            );
            assert!(
                validate_datapoint_attributes(std::iter::once(&kv), &extra_proj, false).is_err()
            );
            let mut rec = factory.create_log_record();
            rec.add_attribute(denied_key, AnyValue::Int(120));
            let clean = project_log_record(&rec, &factory, &extra_proj, false, &counters);
            let got = clean
                .attributes_iter()
                .find(|(k, _)| k.as_str() == denied_key)
                .map(|(_, v)| v.clone());
            assert_eq!(got, Some(redacted_log.clone()));
        }

        // All 18 exact and 12 prefixed GenAI sensitive keys redact / block under SecretsDefault.
        let mut sensitive_keys: Vec<String> = GENAI_SENSITIVE_EXACT_KEYS
            .iter()
            .map(|k| (*k).to_owned())
            .collect();
        for prefix in GENAI_SENSITIVE_KEY_PREFIXES {
            sensitive_keys.push(format!("{prefix}0"));
        }
        sensitive_keys.push("GEN_AI.PROMPT.0".to_owned());

        for key in &sensitive_keys {
            let kv = KeyValue::new(key.clone(), "sensitive-genai-canary");
            assert_eq!(
                scrub_otel_key_value(kv.clone(), &scrubber).value,
                redacted_otel
            );
            assert!(
                validate_datapoint_attributes(std::iter::once(&kv), &projection, false).is_err()
            );

            let mut rec = factory.create_log_record();
            rec.add_attribute(
                key.clone(),
                AnyValue::String("sensitive-genai-canary".into()),
            );
            let clean = project_log_record(&rec, &factory, &projection, false, &counters);
            let got = clean
                .attributes_iter()
                .find(|(k, _)| k.as_str() == key.as_str())
                .map(|(_, v)| v.clone());
            assert_eq!(got, Some(redacted_log.clone()));
        }

        // Strict projection strips all GenAI counters and sensitive keys unconditionally.
        let strict_proj = AllowlistProjection::new(Scrubber::new(ScrubProfile::Strict)?);
        let strict_log = project_log_record(&log_rec, &factory, &strict_proj, true, &counters);
        assert_eq!(strict_log.attributes_iter().count(), 0);
        assert!(validate_datapoint_attributes(ok_metric_attrs.iter(), &strict_proj, true).is_err());

        Ok(())
    }

    #[test]
    fn project_span_data_sanitizes_and_caps_links_under_none_and_strips_all_under_strict()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut span = sample_span(Vec::new(), Vec::new());
        let state = TraceState::from_key_value([("vendor", "opaque-state")])?;

        // Two invalid links: zero TraceId and zero SpanId.
        let invalid_trace_ctx = SpanContext::new(
            TraceId::INVALID,
            SpanId::from_bytes([1; 8]),
            TraceFlags::SAMPLED,
            true,
            state.clone(),
        );
        let invalid_span_ctx = SpanContext::new(
            TraceId::from_bytes([2; 16]),
            SpanId::INVALID,
            TraceFlags::SAMPLED,
            true,
            state.clone(),
        );
        span.links.links.push(Link::new(
            invalid_trace_ctx,
            vec![KeyValue::new("gen_ai.prompt", "invalid-link-secret")],
            0,
        ));
        span.links.links.push(Link::new(
            invalid_span_ctx,
            vec![KeyValue::new("api_token", "invalid-link-token")],
            0,
        ));

        // Twenty valid links, each carrying secret attributes and vendor TraceState.
        let mut expected_valid = Vec::new();
        for idx in 1_u8..=20 {
            let tid = TraceId::from_bytes([idx; 16]);
            let sid = SpanId::from_bytes([idx; 8]);
            let is_remote = idx.is_multiple_of(2);
            let ctx = SpanContext::new(tid, sid, TraceFlags::SAMPLED, is_remote, state.clone());
            span.links.links.push(Link::new(
                ctx,
                vec![
                    KeyValue::new("gen_ai.prompt", format!("secret-{idx}")),
                    KeyValue::new("api_token", format!("tok-{idx}")),
                ],
                0,
            ));
            expected_valid.push((tid, sid, is_remote));
        }

        // Under strict_projection = false (ComplianceProfile::None):
        // drop 2 invalid + 4 excess = 6 dropped links, keep first 16 valid with empty attrs & state.
        let none_proj = AllowlistProjection::new(Scrubber::new(ScrubProfile::SecretsDefault)?);
        let none_counters = DroppedSignalCounters::default();
        let projected_none = project_span_data(span.clone(), &none_proj, false, &none_counters);

        assert_eq!(projected_none.links.links.len(), MAX_SANITIZED_SPAN_LINKS);
        assert_eq!(projected_none.links.dropped_count, 6);
        let none_snap = none_counters.snapshot();
        assert_eq!(none_snap.links_stripped, 6);
        assert_eq!(
            none_snap.attributes_stripped,
            (MAX_SANITIZED_SPAN_LINKS * 2) as u64
        );

        for (link, (tid, sid, is_remote)) in projected_none
            .links
            .links
            .iter()
            .zip(expected_valid.iter().take(MAX_SANITIZED_SPAN_LINKS))
        {
            assert!(link.span_context.is_valid());
            assert_eq!(link.span_context.trace_id(), *tid);
            assert_eq!(link.span_context.span_id(), *sid);
            assert_eq!(link.span_context.is_remote(), *is_remote);
            assert!(link.span_context.trace_flags().is_sampled());
            assert!(link.span_context.trace_state().header().is_empty());
            assert!(link.attributes.is_empty());
        }

        // Pre-existing dropped_count is preserved via saturating addition.
        let mut with_prior_drops = span.clone();
        with_prior_drops.links.dropped_count = 3;
        let prior_counters = DroppedSignalCounters::default();
        let projected_prior =
            project_span_data(with_prior_drops, &none_proj, false, &prior_counters);
        assert_eq!(projected_prior.links.dropped_count, 9);
        assert_eq!(prior_counters.snapshot().links_stripped, 6);

        // Under strict_projection = true (Minimized / Strict): strip all 22 links unchanged.
        let strict_proj = AllowlistProjection::new(Scrubber::new(ScrubProfile::Strict)?);
        let strict_counters = DroppedSignalCounters::default();
        let projected_strict = project_span_data(span, &strict_proj, true, &strict_counters);
        assert!(projected_strict.links.links.is_empty());
        assert_eq!(projected_strict.links.dropped_count, 0);
        assert_eq!(strict_counters.snapshot().links_stripped, 22);

        Ok(())
    }
}
