#![forbid(unsafe_code)]

//! Fail-closed telemetry, compliance scrubbing, allowlist projection, and perimeter enforcement SDK.
//!
//! `oxi-telemetry` is a pure leaf crate with zero database, OpenSSL, or `native-tls` dependencies.
//! Network exporters (`otlp`, `sentry`) and HTTP middleware (`axum`) are strictly opt-in Cargo
//! features (`default = []`) backed exclusively by `rustls` + `aws-lc-rs`.
//!
//! # Signal Model
//!
//! - **Identity.** [`init`] resolves [`ServiceIdentity`] once from [`TelemetryConfig`] and
//!   [`IdentityEnvNames`] (defaulting to `OXI_*` and `OTEL_SERVICE_NAME`). Unset values default
//!   to [`UNKNOWN`].
//! - **Correlation.** Spans, logs, response headers, and local stderr lines emitted inside a
//!   request share one W3C `trace_id`.
//! - **Failures.** Responses from 500 up set the span status to error and rate-limit repeated
//!   `ERROR` lines (`REPEAT_QUIET`), while responses from 400 up classify [`ErrorCategory`].
//!
//! # Compliance Profiles
//!
//! - [`ComplianceProfile::None`]: secret and standard GenAI content/session redaction applies;
//!   semantic HTTP attributes, allowlisted nonnegative integer GenAI token counters, built-in
//!   [`metrics`], bounded valid trace-link IDs (attributes and trace state stripped), and
//!   [`event_names`] events export normally.
//! - [`ComplianceProfile::Minimized`]: outbound signals keep only [`ALLOWED_EVENT_FIELDS`],
//!   replace runtime span names, log bodies, span events, messages, and exception values, strip
//!   `server_name` and `fingerprint`, and keep non-request internal events local to stderr.
//! - [`ComplianceProfile::Strict`]: everything in `Minimized` plus mandatory
//!   [`ScrubProfile::Strict`] (cannot downgrade), free-text denial, and mandatory
//!   [`TelemetryPerimeter::Isolated`] whenever network export is enabled.

mod action_line;
pub mod compliance;
pub mod error;
pub mod event_names;
pub mod identity;
pub mod metrics;
mod panic_line;
pub mod perimeter;
pub mod projection;
pub mod scrub;
pub mod stderr_layer;
pub mod tls;
pub mod trace_context;

#[cfg(feature = "axum")]
pub mod axum_layer;
#[cfg(feature = "otlp")]
pub mod otlp;
#[cfg(feature = "axum")]
mod repeat_guard;
#[cfg(feature = "sentry")]
pub mod sentry_bridge;

use std::sync::Arc;

pub use action_line::record_action;
pub use compliance::{ComplianceProfile, ResidencyRegion, TransferDecision};
pub use error::{PerimeterError, ScrubError, TelemetryError, TlsError};
pub use identity::{
    DeploymentEnvironment, IdentityEnvNames, OTEL_SERVICE_NAME, OXI_DEPLOYMENT_SLOT,
    OXI_ENVIRONMENT, OXI_RELEASE_DIGEST, ServiceIdentity, UNKNOWN,
};
pub use metrics::ServiceMetrics;
pub use perimeter::{
    AllowedDestination, DestinationKind, TelemetryPerimeter, ValidatedDestination,
    validate_destination, validate_destination_with_proxy_env,
};
pub use projection::{
    ALLOWED_EVENT_FIELDS, AllowlistProjection, DeploymentSlot, ErrorCategory, LatencyBucket,
    ProjectedEvent, ProjectedMethod, StatusClass, validate_build, validate_release_digest,
    validate_route_template, validate_service_alias, validate_trace_id,
};
pub use scrub::{
    GENAI_NUMERIC_TOKEN_COUNTER_KEYS, GENAI_SENSITIVE_EXACT_KEYS, GENAI_SENSITIVE_KEY_PREFIXES,
    ScrubProfile, Scrubber, normalize_for_strict_scrub,
};
pub use stderr_layer::ProjectingStderrLayer;
pub use tls::{
    ClientTlsIdentity, ClientTlsOptions, MAX_TLS_PEM_FILE_BYTES, TlsProviderStatus,
    build_aws_lc_client_config, build_aws_lc_client_config_with_options, install_aws_lc_provider,
};
pub use trace_context::{
    REQUEST_ID_HEADER_NAME, TRACEPARENT_HEADER_NAME, TraceContextHeaders, TraceParent,
    parse_traceparent_trace_id, sanitize_request_id,
};

#[cfg(feature = "axum")]
pub use axum_layer::{
    PROBE_ROUTES, REQUEST_ID_HEADER, TRACEPARENT_HEADER, TelemetryHttpLayer, TelemetryHttpService,
    extract_route_template,
};
#[cfg(feature = "otlp")]
pub use otlp::{
    DEFAULT_OTLP_CONNECT_TIMEOUT, DEFAULT_OTLP_EXPORT_TIMEOUT, DEFAULT_OTLP_MAX_BATCH_SIZE,
    DEFAULT_OTLP_MAX_QUEUE_SIZE, DEFAULT_OTLP_METRICS_INTERVAL, DEFAULT_OTLP_SCHEDULED_DELAY,
    DEFAULT_OTLP_SHUTDOWN_TIMEOUT, DroppedSignalCounters, DroppedSignalsSnapshot,
    MAX_OTLP_RESPONSE_BYTES, MAX_SANITIZED_SPAN_LINKS, OTEL_EXPORTER_OTLP_CERTIFICATE,
    OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE, OTEL_EXPORTER_OTLP_CLIENT_KEY,
    OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_LOGS_ENDPOINT,
    OTEL_EXPORTER_OTLP_LOGS_PROTOCOL, OTEL_EXPORTER_OTLP_METRICS_ENDPOINT,
    OTEL_EXPORTER_OTLP_METRICS_PROTOCOL, OTEL_EXPORTER_OTLP_PROTOCOL,
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, OTEL_EXPORTER_OTLP_TRACES_PROTOCOL,
    OTLP_HTTP_CONTENT_TYPE_PROTOBUF, OtlpConfig, OtlpProtocol, OtlpProviders, OtlpServiceIdentity,
    OtlpSignal, ProjectingLogProcessor, ProjectingMetricExporter, ProjectingSpanProcessor,
    ResolvedOtlpEndpoints, ValidatedOtlpEndpoints, build_allowlist_metric_view,
    build_otel_resource, build_otlp_providers, build_otlp_providers_with_endpoints,
    parse_otlp_partial_success_rejections, project_log_record, project_span_data,
    scrub_otel_key_value, validate_otlp_endpoints, validate_otlp_endpoints_with_proxy_env,
};
#[cfg(feature = "axum")]
pub use repeat_guard::REPEAT_QUIET;
#[cfg(feature = "sentry")]
pub use sentry_bridge::{
    AwsLcSentryTransportFactory, CronCheckIn, CronCheckInStatus, SentryConfig,
    build_sentry_tracing_layers, init_sentry_client, parse_sentry_dsn, project_sentry_breadcrumb,
    project_sentry_event, send_cron_checkin,
};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Complete validated configuration for initializing `oxi-telemetry`.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Bounded service alias (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub service_alias: String,
    /// Explicit build identifier declared by the application. [`TelemetryConfig::offline`]
    /// defaults this to [`UNKNOWN`].
    pub build: String,
    /// Optional deployment slot (`blue`, `green`, `primary`, ...). When `None`, [`init`] reads
    /// [`IdentityEnvNames::deployment_slot`].
    pub slot: Option<DeploymentSlot>,
    /// Optional immutable release digest (e.g. `sha256:...`). When `None`, [`init`] reads
    /// [`IdentityEnvNames::release_digest`].
    pub release_digest: Option<String>,
    /// Environment variable names read once during [`init`] to populate [`ServiceIdentity`].
    pub identity_env_names: IdentityEnvNames,
    /// Active compliance profile (`none`, `minimized`, `strict`).
    pub compliance: ComplianceProfile,
    /// Optional explicit scrub profile (must not downgrade `compliance.minimum_scrub_profile()`).
    pub scrub_profile: Option<ScrubProfile>,
    /// Trust perimeter (`SharedInfra` or `Isolated`).
    pub perimeter: TelemetryPerimeter,
    /// Additional sensitive key names for the scrubber.
    pub extra_scrub_keys: Vec<String>,
    /// Additional custom regexes for the scrubber (replaced with `[REDACTED_CUSTOM]`, fail-closed).
    pub extra_scrub_patterns: Vec<String>,
    /// Additional custom `(regex, replacement)` pairs for the scrubber (fail-closed).
    pub extra_scrub_named_patterns: Vec<(String, String)>,
    /// Documented cross-border transfer approvals for out-of-region destinations on `Isolated`.
    pub transfer_decisions: Vec<TransferDecision>,
    /// Master switch for outbound network exporters. When `false`, zero clients, DNS lookups,
    /// background worker threads, or sockets are created.
    pub enable_network: bool,
    /// Optional OTLP HTTP/protobuf or gRPC exporter settings (requires `otlp` feature).
    #[cfg(feature = "otlp")]
    pub otlp: Option<OtlpConfig>,
    /// Optional Sentry error tracking settings (requires `sentry` feature).
    #[cfg(feature = "sentry")]
    pub sentry: Option<SentryConfig>,
}

impl TelemetryConfig {
    /// Constructs an offline/disabled configuration with zero network activity.
    #[must_use]
    pub fn offline(
        service_alias: impl Into<String>,
        compliance: ComplianceProfile,
        perimeter: TelemetryPerimeter,
    ) -> Self {
        Self {
            service_alias: service_alias.into(),
            build: identity::UNKNOWN.to_owned(),
            slot: None,
            release_digest: None,
            identity_env_names: IdentityEnvNames::default(),
            compliance,
            scrub_profile: None,
            perimeter,
            extra_scrub_keys: Vec::new(),
            extra_scrub_patterns: Vec::new(),
            extra_scrub_named_patterns: Vec::new(),
            transfer_decisions: Vec::new(),
            enable_network: false,
            #[cfg(feature = "otlp")]
            otlp: None,
            #[cfg(feature = "sentry")]
            sentry: None,
        }
    }

    /// Resolves and validates the effective [`ScrubProfile`] against [`Self::compliance`].
    pub fn effective_scrub_profile(&self) -> Result<ScrubProfile, TelemetryError> {
        let chosen = self
            .scrub_profile
            .unwrap_or_else(|| self.compliance.minimum_scrub_profile());
        self.compliance.validate_scrub_profile(chosen)
    }

    /// Builds the fail-closed [`Scrubber`] for this configuration.
    pub fn build_scrubber(&self) -> Result<Scrubber, TelemetryError> {
        let profile = self.effective_scrub_profile()?;
        let mut named = Vec::with_capacity(
            self.extra_scrub_patterns.len() + self.extra_scrub_named_patterns.len(),
        );
        for pattern in &self.extra_scrub_patterns {
            named.push((pattern.clone(), "[REDACTED_CUSTOM]".to_owned()));
        }
        named.extend(self.extra_scrub_named_patterns.iter().cloned());
        Ok(Scrubber::with_named_patterns(
            profile,
            self.extra_scrub_keys.clone(),
            named,
        )?)
    }

    /// Builds an [`AllowlistProjection`] backed by this configuration's fail-closed [`Scrubber`].
    pub fn build_projection(&self) -> Result<AllowlistProjection, TelemetryError> {
        Ok(AllowlistProjection::new(self.build_scrubber()?))
    }

    /// Validates all configured fields, scrub rules, and outbound destinations fail-closed
    /// without opening any sockets or initializing any global subscribers.
    pub fn validate(&self) -> Result<ValidatedTelemetryPlan, TelemetryError> {
        let service_alias = validate_service_alias(&self.service_alias).ok_or_else(|| {
            TelemetryError::Init(format!(
                "invalid service_alias '{}' (expected [a-z0-9][a-z0-9._-]{{0,63}})",
                self.service_alias
            ))
        })?;
        let build = validate_build(&self.build).ok_or_else(|| {
            TelemetryError::Init(format!("invalid build identifier '{}'", self.build))
        })?;
        if let Some(digest) = &self.release_digest
            && validate_release_digest(digest).is_none()
        {
            return Err(TelemetryError::Init(
                "invalid release_digest format".to_owned(),
            ));
        }

        let scrub_profile = self.effective_scrub_profile()?;
        let scrubber = self.build_scrubber()?;

        if self.enable_network
            && self.compliance == ComplianceProfile::Strict
            && matches!(self.perimeter, TelemetryPerimeter::SharedInfra)
        {
            return Err(TelemetryError::Perimeter(
                PerimeterError::ResidencyViolation {
                    host: "shared-infra".to_owned(),
                    destination_region: "shared-infra".to_owned(),
                    reason: "strict compliance profile 'strict' requires TelemetryPerimeter::Isolated when network export is enabled".to_owned(),
                },
            ));
        }

        #[cfg(feature = "otlp")]
        let (validated_otlp, validated_otlp_endpoints) = if self.enable_network {
            if let Some(otlp_cfg) = &self.otlp {
                let endpoints = validate_otlp_endpoints(
                    otlp_cfg,
                    &self.perimeter,
                    self.compliance,
                    &self.transfer_decisions,
                )?;
                otlp::validate_otlp_tls_for_endpoints(&otlp_cfg.tls, &endpoints)?;
                let primary = if let Some(first) = endpoints.first() {
                    Some(first.clone())
                } else if !otlp_cfg.endpoint.trim().is_empty() {
                    Some(validate_destination(
                        &self.perimeter,
                        self.compliance,
                        &otlp_cfg.endpoint,
                        DestinationKind::OtlpCollector,
                        &self.transfer_decisions,
                    )?)
                } else {
                    None
                };
                (primary, Some(endpoints))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        #[cfg(feature = "sentry")]
        let validated_sentry = if self.enable_network {
            if let Some(sentry_cfg) = &self.sentry {
                let _ = parse_sentry_dsn(&sentry_cfg.dsn)?;
                Some(validate_destination(
                    &self.perimeter,
                    self.compliance,
                    &sentry_cfg.dsn,
                    DestinationKind::SentryIngest,
                    &self.transfer_decisions,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        Ok(ValidatedTelemetryPlan {
            service_alias,
            build,
            compliance: self.compliance,
            scrub_profile,
            scrubber,
            network_enabled: self.enable_network,
            #[cfg(feature = "otlp")]
            validated_otlp,
            #[cfg(feature = "otlp")]
            validated_otlp_endpoints,
            #[cfg(feature = "sentry")]
            validated_sentry,
        })
    }
}

/// Fail-closed pre-flight validation result returned by [`TelemetryConfig::validate`].
#[derive(Debug, Clone)]
pub struct ValidatedTelemetryPlan {
    pub service_alias: String,
    pub build: String,
    pub compliance: ComplianceProfile,
    pub scrub_profile: ScrubProfile,
    pub scrubber: Scrubber,
    pub network_enabled: bool,
    #[cfg(feature = "otlp")]
    pub validated_otlp: Option<ValidatedDestination>,
    #[cfg(feature = "otlp")]
    pub validated_otlp_endpoints: Option<ValidatedOtlpEndpoints>,
    #[cfg(feature = "sentry")]
    pub validated_sentry: Option<ValidatedDestination>,
}

/// Live telemetry guard owning active exporters and flushing them cleanly on drop.
pub struct TelemetryGuard {
    compliance: ComplianceProfile,
    scrub_profile: ScrubProfile,
    projection: Arc<AllowlistProjection>,
    identity: Arc<ServiceIdentity>,
    metrics: ServiceMetrics,
    network_enabled: bool,
    subscriber_installed: bool,
    #[cfg(feature = "otlp")]
    otlp: Option<OtlpProviders>,
    #[cfg(feature = "sentry")]
    _sentry: Option<sentry::ClientInitGuard>,
}

impl TelemetryGuard {
    /// Active compliance profile.
    #[must_use]
    pub const fn compliance(&self) -> ComplianceProfile {
        self.compliance
    }

    /// Active scrub profile.
    #[must_use]
    pub const fn scrub_profile(&self) -> ScrubProfile {
        self.scrub_profile
    }

    /// Shared [`AllowlistProjection`] for manual event projection.
    #[must_use]
    pub fn projection(&self) -> &AllowlistProjection {
        &self.projection
    }

    /// Shared [`Scrubber`] for manual text/JSON scrubbing.
    #[must_use]
    pub fn scrubber(&self) -> &Scrubber {
        self.projection.scrubber()
    }

    /// Resolved [`ServiceIdentity`] attached to emitted signals.
    #[must_use]
    pub fn identity(&self) -> &ServiceIdentity {
        &self.identity
    }

    /// Built-in [`ServiceMetrics`] recorders (active under [`ComplianceProfile::None`] with OTLP
    /// metrics enabled; no-op otherwise).
    #[must_use]
    pub fn metrics(&self) -> &ServiceMetrics {
        &self.metrics
    }

    /// Constructs a [`TelemetryHttpLayer`] bound to this program's identity, compliance profile,
    /// and [`ServiceMetrics`].
    #[cfg(feature = "axum")]
    #[must_use]
    pub fn http_layer(&self) -> TelemetryHttpLayer {
        TelemetryHttpLayer::of_program(&self.identity, self.compliance, self.metrics.clone())
    }

    /// Installs a panic hook that emits [`event_names::PROCESS_PANICKED`] with only source
    /// location and thread name (never the panic payload text).
    ///
    /// When the `sentry` feature is enabled, Sentry's panic handler still runs first so panics
    /// are captured and sanitized by `project_sentry_event`.
    pub fn install_panic_hook(&self) {
        #[cfg(feature = "sentry")]
        panic_line::install(Some(sentry::integrations::panic::panic_handler));
        #[cfg(not(feature = "sentry"))]
        panic_line::install(None);
    }

    /// Whether network export was enabled.
    #[must_use]
    pub const fn network_enabled(&self) -> bool {
        self.network_enabled
    }

    /// Whether this call installed the global `tracing` subscriber (vs one already installed).
    #[must_use]
    pub const fn subscriber_installed(&self) -> bool {
        self.subscriber_installed
    }

    /// Whether any OTLP provider is currently active.
    #[cfg(feature = "otlp")]
    #[must_use]
    pub fn otlp_active(&self) -> bool {
        self.otlp.as_ref().is_some_and(|p| {
            p.tracer_provider.is_some() || p.logger_provider.is_some() || p.meter_provider.is_some()
        })
    }

    /// Returns a snapshot of OTLP drop/strip counters when OTLP is active.
    #[cfg(feature = "otlp")]
    #[must_use]
    pub fn otlp_counters(&self) -> Option<DroppedSignalsSnapshot> {
        self.otlp.as_ref().map(|p| p.counters.snapshot())
    }

    /// Returns a reference to the active [`OtlpProviders`] when OTLP is enabled.
    #[cfg(feature = "otlp")]
    #[must_use]
    pub fn otlp_providers(&self) -> Option<&OtlpProviders> {
        self.otlp.as_ref()
    }

    /// Whether the Sentry client is active.
    #[cfg(feature = "sentry")]
    #[must_use]
    pub fn sentry_active(&self) -> bool {
        self._sentry.is_some()
    }

    /// Gracefully flushes and shuts down active telemetry exporters off Tokio worker threads.
    #[cfg(any(feature = "otlp", feature = "sentry"))]
    pub async fn shutdown(mut self) {
        #[cfg(feature = "otlp")]
        if let Some(mut providers) = self.otlp.take() {
            providers.shutdown_async().await;
        }
        #[cfg(all(feature = "sentry", feature = "otlp"))]
        if let Some(sentry_guard) = self._sentry.take() {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            if std::thread::Builder::new()
                .name("oxi-sentry-shutdown".to_owned())
                .spawn(move || {
                    drop(sentry_guard);
                    let _ = tx.send(());
                })
                .is_ok()
            {
                let _ = rx.await;
            }
        }
        #[cfg(all(feature = "sentry", not(feature = "otlp")))]
        {
            drop(self._sentry.take());
        }
    }

    /// Gracefully flushes and shuts down active telemetry exporters.
    #[cfg(not(any(feature = "otlp", feature = "sentry")))]
    pub async fn shutdown(self) {
        drop(self);
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        #[cfg(feature = "otlp")]
        if let Some(mut providers) = self.otlp.take() {
            providers.shutdown_gracefully();
        }
    }
}

/// Initializes telemetry fail-closed.
///
/// - Validates compliance/scrub profile compatibility, custom regex patterns, and perimeter
///   destinations **before** starting any network client or exporter.
/// - When `config.enable_network == false`, constructs zero OTLP/Sentry clients, zero background
///   exporter workers, and performs zero DNS/socket operations.
/// - When network export is active, installs/verifies the AWS-LC `rustls` crypto provider once
///   without silently ignoring an unexpected non-AWS-LC incumbent.
/// - Resolves [`ServiceIdentity`] once using `config.identity_env_names`; invalid environment
///   values are ignored and reported via [`event_names::VARIABLE_IGNORED`] naming only the
///   variable.
pub fn init(config: &TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    let plan = config.validate()?;
    let projection = Arc::new(AllowlistProjection::new(plan.scrubber));
    let resolved = identity::resolve(
        identity::Configured {
            service_alias: &plan.service_alias,
            build: &plan.build,
            slot: config.slot,
            release_digest: config.release_digest.as_deref(),
        },
        &config.identity_env_names,
        |variable| std::env::var(variable).ok(),
    );
    let identity = Arc::new(resolved.identity);

    if plan.network_enabled {
        let _ = install_aws_lc_provider()?;
    }

    #[cfg(feature = "sentry")]
    let sentry_guard = if let (true, Some(sentry_cfg), Some(validated)) = (
        plan.network_enabled,
        config.sentry.as_ref(),
        plan.validated_sentry.as_ref(),
    ) {
        Some(init_sentry_client(
            &sentry_bridge::with_identity(sentry_cfg, &identity),
            validated,
            plan.compliance,
            Arc::clone(&projection),
        )?)
    } else {
        None
    };

    #[cfg(feature = "otlp")]
    let otlp_providers = if let (true, Some(otlp_cfg), Some(validated_endpoints)) = (
        plan.network_enabled,
        config.otlp.as_ref(),
        plan.validated_otlp_endpoints.as_ref(),
    ) {
        Some(otlp::build_providers(
            otlp_cfg,
            validated_endpoints,
            plan.compliance,
            Arc::clone(&projection),
            otlp::resource_of(&identity, plan.compliance, projection.scrubber()),
        )?)
    } else {
        None
    };

    #[cfg(feature = "otlp")]
    let metrics = otlp_providers
        .as_ref()
        .map_or_else(ServiceMetrics::default, |providers| {
            ServiceMetrics::of_program(
                providers.meter_provider.as_ref(),
                &providers.counters,
                plan.compliance,
            )
        });
    #[cfg(not(feature = "otlp"))]
    let metrics = ServiceMetrics::default();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let stderr_layer = ProjectingStderrLayer::stderr(
        Arc::clone(&projection),
        plan.compliance.requires_strict_projection(),
    );

    let subscriber = tracing_subscriber::registry()
        .with(env_filter)
        .with(stderr_layer);

    #[cfg(feature = "otlp")]
    let subscriber = {
        use opentelemetry::trace::TracerProvider as _;
        let trace_layer = otlp_providers
            .as_ref()
            .and_then(|p| p.tracer_provider.as_ref())
            .map(|tp| {
                tracing_opentelemetry::layer().with_tracer(tp.tracer(identity.service.clone()))
            });
        let log_layer = otlp_providers
            .as_ref()
            .and_then(OtlpProviders::tracing_log_bridge);
        subscriber.with(trace_layer).with(log_layer)
    };

    #[cfg(feature = "sentry")]
    let subscriber = {
        let sentry_layer = sentry_guard.as_ref().map(|_| build_sentry_tracing_layers());
        subscriber.with(sentry_layer)
    };

    let subscriber_installed = subscriber.try_init().is_ok();
    for variable in resolved.ignored {
        tracing::warn!(name: event_names::VARIABLE_IGNORED, variable = variable.as_str());
    }

    Ok(TelemetryGuard {
        compliance: plan.compliance,
        scrub_profile: plan.scrub_profile,
        projection,
        identity,
        metrics,
        network_enabled: plan.network_enabled,
        subscriber_installed,
        #[cfg(feature = "otlp")]
        otlp: otlp_providers,
        #[cfg(feature = "sentry")]
        _sentry: sentry_guard,
    })
}
