use std::borrow::Cow;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sentry::protocol::{
    Breadcrumb, Context as SentryContext, Event, Map as SentryMap, MonitorCheckIn,
    MonitorCheckInStatus, Stacktrace, Value as SentryValue,
};
use sentry::types::Uuid;
use sentry_tracing::{BreadcrumbLayer, ErrorLayer};
use tracing::Level;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::registry::LookupSpan;
use url::{Host, Url};

use crate::compliance::ComplianceProfile;
use crate::error::{PerimeterError, TelemetryError};
use crate::event_names::PROCESS_PANICKED;
use crate::identity::ServiceIdentity;
use crate::perimeter::{DestinationKind, ValidatedDestination};
use crate::projection::{AllowlistProjection, validate_route_template};
use crate::scrub::Scrubber;
use crate::tls::build_aws_lc_client_config;

/// Default connect timeout for Sentry HTTPS transport.
pub const DEFAULT_SENTRY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default request timeout for Sentry HTTPS transport.
pub const DEFAULT_SENTRY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default shutdown drain deadline for Sentry client.
pub const DEFAULT_SENTRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(1500);

/// Configuration for Sentry error tracking and Cron check-ins.
#[derive(Debug, Clone)]
pub struct SentryConfig {
    /// Target Sentry DSN (validated against the active [`crate::TelemetryPerimeter`] before init).
    pub dsn: String,
    /// Optional environment label (e.g. `production`, `staging`, `development`).
    pub environment: Option<String>,
    /// Optional release label.
    pub release: Option<String>,
    /// Connect timeout for outbound Sentry HTTP transport.
    pub connect_timeout: Duration,
    /// Request timeout for outbound Sentry HTTP transport.
    pub request_timeout: Duration,
    /// Client shutdown flush deadline.
    pub shutdown_timeout: Duration,
}

impl SentryConfig {
    /// Creates a bounded default Sentry configuration for `dsn`.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        Self {
            dsn: dsn.into(),
            environment: None,
            release: None,
            connect_timeout: DEFAULT_SENTRY_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_SENTRY_REQUEST_TIMEOUT,
            shutdown_timeout: DEFAULT_SENTRY_SHUTDOWN_TIMEOUT,
        }
    }
}

/// Fills unset Sentry release and environment fields from the resolved [`ServiceIdentity`].
pub(crate) fn with_identity(config: &SentryConfig, identity: &ServiceIdentity) -> SentryConfig {
    let mut config = config.clone();
    if config.release.is_none() {
        config.release.clone_from(&identity.release_digest);
    }
    if config.environment.is_none() {
        config.environment = identity.environment.map(|e| e.as_str().to_owned());
    }
    config
}

/// Safely parses a Sentry DSN string without panicking.
pub fn parse_sentry_dsn(raw: &str) -> Result<sentry::types::Dsn, TelemetryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TelemetryError::Init("Sentry DSN is empty".to_owned()));
    }
    sentry::types::Dsn::from_str(trimmed)
        .map_err(|err| TelemetryError::Init(format!("malformed Sentry DSN: {err}")))
}

/// Hardened Sentry transport factory backed strictly by `reqwest` + `rustls` AWS-LC (zero OpenSSL).
///
/// Disables HTTP redirects and ambient proxy environment overrides so isolated telemetry
/// cannot be rerouted outside its validated perimeter.
#[derive(Debug, Clone)]
pub struct AwsLcSentryTransportFactory {
    client: reqwest::Client,
}

impl AwsLcSentryTransportFactory {
    /// Constructs the hardened AWS-LC `reqwest::Client` ahead of transport creation so any
    /// TLS configuration failure surfaces fail-closed before exporter initialization.
    pub fn new(
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, TelemetryError> {
        let tls = build_aws_lc_client_config(&[b"http/1.1"])?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|err| {
                TelemetryError::Init(format!("build Sentry AWS-LC client failed: {err}"))
            })?;
        Ok(Self { client })
    }
}

impl sentry::TransportFactory for AwsLcSentryTransportFactory {
    fn create_transport_with_options(
        &self,
        options: sentry::TransportOptions,
    ) -> Arc<dyn sentry::Transport> {
        let transport = sentry::transports::ReqwestHttpTransportOptions::from(options)
            .with_client(self.client.clone())
            .build();
        Arc::new(transport)
    }
}

fn scrub_sentry_entry(k: String, v: SentryValue, scrubber: &Scrubber) -> (String, SentryValue) {
    if scrubber.is_numeric_token_counter_key(&k)
        && matches!(&v, SentryValue::Number(n) if n.as_u64().is_some())
    {
        (k, v)
    } else if scrubber.is_sensitive_key(&k) {
        (k, SentryValue::String("[REDACTED]".to_owned()))
    } else {
        (k, scrub_sentry_value(v, scrubber))
    }
}

fn scrub_sentry_value(val: SentryValue, scrubber: &Scrubber) -> SentryValue {
    match val {
        SentryValue::String(s) => SentryValue::String(scrubber.scrub_text(&s)),
        SentryValue::Array(items) => SentryValue::Array(
            items
                .into_iter()
                .map(|item| scrub_sentry_value(item, scrubber))
                .collect(),
        ),
        SentryValue::Object(map) => SentryValue::Object(
            map.into_iter()
                .map(|(k, v)| scrub_sentry_entry(k, v, scrubber))
                .collect(),
        ),
        other => other,
    }
}

fn scrub_sentry_map(
    map: SentryMap<String, SentryValue>,
    scrubber: &Scrubber,
) -> SentryMap<String, SentryValue> {
    map.into_iter()
        .map(|(k, v)| scrub_sentry_entry(k, v, scrubber))
        .collect()
}

fn scrub_sentry_url(mut url: Url, scrubber: &Scrubber, strict_projection: bool) -> Option<Url> {
    if url.cannot_be_a_base() {
        return None;
    }
    if !url.username().is_empty() && url.set_username("").is_err() {
        return None;
    }
    if url.password().is_some() && url.set_password(None).is_err() {
        return None;
    }

    let redact_host = matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
        || url.host_str().is_some_and(|h| scrubber.scrub_text(h) != h);
    if redact_host {
        url.set_host(Some("redacted.invalid")).ok()?;
    }

    if strict_projection {
        // Strip raw path segments, queries, and fragments under strict projection.
        url.set_path("/<redacted>");
        url.set_query(None);
        url.set_fragment(None);
    } else {
        let clean_path = scrubber.scrub_text(url.path());
        url.set_path(&clean_path);
        if let Some(query) = url.query().map(str::to_owned) {
            let clean_query = scrubber.scrub_query_string(&query);
            url.set_query(Some(&clean_query));
        }
        if let Some(frag) = url.fragment().map(str::to_owned) {
            let clean_frag = scrubber.scrub_text(&frag);
            url.set_fragment(Some(&clean_frag));
        }
    }

    Some(url)
}

/// Scrubs and projects a Sentry [`Breadcrumb`] before it enters the ring buffer.
#[must_use]
pub fn project_sentry_breadcrumb(
    mut crumb: Breadcrumb,
    projection: &AllowlistProjection,
    strict_projection: bool,
) -> Option<Breadcrumb> {
    let scrubber = projection.scrubber();
    if let Some(msg) = crumb.message.take() {
        crumb.message = Some(if strict_projection {
            projection.text_on_the_way_out(true, &msg)
        } else {
            scrubber.scrub_text(&msg)
        });
    }
    let old_data = std::mem::take(&mut crumb.data);
    if strict_projection {
        let mut projected = SentryMap::new();
        for (k, v) in old_data {
            if AllowlistProjection::is_allowed_field(&k)
                && let SentryValue::String(raw) = v
                && let Some(valid) = projection.validate_field(&k, &raw)
            {
                projected.insert(k, SentryValue::String(valid));
            }
        }
        crumb.data = projected;
    } else {
        crumb.data = scrub_sentry_map(old_data, scrubber);
    }
    Some(crumb)
}

fn sanitize_stacktrace(st: &mut Stacktrace, scrubber: &Scrubber) {
    for frame in &mut st.frames {
        // Always strip panic/local variables and source context lines before export.
        frame.vars.clear();
        frame.pre_context.clear();
        frame.post_context.clear();
        frame.context_line = None;
        if let Some(p) = frame.abs_path.take() {
            frame.abs_path = Some(scrubber.scrub_text(&p));
        }
        if let Some(f) = frame.filename.take() {
            frame.filename = Some(scrubber.scrub_text(&f));
        }
        if let Some(func) = frame.function.take() {
            frame.function = Some(scrubber.scrub_text(&func));
        }
    }
}

/// Exception types retained verbatim: only fixed tokens written by the Sentry SDK and its tracing
/// layer itself. Any other exception type is replaced with [`GENERIC_EXCEPTION`] under every profile.
const KNOWN_EXCEPTIONS: [&str; 7] = [
    "panic",
    GENERIC_EXCEPTION,
    "tracing::trace!",
    "tracing::debug!",
    "tracing::info!",
    "tracing::warn!",
    "tracing::error!",
];

/// Generic fallback type assigned to errors whose type name may carry arbitrary `Debug` output.
const GENERIC_EXCEPTION: &str = "Error";

/// Sentry's canonical default fingerprint sentinel (`skip_serializing_if` omits `"fingerprint"`
/// on the wire only when `event.fingerprint` equals this single-element slice).
const DEFAULT_FINGERPRINT: &[Cow<'static, str>] = &[Cow::Borrowed("{{ default }}")];

/// Mandatory `before_send` sanitizer running [`AllowlistProjection`] + [`Scrubber`] on every
/// outbound Sentry event before serialization/export.
///
/// Always strips `event.user`, `event.server_name`, `contexts.trace` (`SentryContext::Trace`),
/// cookies, raw request headers/bodies/query strings, exception and thread stack-frame local
/// variables (`frame.vars`), normalizes unknown exception types to `"Error"`, strips custom
/// `fingerprint` entries under strict compliance, sanitizes `transaction`, and replaces free-text
/// messages and exception values under strict compliance profiles (`Minimized` and `Strict`) or
/// [`crate::ScrubProfile::Strict`].
#[must_use]
pub fn project_sentry_event(
    mut event: Event<'static>,
    projection: &AllowlistProjection,
    strict_projection: bool,
) -> Option<Event<'static>> {
    let scrubber = projection.scrubber();
    event.user = None;
    // Hostnames are never permitted fields and are stripped under every profile.
    event.server_name = None;

    if let Some(tx) = event.transaction.take() {
        event.transaction = if strict_projection {
            validate_route_template(&tx)
        } else {
            Some(scrubber.scrub_text(&tx))
        };
    }

    if strict_projection {
        // Under strict compliance profiles, reset to Sentry's default sentinel so custom
        // grouping tokens are dropped and serde omits `"fingerprint"` on the wire completely.
        event.fingerprint = Cow::Borrowed(DEFAULT_FINGERPRINT);
    } else if !event.fingerprint.is_empty() {
        let cleaned: Vec<Cow<'static, str>> = event
            .fingerprint
            .iter()
            .map(|item| {
                let raw = item.as_ref();
                if raw == "{{ default }}" {
                    Cow::Borrowed("{{ default }}")
                } else {
                    Cow::Owned(scrubber.scrub_free_text(raw))
                }
            })
            .collect();
        event.fingerprint = Cow::Owned(cleaned);
    }

    if let Some(msg) = event.message.take() {
        event.message = Some(projection.text_on_the_way_out(strict_projection, &msg));
    }

    if let Some(logentry) = event.logentry.as_mut() {
        logentry.message = projection.text_on_the_way_out(strict_projection, &logentry.message);
        if strict_projection {
            logentry.params.clear();
        } else {
            logentry.params = std::mem::take(&mut logentry.params)
                .into_iter()
                .map(|param| scrub_sentry_value(param, scrubber))
                .collect();
        }
    }

    if let Some(req) = event.request.as_mut() {
        req.cookies = None;
        req.data = None;
        req.query_string = None;
        req.headers.clear();
        req.env.clear();
        if let Some(url) = req.url.take() {
            req.url = scrub_sentry_url(url, scrubber, strict_projection);
        }
    }

    for exc in &mut event.exception.values {
        // The Sentry SDK derives exception `ty` from the first token of `Debug` output, which
        // custom `Debug` implementations may populate with user data. Normalize under all profiles.
        if !KNOWN_EXCEPTIONS.contains(&exc.ty.as_str()) {
            GENERIC_EXCEPTION.clone_into(&mut exc.ty);
        }
        if let Some(v) = exc.value.take() {
            exc.value = Some(projection.text_on_the_way_out(strict_projection, &v));
        }
        if let Some(st) = exc.stacktrace.as_mut() {
            sanitize_stacktrace(st, scrubber);
        }
        if let Some(raw_st) = exc.raw_stacktrace.as_mut() {
            sanitize_stacktrace(raw_st, scrubber);
        }
    }

    for thread in &mut event.threads.values {
        if let Some(name) = thread.name.take() {
            thread.name = Some(scrubber.scrub_text(&name));
        }
        if let Some(st) = thread.stacktrace.as_mut() {
            sanitize_stacktrace(st, scrubber);
        }
        if let Some(raw_st) = thread.raw_stacktrace.as_mut() {
            sanitize_stacktrace(raw_st, scrubber);
        }
    }

    let old_tags = std::mem::take(&mut event.tags);
    for (k, v) in old_tags {
        if strict_projection {
            if let Some(valid) = projection.validate_field(&k, &v) {
                event.tags.insert(k, valid);
            }
        } else {
            event.tags.insert(k.clone(), scrubber.scrub_kv(&k, &v));
        }
    }

    let old_extra = std::mem::take(&mut event.extra);
    if strict_projection {
        let mut projected_extra = SentryMap::new();
        for (k, v) in old_extra {
            if AllowlistProjection::is_allowed_field(&k)
                && let SentryValue::String(raw) = v
                && let Some(valid) = projection.validate_field(&k, &raw)
            {
                projected_extra.insert(k, SentryValue::String(valid));
            }
        }
        event.extra = projected_extra;
    } else {
        event.extra = scrub_sentry_map(old_extra, scrubber);
    }

    let old_contexts = std::mem::take(&mut event.contexts);
    for (k, ctx) in old_contexts {
        // Unconditionally strip SDK-generated or caller-attached trace contexts across all
        // compliance profiles so ungrounded trace IDs never conflict with validated W3C
        // `tags.trace_id`.
        if k.eq_ignore_ascii_case("trace") || matches!(ctx, SentryContext::Trace(_)) {
            continue;
        }
        match ctx {
            SentryContext::Other(map) => {
                if strict_projection {
                    let mut clean = SentryMap::new();
                    for (mk, mv) in map {
                        if AllowlistProjection::is_allowed_field(&mk)
                            && let SentryValue::String(raw) = mv
                            && let Some(valid) = projection.validate_field(&mk, &raw)
                        {
                            clean.insert(mk, SentryValue::String(valid));
                        }
                    }
                    if !clean.is_empty() {
                        event.contexts.insert(k, SentryContext::Other(clean));
                    }
                } else {
                    event
                        .contexts
                        .insert(k, SentryContext::Other(scrub_sentry_map(map, scrubber)));
                }
            }
            // Strip OS/device/runtime contexts under strict projection if they might carry host identity.
            other if !strict_projection => {
                event.contexts.insert(k, other);
            }
            _ => {}
        }
    }

    let old_crumbs = std::mem::take(&mut event.breadcrumbs.values);
    if !strict_projection {
        event.breadcrumbs.values = old_crumbs
            .into_iter()
            .filter_map(|c| project_sentry_breadcrumb(c, projection, false))
            .collect();
    } else {
        event.breadcrumbs.values.clear();
    }

    Some(event)
}

/// Initializes a hardened Sentry client against an already perimeter-validated [`ValidatedDestination`]
/// with `send_default_pii = false`, `traces_sample_rate = 0.0`, an unconditional `traces_sampler`
/// returning `0.0` (suppressing Sentry transactions even when incoming `sentry-trace` headers carry
/// `parent_sampled = true`), AWS-LC transport, and mandatory [`project_sentry_event`] +
/// [`project_sentry_breadcrumb`] hooks.
pub fn init_sentry_client(
    config: &SentryConfig,
    validated: &ValidatedDestination,
    compliance: ComplianceProfile,
    projection: Arc<AllowlistProjection>,
) -> Result<sentry::ClientInitGuard, TelemetryError> {
    if validated.kind != DestinationKind::SentryIngest {
        return Err(TelemetryError::Perimeter(PerimeterError::InvalidEndpoint {
            kind: DestinationKind::SentryIngest.as_str(),
            reason: format!(
                "validated destination kind '{}' does not match sentry-ingest",
                validated.kind.as_str()
            ),
        }));
    }

    let dsn = parse_sentry_dsn(&config.dsn)?;
    let parsed_url = Url::parse(config.dsn.trim()).map_err(|_| {
        TelemetryError::Perimeter(PerimeterError::InvalidEndpoint {
            kind: DestinationKind::SentryIngest.as_str(),
            reason: "DSN URL could not be parsed".to_owned(),
        })
    })?;
    let dsn_scheme = parsed_url.scheme().to_ascii_lowercase();
    let dsn_host = parsed_url
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let dsn_port = parsed_url.port_or_known_default().unwrap_or(0);

    if dsn_scheme != validated.scheme || dsn_host != validated.host || dsn_port != validated.port {
        return Err(TelemetryError::Perimeter(PerimeterError::InvalidEndpoint {
            kind: DestinationKind::SentryIngest.as_str(),
            reason: "Sentry DSN does not match the perimeter-validated destination".to_owned(),
        }));
    }

    let transport =
        AwsLcSentryTransportFactory::new(config.connect_timeout, config.request_timeout)?;
    let strict_projection = compliance.requires_strict_projection();

    let before_send_proj = Arc::clone(&projection);
    let before_crumb_proj = projection;

    let mut options = sentry::ClientOptions::new()
        .transport(transport)
        .send_default_pii(false)
        .traces_sample_rate(0.0)
        .traces_sampler(|_| 0.0)
        .shutdown_timeout(config.shutdown_timeout)
        .before_send(move |event| project_sentry_event(event, &before_send_proj, strict_projection))
        .before_breadcrumb(move |crumb| {
            project_sentry_breadcrumb(crumb, &before_crumb_proj, strict_projection)
        });

    if let Some(env) = &config.environment {
        options = options.environment(env.clone());
    }
    if let Some(rel) = &config.release {
        options = options.release(rel.clone());
    }

    Ok(sentry::init((dsn, options)))
}

fn is_sdk_export_error(target: &str, name: &str) -> bool {
    (target == "opentelemetry_sdk" || target.starts_with("opentelemetry_sdk::"))
        && matches!(
            name,
            "BatchLogProcessor.ExportError"
                | "BatchSpanProcessor.ExportError"
                | "PeriodicReader.ExportError"
        )
}

/// Builds the modular Sentry `tracing` layers:
/// 1. `BreadcrumbLayer` (`INFO`/`WARN` only),
/// 2. `ErrorLayer` (`ERROR`, excluding internal OpenTelemetry export failures and
///    [`crate::event_names::PROCESS_PANICKED`], which Sentry captures via its panic handler).
///
/// Intentionally omits `SpanLayer` and `LogLayer` so OpenTelemetry owns traces and logs
/// without duplicate event capture.
pub fn build_sentry_tracing_layers<S>() -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    let breadcrumbs = BreadcrumbLayer::new().with_filter(filter_fn(|meta| {
        matches!(*meta.level(), Level::INFO | Level::WARN)
    }));
    let errors = ErrorLayer::new().with_filter(filter_fn(|meta| {
        *meta.level() == Level::ERROR
            && !is_sdk_export_error(meta.target(), meta.name())
            && meta.name() != PROCESS_PANICKED
    }));
    breadcrumbs.and_then(errors)
}

/// Status of a Sentry Crons monitor check-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronCheckInStatus {
    InProgress,
    Ok,
    Error,
}

impl From<CronCheckInStatus> for MonitorCheckInStatus {
    fn from(value: CronCheckInStatus) -> Self {
        match value {
            CronCheckInStatus::InProgress => Self::InProgress,
            CronCheckInStatus::Ok => Self::Ok,
            CronCheckInStatus::Error => Self::Error,
        }
    }
}

/// Bounded metadata for a Sentry Crons check-in envelope.
#[derive(Debug, Clone)]
pub struct CronCheckIn {
    /// Monitor slug (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub monitor_slug: String,
    /// Optional existing check-in UUID (to close an `InProgress` check-in).
    pub check_in_id: Option<Uuid>,
    /// Execution status.
    pub status: CronCheckInStatus,
    /// Optional duration in seconds.
    pub duration_secs: Option<f64>,
    /// Optional environment name.
    pub environment: Option<String>,
}

/// Validates and sends a Sentry Crons check-in envelope if a Sentry client is currently active.
///
/// Returns `Ok(None)` when Sentry is disabled/inactive (zero-cost offline no-op), or
/// `Ok(Some(check_in_id))` when queued to the active Sentry client.
pub fn send_cron_checkin(
    checkin: &CronCheckIn,
    scrubber: &Scrubber,
) -> Result<Option<Uuid>, TelemetryError> {
    let slug = checkin.monitor_slug.trim();
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
    {
        return Err(TelemetryError::Init(
            "invalid Sentry cron monitor_slug (expected [a-z0-9._-]{1,64})".to_owned(),
        ));
    }

    let hub = sentry::Hub::current();
    let Some(client) = hub.client() else {
        return Ok(None);
    };

    let check_in_id = checkin
        .check_in_id
        .unwrap_or_else(|| Uuid::from_bytes(uuid::Uuid::new_v4().into_bytes()));
    let monitor_checkin = MonitorCheckIn {
        check_in_id,
        monitor_slug: slug.to_owned(),
        status: checkin.status.into(),
        environment: checkin
            .environment
            .as_deref()
            .map(|env| scrubber.scrub_text(env)),
        duration: checkin.duration_secs.filter(|d| d.is_finite() && *d >= 0.0),
        monitor_config: None,
    };

    client.send_envelope(monitor_checkin.into());
    Ok(Some(check_in_id))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::scrub::ScrubProfile;

    use super::*;

    #[test]
    fn sentry_bridge_preserves_non_negative_token_counters_and_redacts_invalid_or_other_tokens() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
        let projection = AllowlistProjection::new(scrubber);
        let secret_canary = concat!("sk-", "test-secret-canary-1234567890");

        let mut extra = SentryMap::new();
        extra.insert("tokens_in".to_owned(), json!(12450_i64));
        extra.insert("tokens_out".to_owned(), json!(890_i64));
        extra.insert("tokens_cached".to_owned(), json!(4000_i64));
        extra.insert("input_tokens".to_owned(), json!(0_i64));
        extra.insert("token".to_owned(), json!(123_i64));
        extra.insert("access_token".to_owned(), json!(456_i64));
        extra.insert("api_token".to_owned(), json!("abc"));
        extra.insert("auth_token".to_owned(), json!(0_i64));
        extra.insert(
            "nested".to_owned(),
            json!({
                "tokens_in": 12450_i64,
                "tokens_out": -1_i64,
                "tokens_cached": 12.5_f64,
                "input_tokens": true,
                "output_tokens": [1, 2],
                "cache_read_tokens": { "n": 1 },
                "cache_creation_tokens": secret_canary
            }),
        );

        let mut ctx_map = SentryMap::new();
        ctx_map.insert("tokens_in".to_owned(), json!(12450_i64));
        ctx_map.insert("tokens_out".to_owned(), json!(secret_canary));

        let mut crumb_data = SentryMap::new();
        crumb_data.insert("tokens_cached".to_owned(), json!(4000_i64));
        crumb_data.insert("access_token".to_owned(), json!(456_i64));

        let mut event = Event {
            extra,
            ..Event::default()
        };
        event
            .tags
            .insert("tokens_in".to_owned(), "12450".to_owned());
        event
            .contexts
            .insert("eval".to_owned(), SentryContext::Other(ctx_map));
        event.breadcrumbs.values.push(Breadcrumb {
            data: crumb_data,
            ..Breadcrumb::default()
        });

        let sanitized = project_sentry_event(event.clone(), &projection, false).expect("event");
        assert_eq!(
            sanitized
                .extra
                .get("tokens_in")
                .and_then(SentryValue::as_u64),
            Some(12450)
        );
        assert_eq!(
            sanitized
                .extra
                .get("tokens_out")
                .and_then(SentryValue::as_u64),
            Some(890)
        );
        assert_eq!(
            sanitized
                .extra
                .get("tokens_cached")
                .and_then(SentryValue::as_u64),
            Some(4000)
        );
        assert_eq!(
            sanitized
                .extra
                .get("input_tokens")
                .and_then(SentryValue::as_u64),
            Some(0)
        );
        assert_eq!(sanitized.extra.get("token"), Some(&json!("[REDACTED]")));
        assert_eq!(
            sanitized.extra.get("access_token"),
            Some(&json!("[REDACTED]"))
        );
        assert_eq!(sanitized.extra.get("api_token"), Some(&json!("[REDACTED]")));
        assert_eq!(
            sanitized.extra.get("auth_token"),
            Some(&json!("[REDACTED]"))
        );

        let nested = sanitized.extra.get("nested").expect("nested");
        assert_eq!(nested["tokens_in"].as_u64(), Some(12450));
        assert_eq!(nested["tokens_out"], json!("[REDACTED]"));
        assert_eq!(nested["tokens_cached"], json!("[REDACTED]"));
        assert_eq!(nested["input_tokens"], json!("[REDACTED]"));
        assert_eq!(nested["output_tokens"], json!("[REDACTED]"));
        assert_eq!(nested["cache_read_tokens"], json!("[REDACTED]"));
        assert_eq!(nested["cache_creation_tokens"], json!("[REDACTED]"));

        assert_eq!(
            sanitized.tags.get("tokens_in").map(String::as_str),
            Some("[REDACTED]")
        );

        let Some(SentryContext::Other(eval_ctx)) = sanitized.contexts.get("eval") else {
            panic!("expected eval context");
        };
        assert_eq!(
            eval_ctx.get("tokens_in").and_then(SentryValue::as_u64),
            Some(12450)
        );
        assert_eq!(eval_ctx.get("tokens_out"), Some(&json!("[REDACTED]")));
        assert_eq!(
            sanitized.breadcrumbs.values[0]
                .data
                .get("tokens_cached")
                .and_then(SentryValue::as_u64),
            Some(4000)
        );
        assert_eq!(
            sanitized.breadcrumbs.values[0].data.get("access_token"),
            Some(&json!("[REDACTED]"))
        );

        for bad_val in [
            json!(secret_canary),
            json!("12450"),
            json!(-1_i64),
            json!(12.5_f64),
            json!(true),
            json!([12450]),
            json!({"count": 12450}),
        ] {
            let mut m = SentryMap::new();
            m.insert("tokens_in".to_owned(), bad_val);
            let cleaned = scrub_sentry_map(m, projection.scrubber());
            assert_eq!(cleaned.get("tokens_in"), Some(&json!("[REDACTED]")));
        }

        let extra_scrubber = Scrubber::with_extensions(
            ScrubProfile::SecretsDefault,
            vec!["tokens_in".to_owned()],
            Vec::new(),
        )
        .expect("scrubber");
        let mut m = SentryMap::new();
        m.insert("tokens_in".to_owned(), json!(123_i64));
        m.insert("tokens_out".to_owned(), json!(890_i64));
        let cleaned = scrub_sentry_map(m, &extra_scrubber);
        assert_eq!(cleaned.get("tokens_in"), Some(&json!("[REDACTED]")));
        assert_eq!(
            cleaned.get("tokens_out").and_then(SentryValue::as_u64),
            Some(890)
        );

        // Strict projection strips `tokens_in` and custom contexts/breadcrumbs completely.
        let strict_proj =
            AllowlistProjection::new(Scrubber::new(ScrubProfile::Strict).expect("strict scrubber"));
        let strict_event = project_sentry_event(event, &strict_proj, true).expect("strict event");
        assert!(strict_event.extra.is_empty());
        assert!(strict_event.contexts.is_empty());
        assert!(strict_event.breadcrumbs.values.is_empty());
    }

    #[test]
    fn project_sentry_event_strips_trace_context_across_all_profiles_and_preserves_valid_trace_id_tag()
     {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let default_proj = AllowlistProjection::new(
            Scrubber::new(ScrubProfile::SecretsDefault).expect("default scrubber"),
        );
        let strict_proj =
            AllowlistProjection::new(Scrubber::new(ScrubProfile::Strict).expect("strict scrubber"));

        let mut custom_trace_map = SentryMap::new();
        custom_trace_map.insert(
            "trace_id".to_owned(),
            SentryValue::String("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        );
        let mut eval_map = SentryMap::new();
        eval_map.insert("tokens_in".to_owned(), json!(128_u64));

        let mut event = Event::default();
        event
            .tags
            .insert("trace_id".to_owned(), trace_id.to_owned());
        event
            .contexts
            .insert("trace".to_owned(), SentryContext::Trace(Box::default()));
        event.contexts.insert(
            "custom_trace".to_owned(),
            SentryContext::Trace(Box::default()),
        );
        event
            .contexts
            .insert("TRACE".to_owned(), SentryContext::Other(custom_trace_map));
        event
            .contexts
            .insert("eval".to_owned(), SentryContext::Other(eval_map));
        event
            .contexts
            .insert("os".to_owned(), SentryContext::Os(Box::default()));

        // ComplianceProfile::None (`strict_projection = false`): trace contexts stripped, valid
        // W3C `tags.trace_id` and non-trace contexts preserved.
        let non_strict =
            project_sentry_event(event.clone(), &default_proj, false).expect("non-strict event");
        assert_eq!(
            non_strict.tags.get("trace_id").map(String::as_str),
            Some(trace_id)
        );
        assert!(!non_strict.contexts.contains_key("trace"));
        assert!(!non_strict.contexts.contains_key("custom_trace"));
        assert!(!non_strict.contexts.contains_key("TRACE"));
        assert!(
            !non_strict
                .contexts
                .values()
                .any(|ctx| matches!(ctx, SentryContext::Trace(_)))
        );
        assert!(non_strict.contexts.contains_key("eval"));
        assert!(non_strict.contexts.contains_key("os"));

        // Minimized / Strict (`strict_projection = true`): trace contexts and non-allowlisted
        // contexts stripped, valid W3C `tags.trace_id` preserved.
        let strict = project_sentry_event(event, &strict_proj, true).expect("strict event");
        assert_eq!(
            strict.tags.get("trace_id").map(String::as_str),
            Some(trace_id)
        );
        assert!(!strict.contexts.contains_key("trace"));
        assert!(!strict.contexts.contains_key("custom_trace"));
        assert!(!strict.contexts.contains_key("TRACE"));
        assert!(
            !strict
                .contexts
                .values()
                .any(|ctx| matches!(ctx, SentryContext::Trace(_)))
        );
        assert!(!strict.contexts.contains_key("os"));
    }
}
