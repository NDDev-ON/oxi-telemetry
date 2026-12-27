use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::extract::MatchedPath;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response};
use tower::{Layer, Service};
use tracing::Instrument;
use tracing::field::Empty;
use uuid::Uuid;

use crate::compliance::ComplianceProfile;
use crate::event_names::{REQUEST_COMPLETED, REQUEST_FAILED, REQUEST_UNAVAILABLE};
use crate::identity::ServiceIdentity;
use crate::metrics::ServiceMetrics;
use crate::projection::{
    DeploymentSlot, ErrorCategory, LatencyBucket, ProjectedMethod, StatusClass,
    validate_route_template, validate_service_alias, validate_trace_id,
};
use crate::repeat_guard::{Failure, Place, RepeatGuard};

/// Canonical W3C `traceparent` header name.
pub const TRACEPARENT_HEADER: HeaderName = HeaderName::from_static("traceparent");
/// Canonical `x-request-id` header name.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Health and readiness probe routes kept silent on `GET` and `HEAD` requests.
///
/// Probe requests still receive `x-request-id` and `traceparent` headers and
/// [`TraceContextHeaders`] extensions, without emitting spans or log lines.
pub const PROBE_ROUTES: [&str; 2] = ["/healthz", "/readyz"];

/// Fallback route template when no Axum route matched the request.
const UNMATCHED_ROUTE: &str = "/<unmatched>";
/// Standard OpenTelemetry fallback value for unknown HTTP methods or error types.
const OTHER: &str = "_OTHER";

/// Parsed, credential-free W3C `traceparent` components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContextHeaders {
    /// 32-character lowercase hex W3C trace ID.
    pub trace_id: String,
    /// 16-character lowercase hex span ID.
    pub span_id: String,
    /// Validated or generated `x-request-id`.
    pub request_id: String,
}

impl TraceContextHeaders {
    /// Formats a valid W3C `traceparent` header value (`00-<trace_id>-<span_id>-01`).
    #[must_use]
    pub fn to_traceparent(&self) -> String {
        self.traceparent_with_sampling(true)
    }

    fn traceparent_with_sampling(&self, sampled: bool) -> String {
        format!(
            "00-{}-{}-0{}",
            self.trace_id,
            self.span_id,
            u8::from(sampled)
        )
    }
}

struct TraceParent {
    trace_id: String,
    span_id: String,
    sampled: bool,
}

fn request_context(_span: &tracing::Span, parent: Option<TraceParent>) -> TraceParent {
    #[cfg(feature = "otlp")]
    if let Some(active) = otel_request_context(_span, parent.as_ref()) {
        return active;
    }

    TraceParent {
        sampled: parent.as_ref().is_none_or(|p| p.sampled),
        trace_id: parent.map_or_else(generate_trace_id, |p| p.trace_id),
        span_id: generate_span_id(),
    }
}

/// Parses a W3C `traceparent` header (`version-traceid-parentid-flags`), returning the validated
/// 32-char lowercase hex `trace_id` or `None` if malformed.
#[must_use]
pub fn parse_traceparent_trace_id(header_value: &str) -> Option<String> {
    parse_traceparent(header_value).map(|parent| parent.trace_id)
}

fn parse_traceparent(header_value: &str) -> Option<TraceParent> {
    let mut parts = header_value.trim().split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some()
        || version.len() != 2
        || !version.bytes().all(|b| b.is_ascii_hexdigit())
        || version.eq_ignore_ascii_case("ff")
        || trace_id.len() != 32
        || parent_id.len() != 16
        || !parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        || parent_id.bytes().all(|b| b == b'0')
        || flags.len() != 2
        || !flags.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(TraceParent {
        trace_id: validate_trace_id(trace_id)?,
        span_id: parent_id.to_ascii_lowercase(),
        sampled: u8::from_str_radix(flags, 16).ok()? & 1 != 0,
    })
}

#[cfg(feature = "otlp")]
fn otel_request_context(span: &tracing::Span, parent: Option<&TraceParent>) -> Option<TraceParent> {
    use opentelemetry::trace::{
        SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
    };
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;

    // Set remote parent before reading active context, never importing baggage or tracestate.
    if let Some(parent) = parent {
        let remote = SpanContext::new(
            TraceId::from_hex(&parent.trace_id).ok()?,
            SpanId::from_hex(&parent.span_id).ok()?,
            TraceFlags::default().with_sampled(parent.sampled),
            true,
            TraceState::default(),
        );
        let _ = span.set_parent(opentelemetry::Context::new().with_remote_span_context(remote));
    }
    let cx = span.context();
    let active = cx.span();
    let sc = active.span_context();
    (sc.is_valid() && !sc.is_remote()).then(|| TraceParent {
        trace_id: sc.trace_id().to_string(),
        span_id: sc.span_id().to_string(),
        sampled: sc.is_sampled(),
    })
}

/// Validates an incoming `x-request-id` header value (bounded safe ASCII token up to 64 chars).
#[must_use]
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn generate_trace_id() -> String {
    format!("{:032x}", Uuid::new_v4().as_u128())
}

fn generate_span_id() -> String {
    let bytes = Uuid::new_v4().into_bytes();
    let val = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let non_zero = if val == 0 { 1 } else { val };
    format!("{non_zero:016x}")
}

/// Extracts normalized route template from Axum's [`MatchedPath`] (never raw `$uri`).
#[must_use]
pub fn extract_route_template<B>(req: &Request<B>) -> String {
    req.extensions()
        .get::<MatchedPath>()
        .and_then(|matched| validate_route_template(matched.as_str()))
        .unwrap_or_else(|| UNMATCHED_ROUTE.to_owned())
}

/// Program metadata known when constructed via [`crate::TelemetryGuard::http_layer`].
#[derive(Debug)]
struct KnownService {
    build: Option<Box<str>>,
    slot: Option<&'static str>,
    release_digest: Option<Box<str>>,
    /// Whether OpenTelemetry semantic attributes are emitted alongside allowlisted fields
    /// (active under [`ComplianceProfile::None`] only).
    standard_names: bool,
    metrics: ServiceMetrics,
}

/// Thin Axum/Tower HTTP telemetry layer emitting W3C `traceparent`/`X-Request-ID`,
/// normalized [`MatchedPath`] route templates (never raw `$uri`), latency buckets,
/// status classes, request-scoped Sentry hubs (when `sentry` feature is enabled),
/// and zero credentials in trace propagation.
///
/// - Responses with status 500+ mark the span status as error. The first failure in a run emits
///   `ERROR` and subsequent failures within [`crate::REPEAT_QUIET`] emit `WARN` with `repeated`.
///   Outages (502, 503, 504) share one service-wide run; other 5xx errors track per route/status.
/// - Responses with status 400+ populate `error_category` from an explicit [`ErrorCategory`]
///   response extension or [`ErrorCategory::from_http_status`].
/// - Requests without a valid `x-request-id` reuse their `trace_id`.
/// - `GET` and `HEAD` requests to [`PROBE_ROUTES`] receive headers/extensions without emitting
///   spans or log lines.
///
/// A layer created via [`crate::TelemetryGuard::http_layer`] also attaches build, slot, and
/// release digest, and under [`ComplianceProfile::None`] emits OpenTelemetry HTTP semantic
/// attributes and records [`crate::metrics::HTTP_SERVER_REQUEST_DURATION`].
#[derive(Debug, Clone)]
pub struct TelemetryHttpLayer {
    service_alias: Arc<str>,
    known: Option<Arc<KnownService>>,
    repeats: Arc<RepeatGuard>,
}

impl TelemetryHttpLayer {
    /// Creates a new HTTP telemetry layer with a validated bounded `service_alias`.
    #[must_use]
    pub fn new(service_alias: &str) -> Self {
        let safe_alias =
            validate_service_alias(service_alias).unwrap_or_else(|| "unknown-service".to_owned());
        Self {
            service_alias: Arc::from(safe_alias),
            known: None,
            repeats: Arc::default(),
        }
    }

    /// Creates an HTTP layer bound to the resolved identity, compliance profile, and metrics.
    pub(crate) fn of_program(
        identity: &ServiceIdentity,
        compliance: ComplianceProfile,
        metrics: ServiceMetrics,
    ) -> Self {
        Self {
            service_alias: Arc::from(identity.service.as_str()),
            known: Some(Arc::new(KnownService {
                build: identity.known_build().map(Box::from),
                slot: identity.slot.map(DeploymentSlot::as_str),
                release_digest: identity.release_digest.as_deref().map(Box::from),
                standard_names: !compliance.requires_strict_projection(),
                metrics,
            })),
            repeats: Arc::default(),
        }
    }
}

impl<S> Layer<S> for TelemetryHttpLayer {
    type Service = TelemetryHttpService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TelemetryHttpService {
            inner,
            layer: self.clone(),
        }
    }
}

/// Tower service produced by [`TelemetryHttpLayer`].
#[derive(Debug, Clone)]
pub struct TelemetryHttpService<S> {
    inner: S,
    layer: TelemetryHttpLayer,
}

/// Structured fields for a single request lifecycle log line.
struct RequestLine<'a> {
    service_alias: &'a str,
    route_template: &'a str,
    method: &'static str,
    status_class: &'static str,
    latency_bucket: &'static str,
    error_category: Option<&'static str>,
    build: Option<&'a str>,
    slot: Option<&'static str>,
    release_digest: Option<&'a str>,
    trace_id: &'a str,
    standard_method: Option<&'static str>,
    standard_route: Option<&'a str>,
    standard_status: Option<u16>,
    error_type: Option<&'a str>,
    repeated: Option<u64>,
}

macro_rules! write_line {
    ($level:expr, $name:expr, $text:literal, $line:expr) => {
        tracing::event!(
            name: $name,
            $level,
            service_alias = $line.service_alias,
            route_template = $line.route_template,
            method = $line.method,
            status_class = $line.status_class,
            latency_bucket = $line.latency_bucket,
            error_category = $line.error_category,
            build = $line.build,
            slot = $line.slot,
            release_digest = $line.release_digest,
            trace_id = $line.trace_id,
            http.request.method = $line.standard_method,
            http.route = $line.standard_route,
            http.response.status_code = $line.standard_status,
            error.type = $line.error_type,
            repeated = $line.repeated,
            $text
        )
    };
}

impl RequestLine<'_> {
    fn completed(&self) {
        write_line!(
            tracing::Level::INFO,
            REQUEST_COMPLETED,
            "http request completed",
            self
        );
    }

    fn failed(&mut self, failure: Failure, repeats: &RepeatGuard) {
        let outage = failure == Failure::Outage;
        let place = repeats.place(failure, Instant::now());
        if let Place::Repeats(number) = place {
            self.repeated = Some(number);
        }
        match (outage, place == Place::Opens) {
            (false, true) => {
                write_line!(
                    tracing::Level::ERROR,
                    REQUEST_FAILED,
                    "http request failed",
                    self
                );
            }
            (false, false) => {
                write_line!(
                    tracing::Level::WARN,
                    REQUEST_FAILED,
                    "http request failed",
                    self
                );
            }
            (true, true) => write_line!(
                tracing::Level::ERROR,
                REQUEST_UNAVAILABLE,
                "http request unavailable",
                self
            ),
            (true, false) => write_line!(
                tracing::Level::WARN,
                REQUEST_UNAVAILABLE,
                "http request unavailable",
                self
            ),
        }
    }
}

fn standard_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::CONNECT => "CONNECT",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::PATCH => "PATCH",
        _ => OTHER,
    }
}

fn is_probe(method: &Method, route_template: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD) && PROBE_ROUTES.contains(&route_template)
}

fn put_ids<B>(response: &mut Response<B>, ids: &TraceContextHeaders, sampled: bool) {
    if let Ok(val) = HeaderValue::from_str(&ids.request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, val);
    }
    if let Ok(val) = HeaderValue::from_str(&ids.traceparent_with_sampling(sampled)) {
        response.headers_mut().insert(TRACEPARENT_HEADER, val);
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for TelemetryHttpService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let started = Instant::now();
        let layer = self.layer.clone();
        let route_template = extract_route_template(&req);
        let method = ProjectedMethod::parse(req.method().as_str())
            .unwrap_or(ProjectedMethod::Other)
            .as_str();

        // Parse only safe traceparent / x-request-id; never inspect or propagate credentials/cookies/baggage.
        let mut parents = req.headers().get_all(&TRACEPARENT_HEADER).iter();
        let parent = parents
            .next()
            .filter(|_| parents.next().is_none())
            .and_then(|v| v.to_str().ok())
            .and_then(parse_traceparent);

        let sent_request_id = req
            .headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(sanitize_request_id);

        if is_probe(req.method(), &route_template) {
            let trace_id = parent.map_or_else(generate_trace_id, |p| p.trace_id);
            let ids = TraceContextHeaders {
                request_id: sent_request_id.unwrap_or_else(|| trace_id.clone()),
                trace_id,
                span_id: generate_span_id(),
            };
            req.extensions_mut().insert(ids.clone());
            let fut = self.inner.call(req);
            return Box::pin(async move {
                let mut response = fut.await?;
                put_ids(&mut response, &ids, false);
                Ok(response)
            });
        }

        let known = layer.known.as_deref();
        let standard = known.is_some_and(|k| k.standard_names);
        let standard_method = standard.then(|| standard_method(req.method()));
        let span = tracing::info_span!(
            parent: None,
            "http.request",
            service_alias = layer.service_alias.as_ref(),
            route_template = route_template.as_str(),
            method = method,
            trace_id = Empty,
            status_class = Empty,
            latency_bucket = Empty,
            error_category = Empty,
            build = known.and_then(|k| k.build.as_deref()),
            slot = known.and_then(|k| k.slot),
            release_digest = known.and_then(|k| k.release_digest.as_deref()),
            http.request.method = standard_method,
            http.route = Empty,
            http.response.status_code = Empty,
            error.type = Empty,
            otel.status_code = Empty,
        );

        let TraceParent {
            trace_id,
            span_id,
            sampled,
        } = request_context(&span, parent);
        span.record("trace_id", trace_id.as_str());
        let ctx_headers = TraceContextHeaders {
            request_id: sent_request_id.unwrap_or_else(|| trace_id.clone()),
            trace_id,
            span_id,
        };
        req.extensions_mut().insert(ctx_headers.clone());

        #[cfg(feature = "sentry")]
        let (sentry_route_template, sentry_trace_id) =
            (route_template.clone(), ctx_headers.trace_id.clone());

        let fut = span.in_scope(|| self.inner.call(req));
        let span_for_record = span.clone();

        let traced_future = async move {
            let result = fut.await;
            let latency_bucket = LatencyBucket::from_duration(started.elapsed()).as_str();
            let known = layer.known.as_deref();
            let standard_route =
                (standard && route_template != UNMATCHED_ROUTE).then_some(route_template.as_str());
            let (status, kind) = match &result {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let said = response.extensions().get::<ErrorCategory>().copied();
                    (
                        Some(status),
                        said.or(ErrorCategory::from_http_status(status)),
                    )
                }
                Err(_) => (None, Some(ErrorCategory::Internal)),
            };
            let status_class = status.map_or(StatusClass::Error, StatusClass::from_http_status);
            let failure = match status {
                Some(status) => Failure::of_status(&route_template, status),
                None => Some(Failure::without_answer(&route_template)),
            };
            let error_type = (standard && failure.is_some())
                .then(|| status.map_or_else(|| OTHER.to_owned(), |status| status.to_string()));

            if let Some(known) = known {
                known.metrics.http_request(
                    standard_method,
                    standard_route,
                    status.filter(|_| standard),
                    error_type.as_deref(),
                    started.elapsed(),
                );
            }

            span_for_record.record("status_class", status_class.as_str());
            span_for_record.record("latency_bucket", latency_bucket);
            if let Some(kind) = kind {
                span_for_record.record("error_category", kind.as_str());
            }
            if let Some(route) = standard_route {
                span_for_record.record("http.route", route);
            }
            if let Some(status) = status.filter(|_| standard) {
                span_for_record.record("http.response.status_code", status);
            }
            if let Some(error_type) = error_type.as_deref() {
                span_for_record.record("error.type", error_type);
            }

            let mut line = RequestLine {
                service_alias: layer.service_alias.as_ref(),
                route_template: route_template.as_str(),
                method,
                status_class: status_class.as_str(),
                latency_bucket,
                error_category: kind.map(ErrorCategory::as_str),
                build: known.and_then(|k| k.build.as_deref()),
                slot: known.and_then(|k| k.slot),
                release_digest: known.and_then(|k| k.release_digest.as_deref()),
                trace_id: ctx_headers.trace_id.as_str(),
                standard_method,
                standard_route,
                standard_status: status.filter(|_| standard),
                error_type: error_type.as_deref(),
                repeated: None,
            };
            match failure {
                None => line.completed(),
                Some(failure) => {
                    span_for_record.record("otel.status_code", "error");
                    #[cfg(feature = "sentry")]
                    sentry::configure_scope(|scope| {
                        scope.set_tag("status_class", line.status_class);
                        if let Some(kind) = line.error_category {
                            scope.set_tag("error_category", kind);
                        }
                    });
                    line.failed(failure, &layer.repeats);
                }
            }

            result.map(|mut response| {
                put_ids(&mut response, &ctx_headers, sampled);
                response
            })
        }
        .instrument(span);

        #[cfg(feature = "sentry")]
        {
            use sentry::SentryFutureExt as _;
            let hub = Arc::new(sentry::Hub::new_from_top(sentry::Hub::main()));
            hub.configure_scope(|scope| {
                scope.set_tag("service_alias", self.layer.service_alias.as_ref());
                scope.set_tag("route_template", sentry_route_template.as_str());
                scope.set_tag("method", method);
                scope.set_tag("trace_id", sentry_trace_id.as_str());
            });
            Box::pin(traced_future.bind_hub(hub))
        }

        #[cfg(not(feature = "sentry"))]
        {
            Box::pin(traced_future)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn without_an_otel_layer_only_a_single_valid_parent_is_continued() {
        let _subscriber = tracing::subscriber::set_default(tracing_subscriber::registry());
        let service = TelemetryHttpLayer::new("orders").layer(tower::service_fn(
            |req: Request<()>| async move {
                let ids = req
                    .extensions()
                    .get::<TraceContextHeaders>()
                    .expect("request IDs");
                Ok::<_, std::convert::Infallible>(Response::new(ids.clone()))
            },
        ));
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent = "00f067aa0ba902b7";
        let valid = format!("00-{trace_id}-{parent}-00");
        for (headers, continued) in [
            (vec![valid.clone()], true),
            (vec![], false),
            (vec![valid.clone(), valid.clone()], false),
            (vec![format!("00-{trace_id}-0000000000000000-01")], false),
            (vec![format!("ff-{trace_id}-{parent}-01")], false),
        ] {
            let mut request = Request::builder();
            for header in headers {
                request = request.header(TRACEPARENT_HEADER, header);
            }
            let response = service
                .clone()
                .oneshot(request.body(()).expect("request"))
                .await
                .expect("response");
            let ids = response.body();
            let value = response.headers()[TRACEPARENT_HEADER]
                .to_str()
                .expect("traceparent");
            assert_eq!(
                parse_traceparent_trace_id(value).as_ref(),
                Some(&ids.trace_id)
            );
            assert_eq!(ids.trace_id == trace_id, continued);
            assert_ne!(ids.span_id, parent);
            assert_eq!(value, ids.traceparent_with_sampling(!continued));
        }
    }
}
