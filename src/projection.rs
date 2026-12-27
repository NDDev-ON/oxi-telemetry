#[cfg(feature = "otlp")]
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::scrub::Scrubber;

/// Approved bounded field names permitted through [`AllowlistProjection`].
pub const ALLOWED_EVENT_FIELDS: [&str; 10] = [
    "service_alias",
    "build",
    "route_template",
    "method",
    "status_class",
    "latency_bucket",
    "error_category",
    "slot",
    "release_digest",
    "trace_id",
];

/// Closed HTTP/RPC/job method domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProjectedMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Grpc,
    Job,
    Other,
}

impl ProjectedMethod {
    /// Parses a method string into the closed domain (returns `None` on invalid/unrecognized inputs).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "HEAD" => Some(Self::Head),
            "OPTIONS" => Some(Self::Options),
            "GRPC" => Some(Self::Grpc),
            "JOB" => Some(Self::Job),
            "OTHER" => Some(Self::Other),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Grpc => "GRPC",
            Self::Job => "JOB",
            Self::Other => "OTHER",
        }
    }
}

/// Closed response/outcome status class domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusClass {
    #[serde(rename = "1xx")]
    Info1xx,
    #[serde(rename = "2xx")]
    Success2xx,
    #[serde(rename = "3xx")]
    Redirect3xx,
    #[serde(rename = "4xx")]
    ClientError4xx,
    #[serde(rename = "5xx")]
    ServerError5xx,
    Ok,
    Error,
    Timeout,
    Cancelled,
}

impl StatusClass {
    /// Classifies an HTTP status code into a bounded status class.
    #[must_use]
    pub const fn from_http_status(code: u16) -> Self {
        match code {
            100..=199 => Self::Info1xx,
            200..=299 => Self::Success2xx,
            300..=399 => Self::Redirect3xx,
            400..=499 => Self::ClientError4xx,
            500..=599 => Self::ServerError5xx,
            _ => Self::Error,
        }
    }

    /// Parses a status class string into the closed domain.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1xx" => Some(Self::Info1xx),
            "2xx" => Some(Self::Success2xx),
            "3xx" => Some(Self::Redirect3xx),
            "4xx" => Some(Self::ClientError4xx),
            "5xx" => Some(Self::ServerError5xx),
            "ok" => Some(Self::Ok),
            "error" => Some(Self::Error),
            "timeout" => Some(Self::Timeout),
            "cancelled" | "canceled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info1xx => "1xx",
            Self::Success2xx => "2xx",
            Self::Redirect3xx => "3xx",
            Self::ClientError4xx => "4xx",
            Self::ServerError5xx => "5xx",
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Closed latency bucket domain avoiding high-cardinality timing leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyBucket {
    Lt10ms,
    Ms10To50,
    Ms50To250,
    Ms250To1000,
    S1To5,
    Gt5s,
}

impl LatencyBucket {
    /// Classifies a measured duration into a bounded bucket.
    #[must_use]
    pub const fn from_duration(duration: Duration) -> Self {
        let ms = duration.as_millis();
        if ms < 10 {
            Self::Lt10ms
        } else if ms < 50 {
            Self::Ms10To50
        } else if ms < 250 {
            Self::Ms50To250
        } else if ms < 1_000 {
            Self::Ms250To1000
        } else if ms < 5_000 {
            Self::S1To5
        } else {
            Self::Gt5s
        }
    }

    /// Parses a latency bucket token into the closed domain.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lt_10ms" => Some(Self::Lt10ms),
            "10_50ms" | "ms10_to50" => Some(Self::Ms10To50),
            "50_250ms" | "ms50_to250" => Some(Self::Ms50To250),
            "250_1000ms" | "ms250_to1000" => Some(Self::Ms250To1000),
            "1_5s" | "s1_to5" => Some(Self::S1To5),
            "gt_5s" => Some(Self::Gt5s),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lt10ms => "lt_10ms",
            Self::Ms10To50 => "10_50ms",
            Self::Ms50To250 => "50_250ms",
            Self::Ms250To1000 => "250_1000ms",
            Self::S1To5 => "1_5s",
            Self::Gt5s => "gt_5s",
        }
    }
}

/// Closed deployment slot domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentSlot {
    Blue,
    Green,
    Canary,
    Primary,
    Worker,
    Local,
}

impl DeploymentSlot {
    /// Parses a deployment slot into the closed domain.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blue" => Some(Self::Blue),
            "green" => Some(Self::Green),
            "canary" => Some(Self::Canary),
            "primary" => Some(Self::Primary),
            "worker" => Some(Self::Worker),
            "local" => Some(Self::Local),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
            Self::Canary => "canary",
            Self::Primary => "primary",
            Self::Worker => "worker",
            Self::Local => "local",
        }
    }
}

/// Closed error category domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Validation,
    Auth,
    Forbidden,
    NotFound,
    Conflict,
    RateLimited,
    Upstream,
    Database,
    Timeout,
    Internal,
    Config,
    Perimeter,
    Unknown,
}

impl ErrorCategory {
    /// The kind of error an HTTP status stands for, or `None` below 400.
    ///
    /// A status code alone cannot distinguish all causes: 503 can be the database or another
    /// service, so it maps to `Unknown` here. A handler that knows the cause can insert its
    /// [`ErrorCategory`] into response extensions, and `TelemetryHttpLayer` (feature `axum`)
    /// prefers that value.
    #[must_use]
    pub const fn from_http_status(code: u16) -> Option<Self> {
        match code {
            400 | 422 => Some(Self::Validation),
            401 => Some(Self::Auth),
            403 => Some(Self::Forbidden),
            404 => Some(Self::NotFound),
            409 => Some(Self::Conflict),
            429 => Some(Self::RateLimited),
            408 | 504 => Some(Self::Timeout),
            502 => Some(Self::Upstream),
            503 => Some(Self::Unknown),
            500..=599 => Some(Self::Internal),
            400..=499 => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Parses an error category token into the closed domain.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "validation" => Some(Self::Validation),
            "auth" => Some(Self::Auth),
            "forbidden" => Some(Self::Forbidden),
            "not_found" => Some(Self::NotFound),
            "conflict" => Some(Self::Conflict),
            "rate_limited" => Some(Self::RateLimited),
            "upstream" => Some(Self::Upstream),
            "database" => Some(Self::Database),
            "timeout" => Some(Self::Timeout),
            "internal" => Some(Self::Internal),
            "config" => Some(Self::Config),
            "perimeter" => Some(Self::Perimeter),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Auth => "auth",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::RateLimited => "rate_limited",
            Self::Upstream => "upstream",
            Self::Database => "database",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
            Self::Config => "config",
            Self::Perimeter => "perimeter",
            Self::Unknown => "unknown",
        }
    }
}

/// Reconstructed bounded technical event containing ONLY approved fields and validated value domains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<ProjectedMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_class: Option<StatusClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_bucket: Option<LatencyBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_category: Option<ErrorCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<DeploymentSlot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Number of unapproved raw fields stripped during projection.
    pub dropped_fields: usize,
    /// Number of approved fields rejected because their value violated domain or scrub checks.
    pub rejected_values: usize,
}

impl ProjectedEvent {
    /// Emits a deterministic flat map of approved technical fields (omitting internal counters).
    #[must_use]
    pub fn to_field_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        if let Some(v) = &self.service_alias {
            map.insert("service_alias".to_owned(), v.clone());
        }
        if let Some(v) = &self.build {
            map.insert("build".to_owned(), v.clone());
        }
        if let Some(v) = &self.route_template {
            map.insert("route_template".to_owned(), v.clone());
        }
        if let Some(v) = self.method {
            map.insert("method".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.status_class {
            map.insert("status_class".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.latency_bucket {
            map.insert("latency_bucket".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.error_category {
            map.insert("error_category".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.slot {
            map.insert("slot".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = &self.release_digest {
            map.insert("release_digest".to_owned(), v.clone());
        }
        if let Some(v) = &self.trace_id {
            map.insert("trace_id".to_owned(), v.clone());
        }
        map
    }

    /// Converts the projected fields into a flat JSON object containing zero unapproved keys.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        for (k, v) in self.to_field_map() {
            obj.insert(k, Value::String(v));
        }
        Value::Object(obj)
    }
}

/// Validates and reconstructs bounded technical events solely from approved field names and value domains.
#[derive(Debug, Clone)]
pub struct AllowlistProjection {
    scrubber: Scrubber,
}

impl AllowlistProjection {
    /// Creates a new allowlist projection backed by the active [`Scrubber`].
    #[must_use]
    pub const fn new(scrubber: Scrubber) -> Self {
        Self { scrubber }
    }

    /// Returns a reference to the underlying [`Scrubber`].
    #[must_use]
    pub const fn scrubber(&self) -> &Scrubber {
        &self.scrubber
    }

    /// Sanitizes an outbound span name.
    ///
    /// A compile-time span name arrives borrowed and passes [`Scrubber::scrub_free_text`] (which
    /// replaces it under `ScrubProfile::Strict`). A span name constructed at run time (`otel.name`
    /// or formatted string) arrives owned and is always replaced under strict compliance profiles
    /// (`Minimized` and `Strict`), even when the scrub profile is `SecretsDefault`.
    #[cfg(feature = "otlp")]
    pub(crate) fn span_name(
        &self,
        name: Cow<'static, str>,
        strict_projection: bool,
    ) -> Cow<'static, str> {
        if strict_projection && matches!(name, Cow::Owned(_)) {
            Cow::Borrowed(crate::scrub::REPLACED_TEXT)
        } else {
            Cow::Owned(self.scrubber.scrub_free_text(&name))
        }
    }

    /// Sanitizes outbound free text (log messages, span events, error descriptions, or Sentry text).
    ///
    /// Under strict compliance profiles (`Minimized`, `Strict`), free text is replaced regardless
    /// of scrub profile because `Minimized` shares `SecretsDefault` with `None`.
    #[cfg(any(feature = "otlp", feature = "sentry"))]
    pub(crate) fn text_on_the_way_out(&self, strict_projection: bool, text: &str) -> String {
        if strict_projection {
            crate::scrub::REPLACED_TEXT.to_owned()
        } else {
            self.scrubber.scrub_free_text(text)
        }
    }

    /// Returns `true` if `field` is one of the 10 approved technical projection fields.
    #[must_use]
    pub fn is_allowed_field(field: &str) -> bool {
        ALLOWED_EVENT_FIELDS.contains(&field)
    }

    /// Validates a single `(field, raw_value)` pair against both the field allowlist and its value domain.
    ///
    /// Returns `Some(validated_value)` only when the key is approved, the value conforms to the
    /// field's domain, AND scrubbing does not detect hidden secrets/PII inside it.
    #[must_use]
    pub fn validate_field(&self, field: &str, raw_value: &str) -> Option<String> {
        let trimmed = raw_value.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Reject if scrubbing mutates the value (hidden PII/secret smuggled into an approved key).
        if field != "trace_id" && self.scrubber.scrub_text(trimmed) != trimmed {
            return None;
        }
        match field {
            "service_alias" => validate_service_alias(trimmed),
            "build" => validate_build(trimmed),
            "route_template" => validate_route_template(trimmed),
            "method" => ProjectedMethod::parse(trimmed).map(|m| m.as_str().to_owned()),
            "status_class" => StatusClass::parse(trimmed).map(|s| s.as_str().to_owned()),
            "latency_bucket" => LatencyBucket::parse(trimmed).map(|l| l.as_str().to_owned()),
            "error_category" => ErrorCategory::parse(trimmed).map(|e| e.as_str().to_owned()),
            "slot" => DeploymentSlot::parse(trimmed).map(|s| s.as_str().to_owned()),
            "release_digest" => validate_release_digest(trimmed),
            "trace_id" => validate_trace_id(trimmed),
            _ => None,
        }
    }

    /// Reconstructs a [`ProjectedEvent`] from an arbitrary untrusted key-value map.
    ///
    /// Strips all unapproved keys (raw paths, queries, cookies, IPs, user IDs, headers,
    /// arbitrary nested objects/arrays, breadcrumbs, panic locals, SQL params) and drops
    /// any approved key whose value violates its strict value domain.
    #[must_use]
    pub fn project_map(&self, raw: &BTreeMap<String, Value>) -> ProjectedEvent {
        let mut out = ProjectedEvent::default();

        for (key, value) in raw {
            if !Self::is_allowed_field(key) {
                out.dropped_fields += 1;
                continue;
            }
            // Only scalar string values are permitted; nested objects/arrays/numbers/bools are rejected.
            let Some(raw_str) = value.as_str() else {
                out.rejected_values += 1;
                continue;
            };
            let Some(valid) = self.validate_field(key, raw_str) else {
                out.rejected_values += 1;
                continue;
            };
            match key.as_str() {
                "service_alias" => out.service_alias = Some(valid),
                "build" => out.build = Some(valid),
                "route_template" => out.route_template = Some(valid),
                "method" => out.method = ProjectedMethod::parse(&valid),
                "status_class" => out.status_class = StatusClass::parse(&valid),
                "latency_bucket" => out.latency_bucket = LatencyBucket::parse(&valid),
                "error_category" => out.error_category = ErrorCategory::parse(&valid),
                "slot" => out.slot = DeploymentSlot::parse(&valid),
                "release_digest" => out.release_digest = Some(valid),
                "trace_id" => out.trace_id = Some(valid),
                _ => out.dropped_fields += 1,
            }
        }

        out
    }

    /// Projects an arbitrary JSON object into a strictly bounded technical event.
    #[must_use]
    pub fn project_json(&self, value: &Value) -> ProjectedEvent {
        let Some(obj) = value.as_object() else {
            return ProjectedEvent {
                dropped_fields: 1,
                ..ProjectedEvent::default()
            };
        };
        let mut map = BTreeMap::new();
        for (k, v) in obj {
            map.insert(k.clone(), v.clone());
        }
        self.project_map(&map)
    }
}

/// Validates a `service_alias` slug (`[a-z0-9][a-z0-9._-]{0,63}`).
#[must_use]
pub fn validate_service_alias(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let mut chars = s.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return None;
    }
    if chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a `build` identifier (`[A-Za-z0-9._+-]{1,64}`).
#[must_use]
pub fn validate_build(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a `release_digest` identifier (e.g. `sha256:...` or git SHA, `[A-Za-z0-9:._-]{1,96}`).
#[must_use]
pub fn validate_release_digest(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 {
        return None;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a W3C 128-bit lowercase hexadecimal `trace_id` (rejecting all-zero trace IDs).
#[must_use]
pub fn validate_trace_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() != 32 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if !lower.bytes().all(|b| b.is_ascii_hexdigit()) || lower.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(lower)
}

/// Validates a normalized route template (e.g. `/v1/orders/{id}` or `/v1/users/:id`).
///
/// Rejects query strings (`?`), fragments (`#`), raw numeric/UUID-looking dynamic segments,
/// emails, percent-encoded blobs, and oversized paths so raw `$uri` values can never leak.
#[must_use]
pub fn validate_route_template(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || !s.starts_with('/') {
        return None;
    }
    if s.contains('?') || s.contains('#') || s.contains('%') || s.contains('@') || s.contains("..")
    {
        return None;
    }
    if !s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '_' | '-' | '.' | ':' | '{' | '}' | '<' | '>')
    }) {
        return None;
    }

    for segment in s.split('/').filter(|seg| !seg.is_empty()) {
        // Explicit template parameters (`{id}`, `:id`, `<unmatched>`) are allowed.
        let is_param = (segment.starts_with('{') && segment.ends_with('}'))
            || segment.starts_with(':')
            || (segment.starts_with('<') && segment.ends_with('>'));
        if is_param {
            continue;
        }
        // Reject raw numeric IDs (e.g., `/users/12345`) or UUID-like/long hex segments.
        let all_digits = segment.bytes().all(|b| b.is_ascii_digit());
        if all_digits {
            return None;
        }
        if looks_like_uuid_or_opaque_id(segment) {
            return None;
        }
    }

    Some(s.to_owned())
}

fn looks_like_uuid_or_opaque_id(segment: &str) -> bool {
    // Reject 36-char UUIDs (`8-4-4-4-12`).
    if segment.len() == 36 {
        let parts: Vec<&str> = segment.split('-').collect();
        if parts.len() == 5
            && parts
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
            && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        {
            return true;
        }
    }
    // Reject long opaque hex tokens (>= 16 hex chars).
    segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether an event name may leave the process: `[A-Za-z0-9._-]{1,64}`. The synthetic names
/// `tracing` generates from file and line (`event src/main.rs:718`) do not qualify.
pub(crate) fn is_safe_event_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
