//! Transport-agnostic W3C `traceparent` parsing, extraction, formatting, and OpenTelemetry
//! correlation helpers.
//!
//! This module compiles unconditionally without HTTP framework dependencies and intentionally
//! handles only opaque trace correlation identifiers and flags. Vendor `tracestate`, `baggage`,
//! cookies, and authentication headers are never parsed, stored, or propagated.

#[cfg(feature = "otlp")]
use opentelemetry::trace::{
    Link, SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
};
#[cfg(feature = "otlp")]
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

use crate::projection::validate_trace_id;

/// Canonical lowercase W3C `traceparent` header name.
pub const TRACEPARENT_HEADER_NAME: &str = "traceparent";

/// Canonical lowercase `x-request-id` header name.
pub const REQUEST_ID_HEADER_NAME: &str = "x-request-id";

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

    pub(crate) fn traceparent_with_sampling(&self, sampled: bool) -> String {
        format!(
            "00-{}-{}-0{}",
            self.trace_id,
            self.span_id,
            u8::from(sampled)
        )
    }
}

/// Validated, credential-free W3C `traceparent` context (`trace_id`, `span_id`, `trace_flags`).
///
/// Only opaque correlation identifiers and the 8-bit W3C trace flags byte are retained;
/// `tracestate`, `baggage`, cookies, and authentication credentials are never parsed, stored, or
/// propagated.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TraceParent {
    trace_id: String,
    span_id: String,
    trace_flags: u8,
}

impl TraceParent {
    /// Parses a W3C `traceparent` header value (`version-trace_id-parent_id-flags`).
    ///
    /// Rejects non-4-part values, version `ff`, all-zero `trace_id` or `parent_id`, internal
    /// whitespace, non-hex characters, and malformed flags. Valid identifiers are normalized to
    /// lowercase hexadecimal.
    #[must_use]
    pub fn parse(header_value: &str) -> Option<Self> {
        let mut parts = header_value.trim().split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let parent_id = parts.next()?;
        let flags = parts.next()?;
        if parts.next().is_some()
            || version.len() != 2
            || !version.bytes().all(|b| b.is_ascii_hexdigit())
            || version.eq_ignore_ascii_case("ff")
            || flags.len() != 2
            || !flags.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let trace_id = validate_raw_trace_id(trace_id)?;
        let span_id = validate_raw_span_id(parent_id)?;
        let trace_flags = u8::from_str_radix(flags, 16).ok()?;
        Some(Self {
            trace_id,
            span_id,
            trace_flags,
        })
    }

    /// Constructs a validated [`TraceParent`] with the W3C sampled flag set from `sampled`.
    #[must_use]
    pub fn new(trace_id: &str, span_id: &str, sampled: bool) -> Option<Self> {
        Self::with_flags(trace_id, span_id, u8::from(sampled))
    }

    /// Constructs a validated [`TraceParent`] with explicit W3C `trace_flags`.
    #[must_use]
    pub fn with_flags(trace_id: &str, span_id: &str, trace_flags: u8) -> Option<Self> {
        Some(Self {
            trace_id: validate_raw_trace_id(trace_id)?,
            span_id: validate_raw_span_id(span_id)?,
            trace_flags,
        })
    }

    /// Returns the validated 32-character lowercase hexadecimal W3C `trace_id`.
    #[must_use]
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the validated 16-character lowercase hexadecimal W3C `span_id`.
    #[must_use]
    pub fn span_id(&self) -> &str {
        &self.span_id
    }

    /// Returns the raw 8-bit W3C `trace_flags` value.
    #[must_use]
    pub const fn trace_flags(&self) -> u8 {
        self.trace_flags
    }

    /// Returns `true` when the W3C sampled flag (bit 0) is set.
    #[must_use]
    pub const fn is_sampled(&self) -> bool {
        self.trace_flags & 0x01 != 0
    }

    /// Formats this context as a canonical W3C v00 `traceparent` header value.
    #[must_use]
    pub fn to_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Extracts a unique W3C `traceparent` entry from an arbitrary metadata/header sequence.
    ///
    /// Matches header names ASCII case-insensitively against [`TRACEPARENT_HEADER_NAME`] and
    /// ignores all other entries (`tracestate`, `baggage`, `authorization`, `cookie`, etc.).
    /// Fails closed to `None` if zero or more than one `traceparent` entry is present—even when
    /// a duplicate entry is malformed or contains invalid UTF-8—or if the single entry is not
    /// valid UTF-8 or a valid `traceparent`.
    #[must_use]
    pub fn extract_unique<I, K, V>(entries: I) -> Option<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<[u8]>,
    {
        let mut matched: Option<V> = None;
        for (key, value) in entries {
            if key.as_ref().eq_ignore_ascii_case(TRACEPARENT_HEADER_NAME) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(value);
            }
        }
        let value = matched?;
        let raw = std::str::from_utf8(value.as_ref()).ok()?;
        Self::parse(raw)
    }
}

#[cfg(feature = "otlp")]
impl TraceParent {
    /// Converts this validated context into a remote OpenTelemetry [`SpanContext`] with an empty
    /// [`TraceState`].
    #[must_use]
    pub fn to_remote_span_context(&self) -> Option<SpanContext> {
        let trace_id = TraceId::from_hex(&self.trace_id).ok()?;
        let span_id = SpanId::from_hex(&self.span_id).ok()?;
        Some(SpanContext::new(
            trace_id,
            span_id,
            TraceFlags::new(self.trace_flags),
            true,
            TraceState::default(),
        ))
    }

    /// Builds a validated [`TraceParent`] from an OpenTelemetry [`SpanContext`], returning `None`
    /// when the context is invalid.
    #[must_use]
    pub fn from_span_context(sc: &SpanContext) -> Option<Self> {
        if !sc.is_valid() {
            return None;
        }
        Self::with_flags(
            &sc.trace_id().to_string(),
            &sc.span_id().to_string(),
            sc.trace_flags().to_u8(),
        )
    }

    /// Builds a sanitized OpenTelemetry [`Link`] referencing this remote context with zero
    /// attributes and an empty [`TraceState`].
    #[must_use]
    pub fn to_sanitized_link(&self) -> Option<Link> {
        Some(Link::with_context(self.to_remote_span_context()?))
    }

    /// Attaches this context as the remote OpenTelemetry parent of `span`, without importing
    /// `tracestate` or `baggage`.
    ///
    /// Returns `true` when the remote span context is valid and was attached to `span`, or
    /// `false` if the context is invalid or could not be attached.
    pub fn attach_remote_parent(&self, span: &tracing::Span) -> bool {
        let Some(remote) = self.to_remote_span_context() else {
            return false;
        };
        span.set_parent(opentelemetry::Context::new().with_remote_span_context(remote))
            .is_ok()
    }

    /// Reads the active local OpenTelemetry span context from `span`.
    ///
    /// Requires a valid, non-remote span context so unstarted or no-op remote contexts never leak
    /// a parent `span_id` as the active local span.
    #[must_use]
    pub fn from_active_span(span: &tracing::Span) -> Option<Self> {
        let cx = span.context();
        let active = cx.span();
        let sc = active.span_context();
        if !sc.is_valid() || sc.is_remote() {
            return None;
        }
        Self::from_span_context(sc)
    }
}

/// Parses a W3C `traceparent` header (`version-traceid-parentid-flags`), returning the validated
/// 32-char lowercase hex `trace_id` or `None` if malformed.
#[must_use]
pub fn parse_traceparent_trace_id(header_value: &str) -> Option<String> {
    TraceParent::parse(header_value).map(|parent| parent.trace_id)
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

fn validate_raw_trace_id(raw: &str) -> Option<String> {
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    validate_trace_id(raw)
}

fn validate_raw_span_id(raw: &str) -> Option<String> {
    if raw.len() != 16
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
        || raw.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const SPAN_ID: &str = "00f067aa0ba902b7";

    #[test]
    fn parse_accepts_v00_v01_uppercase_whitespace_and_flag_bits() {
        let parsed = TraceParent::parse(&format!(
            "  00-{}-{}-01\t",
            TRACE_ID.to_ascii_uppercase(),
            SPAN_ID.to_ascii_uppercase()
        ))
        .expect("valid v00 traceparent");
        assert_eq!(parsed.trace_id(), TRACE_ID);
        assert_eq!(parsed.span_id(), SPAN_ID);
        assert_eq!(parsed.trace_flags(), 0x01);
        assert!(parsed.is_sampled());
        assert_eq!(
            parsed.to_traceparent(),
            format!("00-{TRACE_ID}-{SPAN_ID}-01")
        );

        let v01 = TraceParent::parse(&format!("01-{TRACE_ID}-{SPAN_ID}-02"))
            .expect("valid v01 traceparent");
        assert_eq!(v01.trace_id(), TRACE_ID);
        assert_eq!(v01.span_id(), SPAN_ID);
        assert_eq!(v01.trace_flags(), 0x02);
        assert!(!v01.is_sampled());
        assert_eq!(v01.to_traceparent(), format!("00-{TRACE_ID}-{SPAN_ID}-02"));

        for (hex_flags, expected_byte, expected_sampled) in [
            ("00", 0x00, false),
            ("01", 0x01, true),
            ("02", 0x02, false),
            ("03", 0x03, true),
            ("AB", 0xab, true),
        ] {
            let tp = TraceParent::parse(&format!("00-{TRACE_ID}-{SPAN_ID}-{hex_flags}"))
                .expect("valid flags");
            assert_eq!(tp.trace_flags(), expected_byte);
            assert_eq!(tp.is_sampled(), expected_sampled);
            assert_eq!(
                tp.to_traceparent(),
                format!("00-{TRACE_ID}-{SPAN_ID}-{expected_byte:02x}")
            );
        }

        assert_eq!(
            parse_traceparent_trace_id(&format!(
                "00-{}-{}-00",
                TRACE_ID.to_ascii_uppercase(),
                SPAN_ID
            )),
            Some(TRACE_ID.to_owned())
        );
    }

    #[test]
    fn parse_rejects_malformed_all_zero_ff_extra_segments_and_internal_whitespace() {
        let invalid = [
            "",
            "00",
            &format!("ff-{TRACE_ID}-{SPAN_ID}-01"),
            &format!("FF-{TRACE_ID}-{SPAN_ID}-01"),
            &format!("Ff-{TRACE_ID}-{SPAN_ID}-01"),
            &format!("00-00000000000000000000000000000000-{SPAN_ID}-01"),
            &format!("00-{TRACE_ID}-0000000000000000-01"),
            &format!("00-{TRACE_ID}-{SPAN_ID}-01-extra"),
            &format!("00-{TRACE_ID}-{SPAN_ID}-01-"),
            &format!("00- {TRACE_ID}-{SPAN_ID}-01"),
            &format!("00-{TRACE_ID} -{SPAN_ID}-01"),
            &format!("00-4bf92f3577b34da6 a3ce929d0e0e473-{SPAN_ID}-01"),
            &format!("00-{TRACE_ID}-00f067aa 0ba902b-01"),
            &format!("00-4bf92f3577b34da6a3ce929d0e0e473-{SPAN_ID}-01"),
            &format!("00-{TRACE_ID}-00f067aa0ba902b-01"),
            &format!("00-{TRACE_ID}-{SPAN_ID}-1"),
            &format!("00-{TRACE_ID}-{SPAN_ID}-001"),
            &format!("00-{TRACE_ID}-{SPAN_ID}-zz"),
            &format!("zz-{TRACE_ID}-{SPAN_ID}-01"),
            &format!("0-{TRACE_ID}-{SPAN_ID}-01"),
        ];

        for raw in invalid {
            assert!(
                TraceParent::parse(raw).is_none(),
                "expected rejection for '{raw}'"
            );
            assert!(
                parse_traceparent_trace_id(raw).is_none(),
                "expected trace_id rejection for '{raw}'"
            );
        }
    }

    #[test]
    fn constructors_and_headers_round_trip() {
        let sampled = TraceParent::new(&TRACE_ID.to_ascii_uppercase(), SPAN_ID, true)
            .expect("sampled TraceParent");
        assert_eq!(sampled.trace_id(), TRACE_ID);
        assert_eq!(sampled.span_id(), SPAN_ID);
        assert_eq!(sampled.trace_flags(), 0x01);
        assert!(sampled.is_sampled());
        assert_eq!(TraceParent::parse(&sampled.to_traceparent()), Some(sampled));

        let unsampled = TraceParent::new(TRACE_ID, &SPAN_ID.to_ascii_uppercase(), false)
            .expect("unsampled TraceParent");
        assert_eq!(unsampled.trace_flags(), 0x00);
        assert!(!unsampled.is_sampled());
        assert_eq!(
            TraceParent::parse(&unsampled.to_traceparent()),
            Some(unsampled)
        );

        let custom = TraceParent::with_flags(TRACE_ID, SPAN_ID, 0x03).expect("flags 0x03");
        assert_eq!(custom.trace_flags(), 0x03);
        assert!(custom.is_sampled());
        assert_eq!(
            custom.to_traceparent(),
            format!("00-{TRACE_ID}-{SPAN_ID}-03")
        );
        assert_eq!(TraceParent::parse(&custom.to_traceparent()), Some(custom));

        assert!(TraceParent::new("00000000000000000000000000000000", SPAN_ID, true).is_none());
        assert!(TraceParent::new(TRACE_ID, "0000000000000000", true).is_none());
        assert!(TraceParent::with_flags(&format!(" {TRACE_ID} "), SPAN_ID, 0x01).is_none());
        assert!(TraceParent::with_flags(TRACE_ID, &format!(" {SPAN_ID} "), 0x01).is_none());

        let headers = TraceContextHeaders {
            trace_id: TRACE_ID.to_owned(),
            span_id: SPAN_ID.to_owned(),
            request_id: "req-42".to_owned(),
        };
        assert_eq!(
            headers.to_traceparent(),
            format!("00-{TRACE_ID}-{SPAN_ID}-01")
        );
        assert_eq!(
            headers.traceparent_with_sampling(false),
            format!("00-{TRACE_ID}-{SPAN_ID}-00")
        );
    }

    #[test]
    fn extract_unique_handles_maps_byte_vectors_duplicates_and_ignored_headers() {
        let valid_value = format!("00-{TRACE_ID}-{SPAN_ID}-01");

        let mut map = BTreeMap::new();
        map.insert("TraceParent".to_owned(), valid_value.clone());
        map.insert("tracestate".to_owned(), "vendor=opaque".to_owned());
        map.insert("baggage".to_owned(), "user=alice".to_owned());
        map.insert("authorization".to_owned(), "Bearer secret".to_owned());
        let extracted = TraceParent::extract_unique(&map).expect("borrowed map extraction");
        assert_eq!(extracted.trace_id(), TRACE_ID);
        assert_eq!(extracted.span_id(), SPAN_ID);
        assert!(extracted.is_sampled());
        assert_eq!(
            TraceParent::extract_unique(map),
            Some(extracted.clone()),
            "owned map extraction"
        );

        let entries: Vec<(&str, Vec<u8>)> = vec![
            ("tracestate", b"vendor=state".to_vec()),
            ("baggage", b"k=v".to_vec()),
            ("authorization", b"Bearer token".to_vec()),
            ("TRACEPARENT", valid_value.as_bytes().to_vec()),
        ];
        assert_eq!(TraceParent::extract_unique(entries), Some(extracted));

        // Duplicate valid headers fail closed.
        let dup_valid: Vec<(&str, Vec<u8>)> = vec![
            (TRACEPARENT_HEADER_NAME, valid_value.as_bytes().to_vec()),
            ("TraceParent", valid_value.as_bytes().to_vec()),
        ];
        assert!(TraceParent::extract_unique(dup_valid).is_none());

        // Valid + malformed duplicate fails closed regardless of order.
        let dup_malformed: Vec<(&str, Vec<u8>)> = vec![
            (TRACEPARENT_HEADER_NAME, valid_value.as_bytes().to_vec()),
            (TRACEPARENT_HEADER_NAME, b"not-a-traceparent".to_vec()),
        ];
        assert!(TraceParent::extract_unique(dup_malformed).is_none());

        let dup_malformed_first: Vec<(&str, Vec<u8>)> = vec![
            (TRACEPARENT_HEADER_NAME, b"not-a-traceparent".to_vec()),
            (TRACEPARENT_HEADER_NAME, valid_value.as_bytes().to_vec()),
        ];
        assert!(TraceParent::extract_unique(dup_malformed_first).is_none());

        // Valid + non-UTF-8 duplicate fails closed regardless of order.
        let dup_non_utf8: Vec<(&str, Vec<u8>)> = vec![
            (TRACEPARENT_HEADER_NAME, valid_value.as_bytes().to_vec()),
            ("TRACEPARENT", vec![0xff, 0xfe, 0xfd]),
        ];
        assert!(TraceParent::extract_unique(dup_non_utf8).is_none());

        let dup_non_utf8_first: Vec<(&str, Vec<u8>)> = vec![
            ("TRACEPARENT", vec![0xff, 0xfe, 0xfd]),
            (TRACEPARENT_HEADER_NAME, valid_value.as_bytes().to_vec()),
        ];
        assert!(TraceParent::extract_unique(dup_non_utf8_first).is_none());

        // Single non-UTF-8 entry fails closed.
        let single_non_utf8: Vec<(&str, Vec<u8>)> =
            vec![(TRACEPARENT_HEADER_NAME, vec![0x80, 0xff])];
        assert!(TraceParent::extract_unique(single_non_utf8).is_none());

        // Missing traceparent with other headers returns None.
        let missing: Vec<(&str, Vec<u8>)> = vec![
            ("tracestate", b"vendor=state".to_vec()),
            ("baggage", b"k=v".to_vec()),
            ("authorization", b"Bearer token".to_vec()),
        ];
        assert!(TraceParent::extract_unique(missing).is_none());
    }

    #[test]
    fn sanitize_request_id_enforces_bounds_and_charset() {
        assert_eq!(
            sanitize_request_id("  req_01.abc-XYZ  "),
            Some("req_01.abc-XYZ".to_owned())
        );
        let max_len = "a".repeat(64);
        assert_eq!(sanitize_request_id(&max_len), Some(max_len));

        let too_long = "a".repeat(65);
        for bad in [
            "",
            "   ",
            too_long.as_str(),
            "req with space",
            "req/slash",
            "req\nnewline",
            "req;semi",
            "req@host",
        ] {
            assert!(
                sanitize_request_id(bad).is_none(),
                "expected rejection for request id '{bad}'"
            );
        }
    }

    #[cfg(feature = "otlp")]
    #[test]
    fn otlp_span_context_and_sanitized_link_round_trip() {
        let tp = TraceParent::with_flags(TRACE_ID, SPAN_ID, 0x03).expect("valid TraceParent");

        let remote = tp.to_remote_span_context().expect("remote SpanContext");
        assert!(remote.is_valid());
        assert!(remote.is_remote());
        assert!(remote.is_sampled());
        assert_eq!(remote.trace_id(), TraceId::from_hex(TRACE_ID).expect("tid"));
        assert_eq!(remote.span_id(), SpanId::from_hex(SPAN_ID).expect("sid"));
        assert_eq!(remote.trace_flags(), TraceFlags::new(0x03));
        assert_eq!(*remote.trace_state(), TraceState::default());

        let recovered = TraceParent::from_span_context(&remote).expect("from_span_context");
        assert_eq!(recovered, tp);

        assert!(TraceParent::from_span_context(&SpanContext::NONE).is_none());

        let link = tp.to_sanitized_link().expect("sanitized link");
        assert_eq!(link.span_context, remote);
        assert!(link.attributes.is_empty());
        assert_eq!(link.dropped_attributes_count, 0);
        assert_eq!(*link.span_context.trace_state(), TraceState::default());

        // Disabled span without an OTel subscriber returns false / None.
        let disabled = tracing::Span::none();
        assert!(!tp.attach_remote_parent(&disabled));
        assert!(TraceParent::from_active_span(&disabled).is_none());
    }
}
