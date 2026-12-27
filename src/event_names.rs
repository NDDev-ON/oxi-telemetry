//! Stable structured event names emitted by `oxi-telemetry`.
//!
//! Search queries and alerting rules should match these event names rather than free-text messages.

/// An HTTP request was answered below 500.
pub const REQUEST_COMPLETED: &str = "http.request_completed";
/// An HTTP request met a defect (500, another non-outage 5xx, or no response). Emitted at `ERROR`
/// when opening a failure run on its route and `WARN` with `repeated` afterward.
pub const REQUEST_FAILED: &str = "http.request_failed";
/// An HTTP request met an outage (502, 503, or 504). Emitted at `ERROR` when opening a service-wide
/// outage run and `WARN` with `repeated` afterward.
pub const REQUEST_UNAVAILABLE: &str = "http.request_unavailable";
/// An entry of an application action log was recorded (`action` and `rows`). Emitted by
/// [`crate::record_action`].
pub const ACTION_LOGGED: &str = "action.logged";
/// The process panicked. Records `location` and `thread`, never the panic payload text.
pub const PROCESS_PANICKED: &str = "process.panicked";
/// An identity environment variable held an invalid value. Records `variable`, never its value.
pub const VARIABLE_IGNORED: &str = "telemetry.variable_ignored";

/// Non-request internal events that remain local to stderr under strict compliance profiles
/// (`Minimized` and `Strict`).
#[cfg(feature = "otlp")]
pub(crate) fn stays_local_under_strict(name: &str) -> bool {
    matches!(name, ACTION_LOGGED | PROCESS_PANICKED | VARIABLE_IGNORED)
}

/// Request lifecycle event names that are redacted to `[REDACTED_EVENT]` on outbound OTLP under
/// strict compliance profiles while remaining visible on local stderr.
#[cfg(feature = "otlp")]
pub(crate) fn is_request_line(name: &str) -> bool {
    matches!(
        name,
        REQUEST_COMPLETED | REQUEST_FAILED | REQUEST_UNAVAILABLE
    )
}

/// Whether `oxi-telemetry` itself emitted an event. Its structured fields contain only code-defined
/// tokens and counts, so local stderr may keep them under every compliance profile.
///
/// The module path is supplied by the compiler and cannot be spoofed by callers.
pub(crate) fn is_own_callsite(metadata: &tracing::Metadata<'_>) -> bool {
    metadata
        .module_path()
        .is_some_and(|path| path == OWN_CRATE || path.starts_with(OWN_MODULES))
}

const OWN_CRATE: &str = "oxi_telemetry";
const OWN_MODULES: &str = "oxi_telemetry::";
