//! Technical trace-correlated log line for an application action-log write.
//!
//! The durable action log lives in the application's own storage. This line records only the
//! bounded action name and affected row count correlated to the active request span.

use crate::event_names::ACTION_LOGGED;
use crate::projection::is_safe_event_name;

/// Fallback token used when `action` is not a valid code identifier.
const OTHER_ACTION: &str = "other";

/// Emits the [`ACTION_LOGGED`] event for an action-log entry.
///
/// `action` must be a bounded code identifier such as `orders_create`, never user input; any
/// invalid value is replaced with `"other"`. Under [`crate::ComplianceProfile::None`] the event
/// exports over OTLP with `action` and `rows`; under [`crate::ComplianceProfile::Minimized`] and
/// [`crate::ComplianceProfile::Strict`] it stays on local stderr only.
pub fn record_action(action: &str, rows: u64) {
    let action = if is_safe_event_name(action) {
        action
    } else {
        OTHER_ACTION
    };
    tracing::info!(name: ACTION_LOGGED, action, rows);
}
