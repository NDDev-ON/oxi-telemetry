//! Structured panic line recording location and thread name without leaking panic payload text.
//!
//! Panic payloads frequently interpolate user or runtime data, and the default standard-library
//! hook writes them directly to stderr bypassing scrubbing. Applications install this hook via
//! [`crate::TelemetryGuard::install_panic_hook`].

use std::panic::PanicHookInfo;

use crate::event_names::PROCESS_PANICKED;

/// Replaces the process panic hook. When `also` is provided, it runs first so Sentry still
/// captures the panic before the structured local [`PROCESS_PANICKED`] line is emitted.
pub(crate) fn install(also: Option<fn(&PanicHookInfo<'_>)>) {
    std::panic::set_hook(Box::new(move |info| {
        if let Some(report) = also {
            report(info);
        }
        let location = info
            .location()
            .map(|at| format!("{}:{}:{}", at.file(), at.line(), at.column()));
        let thread = std::thread::current();
        tracing::error!(
            name: PROCESS_PANICKED,
            location = location.as_deref(),
            thread = thread.name()
        );
    }));
}
