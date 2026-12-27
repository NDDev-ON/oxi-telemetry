//! Five bounded operational metrics emitted by `oxi-telemetry`.
//!
//! Metrics are recorded only under [`crate::ComplianceProfile::None`]. Under
//! [`crate::ComplianceProfile::Minimized`] and [`crate::ComplianceProfile::Strict`], every call
//! here is a no-op so no additional metrics leave a restricted deployment. Applications record
//! through [`ServiceMetrics`] obtained from [`crate::TelemetryGuard::metrics`].

#[cfg(feature = "otlp")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(all(feature = "otlp", feature = "axum"))]
use opentelemetry::KeyValue;

/// Duration of an HTTP request in seconds, a histogram. Uses the OpenTelemetry semantic name with
/// attributes `http.request.method`, `http.route`, `http.response.status_code`, and `error.type`.
/// Recorded by `TelemetryGuard::http_layer` (feature `axum`).
pub const HTTP_SERVER_REQUEST_DURATION: &str = "http.server.request.duration";
/// Age in seconds of the oldest unread event for a receiver, a gauge with attribute `receiver`.
pub const EVENTS_OLDEST_UNREAD_AGE: &str = "oxi.events.oldest_unread_age";
/// Number of events set aside for a receiver because delivery failed, a gauge with attribute `receiver`.
pub const EVENTS_SET_ASIDE: &str = "oxi.events.set_aside";
/// Number of database connections currently in use, a gauge.
pub const DB_CONNECTIONS_IN_USE: &str = "oxi.db.connections_in_use";
/// Number of telemetry signals rejected by the collector in partial-success responses, a counter.
pub const TELEMETRY_SIGNALS_LOST: &str = "oxi.telemetry.signals_lost";

/// All five built-in metric names for collector allowlists and verification tests.
pub const METRIC_NAMES: [&str; 5] = [
    HTTP_SERVER_REQUEST_DURATION,
    EVENTS_OLDEST_UNREAD_AGE,
    EVENTS_SET_ASIDE,
    DB_CONNECTIONS_IN_USE,
    TELEMETRY_SIGNALS_LOST,
];

/// Metric recorders bound to a running program. Cheap to clone; every clone shares the same
/// underlying instruments.
#[derive(Debug, Clone, Default)]
pub struct ServiceMetrics {
    #[cfg(feature = "otlp")]
    instruments: Option<Arc<otel::Instruments>>,
}

impl ServiceMetrics {
    /// Returns `true` when metrics are actively recorded (`ComplianceProfile::None` with OTLP
    /// metrics enabled).
    #[must_use]
    pub fn is_recording(&self) -> bool {
        #[cfg(feature = "otlp")]
        {
            self.instruments.is_some()
        }
        #[cfg(not(feature = "otlp"))]
        {
            false
        }
    }

    /// Records the age of the oldest unread event for `receiver` (a bounded code identifier).
    pub fn events_oldest_unread_age(&self, receiver: &str, age: Duration) {
        #[cfg(feature = "otlp")]
        if let Some(instruments) = &self.instruments {
            instruments.oldest_unread_age(receiver, age);
        }
        #[cfg(not(feature = "otlp"))]
        let _ = (receiver, age);
    }

    /// Records the number of events set aside for `receiver` (a bounded code identifier).
    pub fn events_set_aside(&self, receiver: &str, events: u64) {
        #[cfg(feature = "otlp")]
        if let Some(instruments) = &self.instruments {
            instruments.set_aside(receiver, events);
        }
        #[cfg(not(feature = "otlp"))]
        let _ = (receiver, events);
    }

    /// Records the number of database connections currently in use.
    pub fn db_connections_in_use(&self, connections: u64) {
        #[cfg(feature = "otlp")]
        if let Some(instruments) = &self.instruments {
            instruments.connections_in_use(connections);
        }
        #[cfg(not(feature = "otlp"))]
        let _ = connections;
    }

    /// Records the duration of a single HTTP request with its semantic attributes.
    #[cfg(feature = "axum")]
    pub(crate) fn http_request(
        &self,
        method: Option<&'static str>,
        route: Option<&str>,
        status: Option<u16>,
        error_type: Option<&str>,
        duration: Duration,
    ) {
        #[cfg(feature = "otlp")]
        if let Some(instruments) = &self.instruments {
            let mut fields = Vec::with_capacity(4);
            if let Some(method) = method {
                fields.push(KeyValue::new("http.request.method", method));
            }
            if let Some(route) = route {
                fields.push(KeyValue::new("http.route", route.to_owned()));
            }
            if let Some(status) = status {
                fields.push(KeyValue::new(
                    "http.response.status_code",
                    i64::from(status),
                ));
            }
            if let Some(error_type) = error_type {
                fields.push(KeyValue::new("error.type", error_type.to_owned()));
            }
            instruments.request_duration(duration, &fields);
        }
        #[cfg(not(feature = "otlp"))]
        let _ = (method, route, status, error_type, duration);
    }
}

#[cfg(feature = "otlp")]
mod otel {
    use std::fmt;
    use std::sync::Arc;
    use std::time::Duration;

    use opentelemetry::KeyValue;
    #[cfg(feature = "axum")]
    use opentelemetry::metrics::Histogram;
    use opentelemetry::metrics::{Gauge, MeterProvider as _, ObservableCounter};
    use opentelemetry_sdk::metrics::SdkMeterProvider;

    #[cfg(feature = "axum")]
    use super::HTTP_SERVER_REQUEST_DURATION;
    use super::{
        DB_CONNECTIONS_IN_USE, EVENTS_OLDEST_UNREAD_AGE, EVENTS_SET_ASIDE, ServiceMetrics,
        TELEMETRY_SIGNALS_LOST,
    };
    use crate::compliance::ComplianceProfile;
    use crate::otlp::DroppedSignalCounters;
    use crate::projection::is_safe_event_name;

    /// OpenTelemetry meter scope for built-in crate metrics.
    const SCOPE: &str = "oxi-telemetry";
    /// Attribute naming the event receiver.
    const RECEIVER: &str = "receiver";
    /// Fallback label for receiver names that are not valid code identifiers.
    const OTHER_RECEIVER: &str = "other";
    /// Recommended OpenTelemetry HTTP server request duration histogram buckets (seconds).
    #[cfg(feature = "axum")]
    const DURATION_BOUNDARIES: [f64; 14] = [
        0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
    ];

    pub(super) struct Instruments {
        #[cfg(feature = "axum")]
        request_duration: Histogram<f64>,
        oldest_unread_age: Gauge<f64>,
        set_aside: Gauge<u64>,
        connections_in_use: Gauge<u64>,
        // Held alive for callback registration with the SDK meter provider.
        _signals_lost: ObservableCounter<u64>,
    }

    impl fmt::Debug for Instruments {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Instruments").finish_non_exhaustive()
        }
    }

    impl ServiceMetrics {
        /// Builds active metric instruments only under [`ComplianceProfile::None`] when OTLP
        /// metrics are enabled.
        pub(crate) fn of_program(
            meters: Option<&SdkMeterProvider>,
            counters: &Arc<DroppedSignalCounters>,
            compliance: ComplianceProfile,
        ) -> Self {
            let Some(meters) = meters.filter(|_| !compliance.requires_strict_projection()) else {
                return Self::default();
            };
            let meter = meters.meter(SCOPE);
            let lost = Arc::clone(counters);
            let instruments = Instruments {
                #[cfg(feature = "axum")]
                request_duration: meter
                    .f64_histogram(HTTP_SERVER_REQUEST_DURATION)
                    .with_unit("s")
                    .with_boundaries(DURATION_BOUNDARIES.to_vec())
                    .build(),
                oldest_unread_age: meter
                    .f64_gauge(EVENTS_OLDEST_UNREAD_AGE)
                    .with_unit("s")
                    .build(),
                set_aside: meter
                    .u64_gauge(EVENTS_SET_ASIDE)
                    .with_unit("{event}")
                    .build(),
                connections_in_use: meter
                    .u64_gauge(DB_CONNECTIONS_IN_USE)
                    .with_unit("{connection}")
                    .build(),
                _signals_lost: meter
                    .u64_observable_counter(TELEMETRY_SIGNALS_LOST)
                    .with_unit("{signal}")
                    .with_callback(move |observer| {
                        observer.observe(lost.snapshot().export_partial_rejections, &[]);
                    })
                    .build(),
            };
            Self {
                instruments: Some(Arc::new(instruments)),
            }
        }
    }

    impl Instruments {
        pub(super) fn oldest_unread_age(&self, receiver: &str, age: Duration) {
            self.oldest_unread_age
                .record(age.as_secs_f64(), &[receiver_field(receiver)]);
        }

        pub(super) fn set_aside(&self, receiver: &str, events: u64) {
            self.set_aside.record(events, &[receiver_field(receiver)]);
        }

        pub(super) fn connections_in_use(&self, connections: u64) {
            self.connections_in_use.record(connections, &[]);
        }

        #[cfg(feature = "axum")]
        pub(super) fn request_duration(&self, duration: Duration, fields: &[KeyValue]) {
            self.request_duration.record(duration.as_secs_f64(), fields);
        }
    }

    fn receiver_field(receiver: &str) -> KeyValue {
        let word = if is_safe_event_name(receiver) {
            receiver
        } else {
            OTHER_RECEIVER
        };
        KeyValue::new(RECEIVER, word.to_owned())
    }
}
