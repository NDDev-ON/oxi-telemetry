//! Metric export guards: an allowlist view keeping only permitted fields and a fail-closed
//! exporter rejecting exemplars or unapproved attributes before transmission.

use std::sync::Arc;
use std::time::Duration;

use opentelemetry::{Key, KeyValue, Value as OtelValue};
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{Instrument, Stream, Temporality};

use crate::projection::{ALLOWED_EVENT_FIELDS, AllowlistProjection};

/// Builds a metric [`Stream`] view restricting all instruments strictly to
/// [`ALLOWED_EVENT_FIELDS`] with a bounded cardinality cap.
pub fn build_allowlist_metric_view()
-> impl Fn(&Instrument) -> Option<Stream> + Send + Sync + 'static {
    |_inst: &Instrument| {
        Stream::builder()
            .with_allowed_attribute_keys(
                ALLOWED_EVENT_FIELDS.iter().map(|k| Key::from_static_str(k)),
            )
            .with_cardinality_limit(256)
            .build()
            .ok()
    }
}

/// Fail-closed metric exporter wrapper asserting zero exemplars and validating all exported
/// metric attributes against [`AllowlistProjection`] + [`crate::Scrubber`] before transmission.
#[derive(Debug)]
pub struct ProjectingMetricExporter<E> {
    projection: Arc<AllowlistProjection>,
    strict_projection: bool,
    inner: E,
}

impl<E> ProjectingMetricExporter<E> {
    /// Wraps a [`PushMetricExporter`] with fail-closed exemplar and attribute value enforcement.
    #[must_use]
    pub fn new(projection: Arc<AllowlistProjection>, strict_projection: bool, inner: E) -> Self {
        Self {
            projection,
            strict_projection,
            inner,
        }
    }
}

pub(super) fn validate_datapoint_attributes<'a>(
    attrs: impl Iterator<Item = &'a KeyValue>,
    projection: &AllowlistProjection,
    strict_projection: bool,
) -> Result<(), OTelSdkError> {
    let scrubber = projection.scrubber();
    for kv in attrs {
        let key = kv.key.as_str();
        if strict_projection {
            if !AllowlistProjection::is_allowed_field(key) {
                return Err(OTelSdkError::InternalFailure(format!(
                    "unapproved metric attribute '{key}' blocked before export"
                )));
            }
            let OtelValue::String(raw) = &kv.value else {
                return Err(OTelSdkError::InternalFailure(format!(
                    "non-string metric attribute '{key}' blocked under strict projection"
                )));
            };
            if projection.validate_field(key, raw.as_str()).is_none() {
                return Err(OTelSdkError::InternalFailure(format!(
                    "out-of-domain or sensitive value on metric attribute '{key}' blocked before export"
                )));
            }
        } else if scrubber.is_numeric_token_counter_key(key)
            && matches!(kv.value, OtelValue::I64(n) if n >= 0)
        {
            // Allowlisted non-negative integer LLM usage token counters pass through untouched.
        } else if scrubber.is_sensitive_key(key) {
            return Err(OTelSdkError::InternalFailure(format!(
                "sensitive metric attribute key '{key}' blocked before export"
            )));
        } else if let OtelValue::String(raw) = &kv.value
            && scrubber.scrub_text(raw.as_str()) != raw.as_str()
        {
            return Err(OTelSdkError::InternalFailure(format!(
                "unscrubbed sensitive value on metric attribute '{key}' blocked before export"
            )));
        }
    }
    Ok(())
}

fn validate_metric_data<T>(
    data: &MetricData<T>,
    projection: &AllowlistProjection,
    strict_projection: bool,
) -> Result<(), OTelSdkError> {
    match data {
        MetricData::Gauge(g) => {
            for dp in g.data_points() {
                if dp.exemplars().next().is_some() {
                    return Err(OTelSdkError::InternalFailure(
                        "metric exemplars are suppressed and blocked before export".to_owned(),
                    ));
                }
                validate_datapoint_attributes(dp.attributes(), projection, strict_projection)?;
            }
        }
        MetricData::Sum(s) => {
            for dp in s.data_points() {
                if dp.exemplars().next().is_some() {
                    return Err(OTelSdkError::InternalFailure(
                        "metric exemplars are suppressed and blocked before export".to_owned(),
                    ));
                }
                validate_datapoint_attributes(dp.attributes(), projection, strict_projection)?;
            }
        }
        MetricData::Histogram(h) => {
            for dp in h.data_points() {
                if dp.exemplars().next().is_some() {
                    return Err(OTelSdkError::InternalFailure(
                        "metric exemplars are suppressed and blocked before export".to_owned(),
                    ));
                }
                validate_datapoint_attributes(dp.attributes(), projection, strict_projection)?;
            }
        }
        MetricData::ExponentialHistogram(eh) => {
            for dp in eh.data_points() {
                if dp.exemplars().next().is_some() {
                    return Err(OTelSdkError::InternalFailure(
                        "metric exemplars are suppressed and blocked before export".to_owned(),
                    ));
                }
                validate_datapoint_attributes(dp.attributes(), projection, strict_projection)?;
            }
        }
    }
    Ok(())
}

fn validate_resource_metrics(
    metrics: &ResourceMetrics,
    projection: &AllowlistProjection,
    strict_projection: bool,
) -> Result<(), OTelSdkError> {
    for scope_metrics in metrics.scope_metrics() {
        for metric in scope_metrics.metrics() {
            match metric.data() {
                AggregatedMetrics::F64(d) => {
                    validate_metric_data(d, projection, strict_projection)?;
                }
                AggregatedMetrics::U64(d) => {
                    validate_metric_data(d, projection, strict_projection)?;
                }
                AggregatedMetrics::I64(d) => {
                    validate_metric_data(d, projection, strict_projection)?;
                }
            }
        }
    }
    Ok(())
}

impl<E: PushMetricExporter> PushMetricExporter for ProjectingMetricExporter<E> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        validate_resource_metrics(metrics, &self.projection, self.strict_projection)?;
        self.inner.export(metrics).await
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}
