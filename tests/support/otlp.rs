//! Decodes OTLP/HTTP protobuf requests captured by the loopback receiver.

use std::collections::BTreeMap;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::metrics::v1::Metric;
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::{DecodeError, Message as _};

use super::receiver::Received;

/// Decoded span, log record, or metric paired with its resource attributes and scope name.
pub struct Arrived<T> {
    pub resource: BTreeMap<String, String>,
    pub scope: String,
    pub item: T,
}

pub fn spans(received: &[Received]) -> Result<Vec<Arrived<Span>>, DecodeError> {
    let mut all = Vec::new();
    for request in received.iter().filter(|r| r.path == "/v1/traces") {
        let export = ExportTraceServiceRequest::decode(request.body.as_slice())?;
        for resource_spans in export.resource_spans {
            let resource = resource_fields(resource_spans.resource.as_ref());
            for scope_spans in resource_spans.scope_spans {
                let scope = scope_spans.scope.map(|s| s.name).unwrap_or_default();
                for item in scope_spans.spans {
                    all.push(Arrived {
                        resource: resource.clone(),
                        scope: scope.clone(),
                        item,
                    });
                }
            }
        }
    }
    Ok(all)
}

pub fn logs(received: &[Received]) -> Result<Vec<Arrived<LogRecord>>, DecodeError> {
    let mut all = Vec::new();
    for request in received.iter().filter(|r| r.path == "/v1/logs") {
        let export = ExportLogsServiceRequest::decode(request.body.as_slice())?;
        for resource_logs in export.resource_logs {
            let resource = resource_fields(resource_logs.resource.as_ref());
            for scope_logs in resource_logs.scope_logs {
                let scope = scope_logs.scope.map(|s| s.name).unwrap_or_default();
                for item in scope_logs.log_records {
                    all.push(Arrived {
                        resource: resource.clone(),
                        scope: scope.clone(),
                        item,
                    });
                }
            }
        }
    }
    Ok(all)
}

pub fn metrics(received: &[Received]) -> Result<Vec<Arrived<Metric>>, DecodeError> {
    let mut all = Vec::new();
    for request in received.iter().filter(|r| r.path == "/v1/metrics") {
        let export = ExportMetricsServiceRequest::decode(request.body.as_slice())?;
        for resource_metrics in export.resource_metrics {
            let resource = resource_fields(resource_metrics.resource.as_ref());
            for scope_metrics in resource_metrics.scope_metrics {
                let scope = scope_metrics.scope.map(|s| s.name).unwrap_or_default();
                for item in scope_metrics.metrics {
                    all.push(Arrived {
                        resource: resource.clone(),
                        scope: scope.clone(),
                        item,
                    });
                }
            }
        }
    }
    Ok(all)
}

fn resource_fields(resource: Option<&Resource>) -> BTreeMap<String, String> {
    resource.map_or_else(BTreeMap::new, |r| fields(&r.attributes))
}

/// Converts protobuf `KeyValue` attributes into a deterministic string map.
pub fn fields(attributes: &[KeyValue]) -> BTreeMap<String, String> {
    attributes
        .iter()
        .map(|kv| (kv.key.clone(), text(kv.value.as_ref())))
        .collect()
}

/// Formats an optional protobuf `AnyValue` as text.
pub fn text(value: Option<&AnyValue>) -> String {
    match value.and_then(|v| v.value.as_ref()) {
        None => String::new(),
        Some(Value::StringValue(s)) => s.clone(),
        Some(Value::BoolValue(b)) => b.to_string(),
        Some(Value::IntValue(i)) => i.to_string(),
        Some(Value::DoubleValue(d)) => d.to_string(),
        Some(other) => format!("{other:?}"),
    }
}
