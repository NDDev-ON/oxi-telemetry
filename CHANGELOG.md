# Changelog

All notable changes to `oxi-telemetry` are documented in this file.

## 0.1.0

### Added

- Initial Apache-2.0 release of `oxi-telemetry`, a pure-Rust leaf telemetry, compliance scrubbing, allowlist projection, and perimeter enforcement SDK (`default = []`, opt-in `otlp`, `sentry`, and `axum` features over `rustls` + `aws-lc-rs`).
- Orthogonal compliance profiles (`none`, `minimized`, `strict`), composable scrubbers (`secrets-default`, `strict`, `with_extensions`, `with_named_patterns`), validated `ResidencyRegion` newtype, and `TelemetryPerimeter` (`shared-infra`, `isolated` with caller-supplied `denied_hosts` and revocable `TransferDecision` approval gates).
- Strict outbound sanitization across OTLP spans/logs/metrics and Sentry events: 10-field positive allowlist projection (`ALLOWED_EVENT_FIELDS`), runtime span-name/log-body/span-event/exception-value replacement, stripped `server_name`, stripped `fingerprint` under strict compliance, and normalized exception types.
- `ServiceIdentity` with configurable `IdentityEnvNames` (defaulting to `OXI_*` and `OTEL_SERVICE_NAME`), `ProjectingStderrLayer` with active-span `trace_id` propagation, `ServiceMetrics` (active under `ComplianceProfile::None`), `record_action`, panic hook (`process.panicked`), and `TelemetryHttpLayer` with quiet `/healthz`/`/readyz` probes and 5xx repeat-failure Sentry budget guards.
- Real loopback-socket wire-byte, snapshot, OTLP/HTTP protobuf, gRPC, Sentry, and Axum integration test suites with GitHub-hosted CI, CodeQL, and attested release workflows.
