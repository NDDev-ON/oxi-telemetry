# Changelog

All notable changes to `oxi-telemetry` are documented in this file.

## 0.2.0

### Added

- Optional custom CA roots and client mTLS authentication for OTLP exporters (`http/protobuf` and `grpc`) over `rustls` + `aws-lc-rs`:
  - `ClientTlsOptions` (`with_custom_ca_pem`, `with_only_custom_ca_pem`, `with_custom_ca_file`, `with_only_custom_ca_file`, `with_client_identity`, `is_customized`, `validate`), drop-zeroed and `Debug`-redacted `ClientTlsIdentity` (`from_pem`, `from_pem_files`, `cert_chain_pem`), `build_aws_lc_client_config_with_options`, and `MAX_TLS_PEM_FILE_BYTES` (1 MiB file size bound).
  - `OtlpConfig` TLS builder methods (`with_tls_options`, `with_custom_ca_pem`, `with_only_custom_ca_pem`, `with_client_identity`).
  - Standard OpenTelemetry TLS environment variable loading in `OtlpConfig::from_env` and `OtlpConfig::from_env_with`: `OTEL_EXPORTER_OTLP_CERTIFICATE` (exclusive custom CA bundle replacing `webpki-roots`), `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, and `OTEL_EXPORTER_OTLP_CLIENT_KEY`.
  - Fail-closed validation before any network activity covering PEM block structure, custom CA and client X.509 certificate chains (including intermediates), unencrypted private key blocks, certificate/key pair matching, bounded file reads, incomplete client identities, and rejection of custom TLS options on plaintext `http://` OTLP destinations.

### Changed (Breaking — SemVer 0.2.0)

- Marked `TlsError`, `OtlpConfig`, and the new `ClientTlsOptions` struct `#[non_exhaustive]`.
- Added `TlsError` variants (`InvalidCaPem`, `EmptyCaBundle`, `InvalidClientCertPem`, `InvalidClientKeyPem`, `InvalidClientIdentity`, `IncompleteClientIdentity`, and `TlsFileRead`) and the `OtlpConfig.tls` field (defaulting to `webpki-roots` only with no client authentication).
- Existing non-TLS `OtlpConfig` constructors and builders, `TelemetryConfig`, `TelemetryPerimeter`, `ComplianceProfile`, `ResidencyRegion`, `init`, `guard.otlp_providers()`, and `shutdown()` remain source-compatible, and zero third-party dependencies changed.

### Fixed

- Added an unconditional `traces_sampler(|_| 0.0)` alongside `traces_sample_rate(0.0)` in `init_sentry_client` to suppress parent-sampled Sentry transactions (for example, incoming `sentry-trace` headers with `parent_sampled = true`).
- Unconditionally stripped `contexts.trace` (`SentryContext::Trace` and case-insensitive `"trace"` context keys) across all compliance profiles in `project_sentry_event` while preserving validated W3C `tags.trace_id`.

## 0.1.0

### Added

- Initial Apache-2.0 release of `oxi-telemetry`, a pure-Rust leaf telemetry, compliance scrubbing, allowlist projection, and perimeter enforcement SDK (`default = []`, opt-in `otlp`, `sentry`, and `axum` features over `rustls` + `aws-lc-rs`).
- Orthogonal compliance profiles (`none`, `minimized`, `strict`), composable scrubbers (`secrets-default`, `strict`, `with_extensions`, `with_named_patterns`), validated `ResidencyRegion` newtype, and `TelemetryPerimeter` (`shared-infra`, `isolated` with caller-supplied `denied_hosts` and revocable `TransferDecision` approval gates).
- Strict outbound sanitization across OTLP spans/logs/metrics and Sentry events: 10-field positive allowlist projection (`ALLOWED_EVENT_FIELDS`), runtime span-name/log-body/span-event/exception-value replacement, stripped `server_name`, stripped `fingerprint` under strict compliance, and normalized exception types.
- `ServiceIdentity` with configurable `IdentityEnvNames` (defaulting to `OXI_*` and `OTEL_SERVICE_NAME`), `ProjectingStderrLayer` with active-span `trace_id` propagation, `ServiceMetrics` (active under `ComplianceProfile::None`), `record_action`, panic hook (`process.panicked`), and `TelemetryHttpLayer` with quiet `/healthz`/`/readyz` probes and 5xx repeat-failure Sentry budget guards.
- Real loopback-socket wire-byte, snapshot, OTLP/HTTP protobuf, gRPC, Sentry, and Axum integration test suites with GitHub-hosted CI, CodeQL, and attested release workflows.
