# oxi-telemetry

[![CI](https://github.com/NDDev-ON/oxi-telemetry/actions/workflows/ci.yaml/badge.svg)](https://github.com/NDDev-ON/oxi-telemetry/actions/workflows/ci.yaml)
[![CodeQL](https://github.com/NDDev-ON/oxi-telemetry/actions/workflows/codeql.yaml/badge.svg)](https://github.com/NDDev-ON/oxi-telemetry/actions/workflows/codeql.yaml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Pure-Rust, fail-closed telemetry, compliance scrubbing, allowlist projection, and egress perimeter enforcement SDK.

Licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Design Principles

- **Pure leaf library with opt-in features (`default = []`):** Zero database, OpenSSL, or `native-tls` dependencies. OTLP (`otlp`), Sentry (`sentry`), and Axum/Tower HTTP middleware (`axum`) are strictly opt-in Cargo features backed exclusively by `rustls` + `aws-lc-rs`.
- **Fail-closed compliance & scrubbing:** Three orthogonal compliance profiles (`none`, `minimized`, `strict`) paired with composable scrub profiles (`secrets-default`, `strict`) and fail-closed custom regex extensions (`Scrubber::with_extensions`, `Scrubber::with_named_patterns`). Unknown profiles, downgrades, and malformed patterns stop initialization before any socket opens.
- **10-field positive allowlist projection:** Under `minimized` and `strict`, outbound spans, logs, metrics, and Sentry events drop unapproved attributes and keep only bounded values from `ALLOWED_EVENT_FIELDS`. Runtime span names, log bodies, span events, and Sentry exception messages are replaced; `server_name`, custom `fingerprint` entries, raw stack locals, and unapproved exception types never leave.
- **Fail-closed egress perimeter (`SharedInfra` / `Isolated`):** Isolated deployments require a positive destination allowlist with explicit region, operator attestation, and project binding, block ambient proxy environment overrides and caller-supplied `denied_hosts`, never implicitly trust `localhost`, and require an active non-revoked `TransferDecision` for cross-region destinations.
- **Single-number request correlation & Sentry budget protection:** HTTP middleware correlates W3C `traceparent`, `x-request-id`, OTLP spans/logs, and stderr lines under one trace ID, keeps `/healthz` and `/readyz` probes quiet, marks 5xx spans as errors, and caps repeated 5xx Sentry events per failure run (`REPEAT_QUIET`).

## Cargo Features

| Feature | Provides |
|---|---|
| `default = []` | `ComplianceProfile`, `ResidencyRegion`, `TransferDecision`, `ScrubProfile`, `Scrubber` (including standard GenAI content/session redaction and nonnegative integer token counters), `AllowlistProjection`, `TelemetryPerimeter`, `ProjectingStderrLayer`, `trace_context` (`TraceParent`, `TraceContextHeaders`, `parse_traceparent_trace_id`, `sanitize_request_id`), `ServiceIdentity`, `IdentityEnvNames`, `ServiceMetrics` (no-op without `otlp`), `record_action`, panic hook, and AWS-LC `rustls` helpers (`ClientTlsOptions`, `ClientTlsIdentity`). |
| `otlp` | OTLP/HTTP binary protobuf (`http/protobuf`) and OTLP/gRPC (`grpc`) exporters over AWS-LC TLS, empty-base `Resource`, `ProjectingSpanProcessor` (bounded sanitized span links under `none`, strip-all under `minimized`/`strict`), `ProjectingLogProcessor`, `ProjectingMetricExporter`, `build_allowlist_metric_view`, `TraceParent` OTLP span parent/extract/link helpers, `ServiceMetrics` recording (`ComplianceProfile::None` only), and partial-success accounting. |
| `sentry` | Hardened AWS-LC Sentry transport (`.no_proxy()`, no redirects), mandatory `project_sentry_event` and `project_sentry_breadcrumb` hooks, modular `BreadcrumbLayer` + `ErrorLayer` (excluding SDK export failures and `process.panicked`), and Sentry Crons check-in helper. |
| `axum` | `TelemetryHttpLayer` / `TelemetryHttpService` with `MatchedPath` route templates, W3C `traceparent` / `x-request-id`, probe silence (`/healthz`, `/readyz`), 5xx error classification (`ErrorCategory`), and repeat-failure budget guard (`REPEAT_QUIET`). |

## Compliance & Scrubbing Profiles

| `ComplianceProfile` | Minimum `ScrubProfile` | Outbound Projection | Perimeter Rule |
|---|---|---|---|
| `none` | `secrets-default` | Secret & standard GenAI content/session redaction; exact allowlisted nonnegative integer GenAI token counters, up to `MAX_SANITIZED_SPAN_LINKS` valid attribute-free trace links, `ServiceMetrics`, and OTel semantic attributes permitted | `SharedInfra` or `Isolated` |
| `minimized` | `secrets-default` | Strict 10-field allowlist; all `span.links` stripped; runtime span names, log bodies, span events, and exception values replaced; zero `server_name`/`fingerprint` | `SharedInfra` or `Isolated` |
| `strict` | `strict` (cannot downgrade) | Everything in `minimized` plus strict scrubbing (IPv6, international phones, PANs, NFKC/confusable normalization) and free-text denial everywhere | Mandatory `Isolated` when network export is enabled |

Transport-agnostic W3C `traceparent` helpers in `trace_context` (`TraceParent::parse`, duplicate-rejecting `TraceParent::extract_unique` over string or UTF-8 byte metadata entries, and `otlp`-gated `SpanContext` / `tracing::Span` helpers) work without the `axum` feature and never import `tracestate`, `baggage`, or credentials. Standard OpenTelemetry GenAI content, reference, and session keys (`GENAI_SENSITIVE_EXACT_KEYS`, `GENAI_SENSITIVE_KEY_PREFIXES`, including `[._:/-]` separator variants) are redacted unconditionally alongside standard secret tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_`, `AIza`, `SCRAM-SHA-256$`, `Proxy-Authorization`, `credential`, `session_id`), while only the exact closed allowlist of nonnegative integer token counters (`GENAI_NUMERIC_TOKEN_COUNTER_KEYS` and legacy aliases, overridable via `extra_scrub_keys`) passes under `ComplianceProfile::None` (emit span attributes as `i64` so `tracing-opentelemetry` records integer wire values; structured key scrubbing under `none` does not guarantee redaction of arbitrary unkeyed free text — use `minimized` or `strict` for positive allowlist projection). Downstream applications with jurisdiction-specific redaction requirements can layer custom keys and named replacement regexes via `Scrubber::with_extensions` or `Scrubber::with_named_patterns` and supply custom environment variable names via `TelemetryConfig::identity_env_names` (`IdentityEnvNames`).

## Quick Start

```rust,no_run
use oxi_telemetry::{
    ComplianceProfile, ResidencyRegion, TelemetryConfig, TelemetryPerimeter,
};

fn main() -> Result<(), oxi_telemetry::TelemetryError> {
    let region = ResidencyRegion::new("region-a")?;
    let config = TelemetryConfig::offline(
        "orders-api",
        ComplianceProfile::Strict,
        TelemetryPerimeter::Isolated {
            project_id: "tenant-a".to_owned(),
            allowed_region: region,
            allowed_destinations: Vec::new(),
            denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
        },
    );

    let guard = oxi_telemetry::init(&config)?;
    guard.install_panic_hook();
    Ok(())
}
```

## Optional Custom CA Roots & Client mTLS

By default, `oxi-telemetry` uses `rustls` + `aws-lc-rs` with `webpki-roots` and no client certificate. For private PKI collectors or mTLS-enforced OTLP endpoints (`http/protobuf` or `grpc`), configure `ClientTlsOptions` and zeroized `ClientTlsIdentity` on `OtlpConfig`:

```rust,no_run
use oxi_telemetry::{ClientTlsIdentity, OtlpConfig};

fn configure_mtls_otlp(
    ca_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
) -> OtlpConfig {
    let identity = ClientTlsIdentity::from_pem(client_cert_pem, client_key_pem);
    OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
        .with_only_custom_ca_pem(ca_pem)
        .with_client_identity(identity)
}
```

`OtlpConfig::from_env()` also honors the standard OpenTelemetry TLS file environment variables:

- `OTEL_EXPORTER_OTLP_CERTIFICATE` — path to a custom PEM CA bundle, replacing `webpki-roots` with exclusive custom-CA trust (`replace_webpki_roots = true`) per the OpenTelemetry exporter specification. Use `ClientTlsOptions::with_custom_ca_pem` or `with_custom_ca_file` programmatically when additive trust alongside `webpki-roots` is explicitly desired.
- `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE` and `OTEL_EXPORTER_OTLP_CLIENT_KEY` — paths to the client mTLS certificate chain and private key PEM files (both must be set together).

All PEM bundles, certificate chains (including intermediate X.509 certificates), private keys, and cert/key pairs are validated fail-closed before any network activity; configuring custom TLS options against plaintext `http://` destinations also fails closed. File reads are capped at 1 MiB (`MAX_TLS_PEM_FILE_BYTES`), non-key PEM blocks (such as `EC PARAMETERS`) and encrypted private keys (`ENCRYPTED PRIVATE KEY`) are rejected, `Debug` output redacts key material, and drop-zeroing applies to `oxi-telemetry`'s owned `ClientTlsIdentity` buffer and `aws-lc-rs` key loading (upstream `tonic` copies PEM bytes internally when constructing gRPC TLS identities).

## Development Commands

Install the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) along with `just`, `cargo-deny`, `gitleaks`, and `actionlint`.

```sh
just fix            # Format Rust sources
just check-hygiene  # Formatting, forbidden attributes/unsafe/TLS checks, workflow lint
just check          # Hygiene, Clippy across feature matrix, rustdoc, cargo-deny
just test           # Unit and real loopback-socket integration tests across all features
just build          # Build all feature combinations
just verify         # Full local CI parity (check, test, build, package)
```

## Security & License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Licensed exclusively under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)).
