# oxi-telemetry

[![CI](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-telemetry/actions/workflows/ci.yaml/badge.svg)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-telemetry/actions/workflows/ci.yaml)
[![CodeQL](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-telemetry/actions/workflows/codeql.yaml/badge.svg)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-telemetry/actions/workflows/codeql.yaml)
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
| `default = []` | `ComplianceProfile`, `ResidencyRegion`, `TransferDecision`, `ScrubProfile`, `Scrubber`, `AllowlistProjection`, `TelemetryPerimeter`, `ProjectingStderrLayer`, `ServiceIdentity`, `IdentityEnvNames`, `ServiceMetrics` (no-op without `otlp`), `record_action`, panic hook, and AWS-LC `rustls` helpers. |
| `otlp` | OTLP/HTTP binary protobuf (`http/protobuf`) and OTLP/gRPC (`grpc`) exporters over AWS-LC TLS, empty-base `Resource`, `ProjectingSpanProcessor`, `ProjectingLogProcessor`, `ProjectingMetricExporter`, `build_allowlist_metric_view`, `ServiceMetrics` recording (`ComplianceProfile::None` only), and partial-success accounting. |
| `sentry` | Hardened AWS-LC Sentry transport (`.no_proxy()`, no redirects), mandatory `project_sentry_event` and `project_sentry_breadcrumb` hooks, modular `BreadcrumbLayer` + `ErrorLayer` (excluding SDK export failures and `process.panicked`), and Sentry Crons check-in helper. |
| `axum` | `TelemetryHttpLayer` / `TelemetryHttpService` with `MatchedPath` route templates, W3C `traceparent` / `x-request-id`, probe silence (`/healthz`, `/readyz`), 5xx error classification (`ErrorCategory`), and repeat-failure budget guard (`REPEAT_QUIET`). |

## Compliance & Scrubbing Profiles

| `ComplianceProfile` | Minimum `ScrubProfile` | Outbound Projection | Perimeter Rule |
|---|---|---|---|
| `none` | `secrets-default` | Secret redaction; trace-link IDs, `ServiceMetrics`, and OTel semantic attributes permitted | `SharedInfra` or `Isolated` |
| `minimized` | `secrets-default` | Strict 10-field allowlist; runtime span names, log bodies, span events, and exception values replaced; zero `server_name`/`fingerprint` | `SharedInfra` or `Isolated` |
| `strict` | `strict` (cannot downgrade) | Everything in `minimized` plus strict scrubbing (IPv6, international phones, PANs, NFKC/confusable normalization) and free-text denial everywhere | Mandatory `Isolated` when network export is enabled |

Downstream applications with jurisdiction-specific redaction requirements can layer custom keys and named replacement regexes via `Scrubber::with_extensions` or `Scrubber::with_named_patterns` and supply custom environment variable names via `TelemetryConfig::identity_env_names` (`IdentityEnvNames`).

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
