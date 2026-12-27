# Oxi Telemetry (`NDDev-Technocracy-OpenNetwork/oxi-telemetry`)

Pure-Rust fail-closed telemetry, compliance scrubbing, allowlist projection, and perimeter enforcement SDK (`Apache-2.0`).

## Commands

- `just fix` — Format all Rust sources (`cargo fmt --all`)
- `just check-hygiene` — Formatting, forbidden `unsafe`/`allow`/`expect`/TLS dependency checks, and `actionlint`
- `just check` — Hygiene, Clippy across feature combinations, strict library Clippy, `rustdoc -D warnings`, and `cargo-deny`
- `just test` — Unit and real-socket integration tests across `--no-default-features`, `otlp`, `sentry`, `axum`, and `--all-features`
- `just build` — Build all feature combinations
- `just verify` — Full CI parity (`check`, `test`, `build`, `cargo package --locked`)

## Engineering Rules

Work in a topic branch from `main` and open signed pull requests against `main`.

1. **Pure Rust 2024 & AWS-LC TLS:** `#![forbid(unsafe_code)]`, zero `#[allow(...)]` or `#[expect(...)]` in `src/`, zero `unwrap()`/`expect()`/`panic!()` in library code, and zero `openssl`, `openssl-sys`, `native-tls`, `ring`, or `rsa` in the resolved dependency graph.
2. **Fail-closed security:** Invalid custom regexes, unknown or downgraded compliance profiles, unallowlisted destinations, ambient proxy env vars on `Isolated` perimeters, and revoked `TransferDecision` entries must all fail closed before any network activity.
3. **Strict privacy boundaries:** Never leak `server_name`, raw stack-frame local variables, unapproved exception types, custom `fingerprint` entries under strict compliance, or unprojected attributes across OTLP or Sentry boundaries.
4. **Zero jurisdiction-specific hardcoding:** Keep `oxi-telemetry` generic and extensible (`Scrubber::with_named_patterns`, `IdentityEnvNames`, caller-supplied `denied_hosts`, and generic `ResidencyRegion` / `TransferDecision`).
5. **Apache-2.0 & synthetic fixtures only:** Keep all source, comments, tests, and docs in English using RFC 2606/6761 synthetic domains and placeholders. Preserve `LICENSE` and `NOTICE` and keep `cargo deny check licenses sources bans` green.
