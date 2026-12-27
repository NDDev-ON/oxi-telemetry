# Contributing to `oxi-telemetry`

Thank you for contributing to `oxi-telemetry`. All contributions are accepted under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Prerequisites

- Stable Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`rustfmt`, `clippy`).
- `just`, `cargo-deny`, `gitleaks`, and `actionlint` for full local CI parity.

## Engineering Rules

1. **Pure Rust 2024 & AWS-LC TLS:** Zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]` in `src/`, zero `unwrap()`/`expect()`/`panic!()` in library code, and zero `openssl`, `openssl-sys`, `native-tls`, `ring`, or `rsa` in the resolved dependency graph.
2. **Fail-closed defaults:** Unknown profiles, scrub downgrades, invalid custom regexes, unallowlisted destinations, ambient proxy overrides on isolated perimeters, and revoked transfer decisions must always fail closed.
3. **Real-socket tests & synthetic fixtures:** Integration tests must exercise real loopback TCP sockets and real OTLP/Sentry/Axum pipelines using neutral synthetic fixtures (RFC 2606/6761 domains such as `example.invalid` and `tenant-a.example`).
4. **License & attribution hygiene:** Preserve `LICENSE`, `NOTICE`, and verify `cargo deny check licenses sources bans` stays green.
5. **Signed commits & PRs:** Sign commits (`git commit -S`), use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`), and keep `just verify` green.
