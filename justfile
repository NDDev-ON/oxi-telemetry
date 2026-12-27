set shell := ["bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# Format all Rust sources
fix:
    cargo fmt --all

# Offline formatting, forbidden pattern, TLS dependency, and workflow checks
check-hygiene:
    cargo fmt --all -- --check
    @if grep -rnE '#!?\[\s*(allow|expect)\(' src/; then echo "FAIL: allow/expect attributes are forbidden in src/" >&2; exit 1; fi
    @if grep -rnE '\bunsafe\b' src/ tests/; then echo "FAIL: forbidden unsafe keyword found" >&2; exit 1; fi
    @if [ -f Cargo.lock ] && grep -qE '^name = "(openssl|openssl-sys|native-tls)"' Cargo.lock; then echo "FAIL: forbidden OpenSSL or native-tls dependency found in Cargo.lock" >&2; exit 1; fi
    @if command -v actionlint >/dev/null 2>&1; then actionlint -color=false; fi
    @echo "CHECK_HYGIENE_OK"

# Full static checks across feature matrix
check: check-hygiene
    @if cargo tree --all-features --target all --locked | grep -qE '\b(openssl|openssl-sys|native-tls|ring|rsa) v'; then echo "FAIL: forbidden TLS/crypto dependency resolved in cargo tree" >&2; exit 1; fi
    cargo clippy --all-targets --no-default-features --locked -- -D warnings
    cargo clippy --all-targets --features otlp --locked -- -D warnings
    cargo clippy --all-targets --features sentry --locked -- -D warnings
    cargo clippy --all-targets --features axum --locked -- -D warnings
    cargo clippy --all-targets --all-features --locked -- -D warnings
    cargo clippy --lib --all-features --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic
    RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps --locked
    @if command -v cargo-deny >/dev/null 2>&1; then cargo deny check licenses sources bans; fi

# Run unit and integration tests across the feature matrix
test:
    cargo test --no-default-features --locked
    cargo test --features otlp --locked
    cargo test --features sentry --locked
    cargo test --features axum --locked
    cargo test --all-features --locked

# Run a single integration test target
[positional-arguments]
test-one test_name *args:
    cargo test --all-features --test {{ test_name }} --locked -- "$@"

# Build crate across feature combinations
build:
    cargo build --no-default-features --locked
    cargo build --all-features --locked

# Full verification suite matching CI
verify: check test build
    cargo package --locked
