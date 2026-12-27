use thiserror::Error;

/// Errors emitted by `oxi-telemetry` configuration, scrubbing, TLS, and perimeter guards.
#[derive(Debug, Error)]
pub enum TelemetryError {
    /// Failed to compile a custom or built-in scrubbing regex pattern.
    #[error("scrubbing pattern error: {0}")]
    Scrub(#[from] ScrubError),

    /// Compliance profile, region code, or scrub profile is unknown or conflicting.
    #[error("invalid compliance configuration: {0}")]
    InvalidCompliance(String),

    /// Destination or perimeter validation failed closed.
    #[error("telemetry perimeter denied destination: {0}")]
    Perimeter(#[from] PerimeterError),

    /// TLS provider initialization or client config construction failed.
    #[error("TLS configuration error: {0}")]
    Tls(#[from] TlsError),

    /// Exporter or subscriber initialization error.
    #[error("telemetry initialization error: {0}")]
    Init(String),
}

/// Scrubbing compilation errors.
#[derive(Debug, Error)]
pub enum ScrubError {
    /// Caller supplied an invalid regular expression.
    #[error("invalid custom scrub regex pattern '{pattern}': {source}")]
    InvalidPattern {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    /// Caller supplied an invalid replacement placeholder for a custom scrub pattern.
    #[error("invalid replacement placeholder for custom scrub pattern '{pattern}': {reason}")]
    InvalidReplacement { pattern: String, reason: String },

    /// Internal built-in pattern compilation failure.
    #[error("internal scrub pattern '{name}' failed to compile: {detail}")]
    InternalPattern { name: &'static str, detail: String },
}

/// Perimeter and cross-region destination validation errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PerimeterError {
    /// Endpoint URL could not be parsed or lacks a host.
    #[error("invalid endpoint URL for {kind}: {reason}")]
    InvalidEndpoint { kind: &'static str, reason: String },

    /// Destination is not positively allowlisted for an isolated perimeter.
    #[error(
        "destination '{host}' ({kind}) is not positively allowlisted for project '{project_id}'"
    )]
    DestinationNotAllowlisted {
        project_id: String,
        kind: &'static str,
        host: String,
    },

    /// Shared hub or explicitly denied host was rejected on an isolated perimeter.
    #[error("shared hub or denied host '{host}' is forbidden on Isolated perimeter '{project_id}'")]
    SharedHubForbidden { project_id: String, host: String },

    /// Insecure HTTP or implicit loopback trust was rejected.
    #[error("insecure scheme or unattested loopback destination '{host}' rejected: {reason}")]
    InsecureDestination { host: String, reason: String },

    /// Proxy environment override or proxy URL violates perimeter isolation.
    #[error("unapproved proxy configuration detected in {source_var}: {reason}")]
    ProxyViolation {
        source_var: &'static str,
        reason: String,
    },

    /// Destination region violates active residency or cross-region transfer rules.
    #[error(
        "residency/transfer policy denied destination '{host}' in region '{destination_region}': {reason}"
    )]
    ResidencyViolation {
        host: String,
        destination_region: String,
        reason: String,
    },

    /// Required operator or project binding metadata is missing.
    #[error("incomplete perimeter attestation: {0}")]
    MissingAttestation(String),
}

/// TLS provider installation and client configuration errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Another non-AWS-LC process-wide rustls CryptoProvider was already installed.
    #[error("a non-AWS-LC rustls CryptoProvider is already installed as the process default")]
    UnexpectedIncumbentProvider,

    /// Failed to construct an explicit AWS-LC rustls ClientConfig.
    #[error("failed to build AWS-LC rustls ClientConfig: {0}")]
    ClientConfigBuild(String),
}
