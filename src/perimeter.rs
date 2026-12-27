use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::compliance::{ComplianceProfile, ResidencyRegion, TransferDecision};
use crate::error::PerimeterError;

/// Category of outbound telemetry destination validated by [`TelemetryPerimeter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DestinationKind {
    OtlpCollector,
    SentryIngest,
    MetricsSink,
    EgressService,
}

impl DestinationKind {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtlpCollector => "otlp-collector",
            Self::SentryIngest => "sentry-ingest",
            Self::MetricsSink => "metrics-sink",
            Self::EgressService => "egress-service",
        }
    }
}

/// Positive allowlist entry for an isolated destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedDestination {
    /// Stable identifier for this approved destination.
    pub destination_id: String,
    /// Kind of telemetry sink.
    pub kind: DestinationKind,
    /// Required URL scheme (`https` by default; `http` requires `allow_insecure_local_collector`).
    pub scheme: String,
    /// Exact canonical hostname or IP literal (no wildcards).
    pub host: String,
    /// Explicit port (`None` matches only the scheme's default port).
    pub port: Option<u16>,
    /// Verified physical/legal region where this collector or service operates.
    pub region: ResidencyRegion,
    /// Non-empty operator/provider region attestation (e.g. policy or contract reference).
    pub operator_evidence: String,
    /// Explicit project ownership binding (must equal `project_id` on `Isolated`).
    pub project_binding: Option<String>,
    /// Explicitly marks whether this endpoint terminates on a shared dev/CI hub.
    pub is_shared_hub: bool,
    /// Allows `http://` ONLY for an explicitly attested local in-perimeter collector
    /// (never inferred from `localhost`).
    pub allow_insecure_local_collector: bool,
    /// Whether this destination records or accumulates data at collection stage.
    pub performs_collection_storage: bool,
}

/// Trust perimeter governing where telemetry and egress connections may terminate.
///
/// Orthogonal to [`ComplianceProfile`]: [`Self::Isolated`] uses a strict positive allowlist
/// and never infers trust from `localhost`, DNS names, or implicit defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum TelemetryPerimeter {
    /// Shared development, CI, and operational infrastructure signals only.
    /// Permits `https://` and loopback `http://`; forbidden under [`ComplianceProfile::Strict`].
    SharedInfra,
    /// Isolated boundary with positive project, region, and destination mapping.
    Isolated {
        project_id: String,
        allowed_region: ResidencyRegion,
        allowed_destinations: Vec<AllowedDestination>,
        /// Caller-supplied hostnames or domain suffixes unconditionally blocked on this perimeter.
        #[serde(default)]
        denied_hosts: Vec<String>,
    },
}

/// Output of a successful fail-closed destination check.
///
/// Constructed exclusively by [`validate_destination`] / [`validate_destination_with_proxy_env`].
/// Any embedded credentials (such as Sentry DSN keys) are stripped from [`Self::canonical_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidatedDestination {
    /// Destination category verified by the perimeter check.
    pub kind: DestinationKind,
    /// Normalized URL with username/password credentials stripped for safe display/logging.
    pub canonical_url: String,
    /// Validated lowercase host.
    pub host: String,
    /// Effective port.
    pub port: u16,
    /// Scheme (`https` or attested `http`).
    pub scheme: String,
    /// Resolved region (always present on [`TelemetryPerimeter::Isolated`]).
    pub region: Option<ResidencyRegion>,
}

#[cfg(feature = "otlp")]
impl ValidatedDestination {
    pub(crate) fn with_canonical_url(&self, canonical_url: String) -> Self {
        Self {
            kind: self.kind,
            canonical_url,
            host: self.host.clone(),
            port: self.port,
            scheme: self.scheme.clone(),
            region: self.region.clone(),
        }
    }
}

fn redacted_canonical_url(parsed: &Url) -> Result<String, PerimeterError> {
    let mut sanitized = parsed.clone();
    if !sanitized.username().is_empty() && sanitized.set_username("").is_err() {
        return Err(PerimeterError::InvalidEndpoint {
            kind: "url",
            reason: "failed to strip username from destination URL".to_owned(),
        });
    }
    if sanitized.password().is_some() && sanitized.set_password(None).is_err() {
        return Err(PerimeterError::InvalidEndpoint {
            kind: "url",
            reason: "failed to strip password from destination URL".to_owned(),
        });
    }
    Ok(sanitized.to_string())
}

const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

fn matches_denied_host(host: &str, denied_hosts: &[String]) -> Result<bool, PerimeterError> {
    let target = host.trim().trim_end_matches('.').to_ascii_lowercase();
    for entry in denied_hosts {
        let normalized = entry
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(PerimeterError::MissingAttestation(
                "Isolated.denied_hosts contains an empty host entry".to_owned(),
            ));
        }
        if target == normalized || target.ends_with(&format!(".{normalized}")) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") || h.ends_with(".localhost") {
        return true;
    }
    h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn effective_port(url: &Url) -> Option<u16> {
    url.port_or_known_default()
}

/// Validates a destination URL against both [`TelemetryPerimeter`] and [`ComplianceProfile`].
///
/// Fails closed on:
/// - malformed URLs or embedded credentials in non-Sentry URLs,
/// - [`TelemetryPerimeter::SharedInfra`] combined with [`ComplianceProfile::Strict`],
/// - unapproved proxy env vars on [`TelemetryPerimeter::Isolated`],
/// - caller-supplied `denied_hosts` or `is_shared_hub` destinations on [`TelemetryPerimeter::Isolated`],
/// - implicit `localhost` / loopback trust without an explicit positive allowlist entry,
/// - region mismatches lacking an active, non-revoked [`TransferDecision`].
pub fn validate_destination(
    perimeter: &TelemetryPerimeter,
    compliance: ComplianceProfile,
    raw_url: &str,
    kind: DestinationKind,
    transfer_decisions: &[TransferDecision],
) -> Result<ValidatedDestination, PerimeterError> {
    validate_destination_with_proxy_env(
        perimeter,
        compliance,
        raw_url,
        kind,
        transfer_decisions,
        |var| std::env::var(var).ok(),
    )
}

/// Same as [`validate_destination`] with an injectable environment lookup for deterministic testing.
pub fn validate_destination_with_proxy_env<F>(
    perimeter: &TelemetryPerimeter,
    compliance: ComplianceProfile,
    raw_url: &str,
    kind: DestinationKind,
    transfer_decisions: &[TransferDecision],
    env_lookup: F,
) -> Result<ValidatedDestination, PerimeterError>
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(PerimeterError::InvalidEndpoint {
            kind: kind.as_str(),
            reason: "endpoint URL is empty".to_owned(),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|_| PerimeterError::InvalidEndpoint {
        kind: kind.as_str(),
        reason: "URL could not be parsed".to_owned(),
    })?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "http") {
        return Err(PerimeterError::InvalidEndpoint {
            kind: kind.as_str(),
            reason: format!("unsupported scheme '{scheme}'; expected https or http"),
        });
    }

    if kind != DestinationKind::SentryIngest
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        return Err(PerimeterError::InvalidEndpoint {
            kind: kind.as_str(),
            reason: "embedded credentials in endpoint URL are forbidden".to_owned(),
        });
    }

    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| PerimeterError::InvalidEndpoint {
            kind: kind.as_str(),
            reason: "URL must include a host".to_owned(),
        })?;

    let port = effective_port(&parsed).ok_or_else(|| PerimeterError::InvalidEndpoint {
        kind: kind.as_str(),
        reason: "URL has no determinable port".to_owned(),
    })?;

    match perimeter {
        TelemetryPerimeter::SharedInfra => {
            if compliance == ComplianceProfile::Strict {
                return Err(PerimeterError::ResidencyViolation {
                    host,
                    destination_region: "shared-infra".to_owned(),
                    reason: format!(
                        "strict compliance profile '{}' cannot use SharedInfra perimeter; use Isolated with explicit in-region destinations",
                        compliance.as_str()
                    ),
                });
            }
            if scheme == "http" && !is_loopback_host(&host) {
                return Err(PerimeterError::InsecureDestination {
                    host,
                    reason: "non-loopback http:// endpoints are forbidden on SharedInfra"
                        .to_owned(),
                });
            }
            Ok(ValidatedDestination {
                kind,
                canonical_url: redacted_canonical_url(&parsed)?,
                host,
                port,
                scheme,
                region: None,
            })
        }
        TelemetryPerimeter::Isolated {
            project_id,
            allowed_region,
            allowed_destinations,
            denied_hosts,
        } => {
            if project_id.trim().is_empty() {
                return Err(PerimeterError::MissingAttestation(
                    "Isolated.project_id must be non-empty".to_owned(),
                ));
            }

            // Reject ambient proxy overrides that could silently reroute isolated telemetry off-perimeter.
            for var in PROXY_ENV_VARS {
                if let Some(val) = env_lookup(var)
                    && !val.trim().is_empty()
                {
                    return Err(PerimeterError::ProxyViolation {
                        source_var: var,
                        reason: "ambient proxy environment overrides are forbidden on Isolated perimeters".to_owned(),
                    });
                }
            }

            // Explicitly reject caller-supplied denied hosts before allowlist matching.
            if matches_denied_host(&host, denied_hosts)? {
                return Err(PerimeterError::SharedHubForbidden {
                    project_id: project_id.clone(),
                    host,
                });
            }

            // Positive allowlist match ONLY: never infer trust from localhost or blacklists.
            let matched = allowed_destinations
                .iter()
                .find(|entry| {
                    entry.kind == kind
                        && entry.scheme.eq_ignore_ascii_case(&scheme)
                        && entry.host.eq_ignore_ascii_case(&host)
                        && entry
                            .port
                            .unwrap_or_else(|| if scheme == "https" { 443 } else { 80 })
                            == port
                })
                .ok_or_else(|| PerimeterError::DestinationNotAllowlisted {
                    project_id: project_id.clone(),
                    kind: kind.as_str(),
                    host: host.clone(),
                })?;

            if matched.is_shared_hub {
                return Err(PerimeterError::SharedHubForbidden {
                    project_id: project_id.clone(),
                    host,
                });
            }
            if matched.operator_evidence.trim().is_empty() {
                return Err(PerimeterError::MissingAttestation(format!(
                    "destination '{}' is missing operator_evidence",
                    matched.destination_id
                )));
            }
            if matched.project_binding.as_deref() != Some(project_id.as_str()) {
                return Err(PerimeterError::MissingAttestation(format!(
                    "destination '{}' project_binding does not match project_id '{project_id}'",
                    matched.destination_id
                )));
            }
            if scheme == "http" && !matched.allow_insecure_local_collector {
                return Err(PerimeterError::InsecureDestination {
                    host,
                    reason: "http:// destination requires explicit allow_insecure_local_collector attestation (localhost is never implicitly trusted)".to_owned(),
                });
            }

            // Enforce region match unless backed by an active non-revoked TransferDecision.
            enforce_residency_and_transfer(allowed_region, matched, &host, transfer_decisions)?;

            Ok(ValidatedDestination {
                kind,
                canonical_url: redacted_canonical_url(&parsed)?,
                host,
                port,
                scheme,
                region: Some(matched.region.clone()),
            })
        }
    }
}

fn enforce_residency_and_transfer(
    allowed_region: &ResidencyRegion,
    destination: &AllowedDestination,
    host: &str,
    transfer_decisions: &[TransferDecision],
) -> Result<(), PerimeterError> {
    if &destination.region == allowed_region {
        return Ok(());
    }

    // Out-of-region destination on an Isolated perimeter: inspect ALL matching decisions so any
    // revoked decision always denies the transfer (never short-circuit on an earlier grant).
    let matching: Vec<&TransferDecision> = transfer_decisions
        .iter()
        .filter(|d| {
            d.destination_host.eq_ignore_ascii_case(host)
                && d.destination_region == destination.region
        })
        .collect();
    if matching.is_empty() {
        return Err(PerimeterError::ResidencyViolation {
            host: host.to_owned(),
            destination_region: destination.region.to_string(),
            reason: format!(
                "destination region '{}' does not match Isolated allowed_region '{}' and no TransferDecision authorizes it",
                destination.region, allowed_region
            ),
        });
    }
    if let Some(revoked) = matching.iter().find(|d| d.revoked) {
        return Err(PerimeterError::ResidencyViolation {
            host: host.to_owned(),
            destination_region: destination.region.to_string(),
            reason: format!(
                "transfer decision '{}' is revoked (revocation overrides any prior grant)",
                revoked.decision_id
            ),
        });
    }
    let mut last_err = None;
    for decision in matching {
        match decision.validate_for(
            host,
            &destination.region,
            destination.performs_collection_storage,
        ) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
    }
    Err(
        last_err.unwrap_or_else(|| PerimeterError::ResidencyViolation {
            host: host.to_owned(),
            destination_region: destination.region.to_string(),
            reason: "no valid TransferDecision matched destination".to_owned(),
        }),
    )
}
