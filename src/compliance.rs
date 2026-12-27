use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{PerimeterError, TelemetryError};
use crate::scrub::ScrubProfile;

/// Orthogonal compliance profile selector.
///
/// Placement and trust perimeter are configured separately via [`crate::TelemetryPerimeter`];
/// unknown or conflicting combinations fail closed at configuration time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceProfile {
    /// Standard operational telemetry: secret redaction applies, while non-strict projection,
    /// `ServiceMetrics`, OTel semantic attributes, and trace-link IDs are permitted.
    None,
    /// Strict 10-field allowlist projection (`ALLOWED_EVENT_FIELDS`), runtime span-name, log-body,
    /// span-event, exception-value, and message replacement, zero `server_name`/exception-type/
    /// `fingerprint` leakage, and `ScrubProfile::SecretsDefault` minimum scrubbing.
    Minimized,
    /// Everything in [`Self::Minimized`] plus mandatory [`ScrubProfile::Strict`] (cannot downgrade),
    /// free-text denial everywhere, and mandatory [`crate::TelemetryPerimeter::Isolated`] when
    /// network export is enabled.
    Strict,
}

impl ComplianceProfile {
    /// Canonical kebab-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimized => "minimized",
            Self::Strict => "strict",
        }
    }

    /// Minimum mandatory [`ScrubProfile`] required by this compliance profile.
    #[must_use]
    pub const fn minimum_scrub_profile(self) -> ScrubProfile {
        match self {
            Self::None | Self::Minimized => ScrubProfile::SecretsDefault,
            Self::Strict => ScrubProfile::Strict,
        }
    }

    /// Whether positive allowlist projection must drop all non-approved fields before export.
    #[must_use]
    pub const fn requires_strict_projection(self) -> bool {
        match self {
            Self::None => false,
            Self::Minimized | Self::Strict => true,
        }
    }

    /// Validates that an explicitly chosen [`ScrubProfile`] does not downgrade this compliance profile.
    pub fn validate_scrub_profile(
        self,
        chosen: ScrubProfile,
    ) -> Result<ScrubProfile, TelemetryError> {
        match (self, chosen) {
            (Self::Strict, ScrubProfile::SecretsDefault) => Err(TelemetryError::InvalidCompliance(
                "strict compliance cannot be downgraded to secrets-default scrubbing".to_owned(),
            )),
            _ => Ok(chosen),
        }
    }
}

impl fmt::Display for ComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ComplianceProfile {
    type Err = TelemetryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "minimized" => Ok(Self::Minimized),
            "strict" => Ok(Self::Strict),
            other => Err(TelemetryError::InvalidCompliance(format!(
                "unknown compliance profile '{other}'; expected one of: none, minimized, strict"
            ))),
        }
    }
}

/// Validated residency region identifier (`[a-z0-9][a-z0-9._-]{0,31}`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ResidencyRegion(String);

impl ResidencyRegion {
    /// Validates and constructs a [`ResidencyRegion`] matching `[a-z0-9][a-z0-9._-]{0,31}`.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, TelemetryError> {
        let trimmed = raw.as_ref().trim();
        if !is_valid_region_code(trimmed) {
            return Err(TelemetryError::InvalidCompliance(format!(
                "invalid residency region '{trimmed}'; expected [a-z0-9][a-z0-9._-]{{0,31}}"
            )));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Canonical region identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for ResidencyRegion {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ResidencyRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResidencyRegion {
    type Err = TelemetryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl<'de> Deserialize<'de> for ResidencyRegion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
}

fn is_valid_region_code(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    raw.len() <= 32
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Generic cross-border transfer approval authorizing an explicit out-of-region destination
/// under [`crate::TelemetryPerimeter::Isolated`].
///
/// Any revoked decision for a `(destination_host, destination_region)` pair overrides all prior
/// approvals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDecision {
    /// Auditable internal decision reference identifier.
    pub decision_id: String,
    /// Declared operational or processing purpose.
    pub purpose: String,
    /// Policy, governance, or authority reference authorizing this transfer.
    pub authority_ref: String,
    /// Target destination region authorized by this decision.
    pub destination_region: ResidencyRegion,
    /// Exact destination host authorized by this decision.
    pub destination_host: String,
    /// Whether approval has been granted and cleared.
    pub approved: bool,
    /// Set to `true` when withdrawn, restricted, or expired; revocation always overrides grants.
    pub revoked: bool,
    /// Whether this decision permits endpoints that perform collection-stage storage.
    pub allows_collection_storage: bool,
}

impl TransferDecision {
    /// Validates this transfer decision against a concrete host, region, and collection-stage flag.
    pub fn validate_for(
        &self,
        host: &str,
        region: &ResidencyRegion,
        performs_collection_storage: bool,
    ) -> Result<(), PerimeterError> {
        if self.revoked {
            return Err(PerimeterError::ResidencyViolation {
                host: host.to_owned(),
                destination_region: region.to_string(),
                reason: format!("transfer decision '{}' is revoked", self.decision_id),
            });
        }
        if self.decision_id.trim().is_empty()
            || self.purpose.trim().is_empty()
            || self.authority_ref.trim().is_empty()
        {
            return Err(PerimeterError::ResidencyViolation {
                host: host.to_owned(),
                destination_region: region.to_string(),
                reason:
                    "transfer decision requires non-empty decision_id, purpose, and authority_ref"
                        .to_owned(),
            });
        }
        if !self.destination_host.eq_ignore_ascii_case(host) || &self.destination_region != region {
            return Err(PerimeterError::ResidencyViolation {
                host: host.to_owned(),
                destination_region: region.to_string(),
                reason: format!(
                    "transfer decision '{}' does not match host '{host}' and region '{region}'",
                    self.decision_id
                ),
            });
        }
        if !self.approved {
            return Err(PerimeterError::ResidencyViolation {
                host: host.to_owned(),
                destination_region: region.to_string(),
                reason: format!("transfer decision '{}' is not approved", self.decision_id),
            });
        }
        if performs_collection_storage && !self.allows_collection_storage {
            return Err(PerimeterError::ResidencyViolation {
                host: host.to_owned(),
                destination_region: region.to_string(),
                reason: "transfer decision does not authorize collection-stage storage on out-of-region destination".to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residency_region_validates_bounds_and_serde() {
        for valid in ["region-a", "eu-central-1", "us_east.1", "r0"] {
            let parsed = ResidencyRegion::new(valid).expect("valid region");
            assert_eq!(parsed.as_str(), valid);
            let roundtrip: ResidencyRegion =
                serde_json::from_str(&serde_json::to_string(&parsed).expect("ser")).expect("de");
            assert_eq!(roundtrip, parsed);
        }

        for invalid in [
            "",
            "   ",
            "UPPER",
            "-leading-dash",
            ".leading-dot",
            "has space",
            "region/slash",
            "a12345678901234567890123456789012",
        ] {
            assert!(
                ResidencyRegion::new(invalid).is_err(),
                "'{invalid}' must fail"
            );
            let quoted = serde_json::to_string(invalid).expect("quote");
            assert!(
                serde_json::from_str::<ResidencyRegion>(&quoted).is_err(),
                "deserializing '{invalid}' must fail closed"
            );
        }
    }
}
