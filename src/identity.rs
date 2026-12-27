//! Service identity: name, build, deployment slot, release digest, and environment.
//!
//! [`crate::init`] resolves this once at startup. Values explicitly set on
//! [`crate::TelemetryConfig`] win over environment variables (except [`OTEL_SERVICE_NAME`], which
//! overrides the configured service alias when valid). Unset fields default to [`UNKNOWN`].

use serde::{Deserialize, Serialize};

use crate::projection::{DeploymentSlot, validate_release_digest, validate_service_alias};

/// Default environment variable holding the release digest of the running deployment.
pub const OXI_RELEASE_DIGEST: &str = "OXI_RELEASE_DIGEST";
/// Default environment variable holding the deployment slot (`blue`, `green`, etc.).
pub const OXI_DEPLOYMENT_SLOT: &str = "OXI_DEPLOYMENT_SLOT";
/// Default environment variable holding the deployment environment (`production`, `staging`, `development`).
pub const OXI_ENVIRONMENT: &str = "OXI_ENVIRONMENT";
/// Standard OpenTelemetry environment variable holding the service name.
pub const OTEL_SERVICE_NAME: &str = "OTEL_SERVICE_NAME";
/// Placeholder emitted for any identity field that was not configured or supplied.
pub const UNKNOWN: &str = "unknown";

/// Configurable environment variable names read once during [`crate::init`] to resolve
/// [`ServiceIdentity`].
///
/// Defaults to [`OTEL_SERVICE_NAME`], [`OXI_DEPLOYMENT_SLOT`], [`OXI_RELEASE_DIGEST`], and
/// [`OXI_ENVIRONMENT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityEnvNames {
    /// Environment variable overriding the service name (default: [`OTEL_SERVICE_NAME`]).
    pub service_name: String,
    /// Environment variable providing the deployment slot (default: [`OXI_DEPLOYMENT_SLOT`]).
    pub deployment_slot: String,
    /// Environment variable providing the release digest (default: [`OXI_RELEASE_DIGEST`]).
    pub release_digest: String,
    /// Environment variable providing the deployment environment (default: [`OXI_ENVIRONMENT`]).
    pub environment: String,
}

impl Default for IdentityEnvNames {
    fn default() -> Self {
        Self {
            service_name: OTEL_SERVICE_NAME.to_owned(),
            deployment_slot: OXI_DEPLOYMENT_SLOT.to_owned(),
            release_digest: OXI_RELEASE_DIGEST.to_owned(),
            environment: OXI_ENVIRONMENT.to_owned(),
        }
    }
}

/// Closed domain of deployment environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DeploymentEnvironment {
    Production,
    Staging,
    Development,
}

impl DeploymentEnvironment {
    /// Parses a word of the closed domain. Free text is rejected.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "production" => Some(Self::Production),
            "staging" => Some(Self::Staging),
            "development" => Some(Self::Development),
            _ => None,
        }
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Staging => "staging",
            Self::Development => "development",
        }
    }
}

/// Resolved identity attached to emitted telemetry signals.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceIdentity {
    /// Name of the service (`service_name` env var if valid, otherwise the configured alias).
    pub service: String,
    /// Build of the program as explicitly declared, or [`UNKNOWN`].
    pub build: String,
    /// Deployment slot (`blue`, `green`, `canary`, etc.).
    pub slot: Option<DeploymentSlot>,
    /// Release digest of the running deployment.
    pub release_digest: Option<String>,
    /// Deployment environment (`production`, `staging`, `development`).
    pub environment: Option<DeploymentEnvironment>,
}

impl ServiceIdentity {
    /// Deployment slot, or [`UNKNOWN`].
    #[must_use]
    pub fn slot_or_unknown(&self) -> &'static str {
        self.slot.map_or(UNKNOWN, DeploymentSlot::as_str)
    }

    /// Release digest, or [`UNKNOWN`].
    #[must_use]
    pub fn release_or_unknown(&self) -> &str {
        self.release_digest.as_deref().unwrap_or(UNKNOWN)
    }

    /// Deployment environment, or [`UNKNOWN`].
    #[must_use]
    pub fn environment_or_unknown(&self) -> &'static str {
        self.environment
            .map_or(UNKNOWN, DeploymentEnvironment::as_str)
    }

    /// Build identifier when explicitly known (not [`UNKNOWN`]).
    #[must_use]
    pub fn known_build(&self) -> Option<&str> {
        (self.build != UNKNOWN).then_some(self.build.as_str())
    }
}

/// Resolved identity together with variable names whose values were invalid and ignored.
#[derive(Debug)]
pub(crate) struct Resolved {
    pub(crate) identity: ServiceIdentity,
    pub(crate) ignored: Vec<String>,
}

/// Pre-validated identity fields from [`crate::TelemetryConfig`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Configured<'a> {
    pub(crate) service_alias: &'a str,
    pub(crate) build: &'a str,
    pub(crate) slot: Option<DeploymentSlot>,
    pub(crate) release_digest: Option<&'a str>,
}

/// Resolves [`ServiceIdentity`] using explicit config values and `env_names`.
pub(crate) fn resolve<F>(
    configured: Configured<'_>,
    env_names: &IdentityEnvNames,
    lookup: F,
) -> Resolved
where
    F: Fn(&str) -> Option<String>,
{
    let mut ignored = Vec::new();
    let service = read(
        &lookup,
        &mut ignored,
        &env_names.service_name,
        validate_service_alias,
    )
    .unwrap_or_else(|| configured.service_alias.to_owned());
    let slot = configured.slot.or_else(|| {
        read(
            &lookup,
            &mut ignored,
            &env_names.deployment_slot,
            DeploymentSlot::parse,
        )
    });
    let release_digest = configured.release_digest.map(str::to_owned).or_else(|| {
        read(
            &lookup,
            &mut ignored,
            &env_names.release_digest,
            validate_release_digest,
        )
    });
    let environment = read(
        &lookup,
        &mut ignored,
        &env_names.environment,
        DeploymentEnvironment::parse,
    );

    Resolved {
        identity: ServiceIdentity {
            service,
            build: configured.build.to_owned(),
            slot,
            release_digest,
            environment,
        },
        ignored,
    }
}

/// Reads one environment variable. Invalid values are ignored and only the variable name is
/// recorded; the rejected value is never emitted.
fn read<T>(
    lookup: &impl Fn(&str) -> Option<String>,
    ignored: &mut Vec<String>,
    variable: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    let variable = variable.trim();
    if variable.is_empty() {
        return None;
    }
    let raw = lookup(variable)?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = parse(raw);
    if parsed.is_none() {
        ignored.push(variable.to_owned());
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIGURED: Configured<'static> = Configured {
        service_alias: "orders-api",
        build: UNKNOWN,
        slot: None,
        release_digest: None,
    };

    fn variables(set: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |variable| {
            set.iter()
                .find(|(name, _)| *name == variable)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn unset_identity_defaults_to_unknown() {
        let resolved = resolve(CONFIGURED, &IdentityEnvNames::default(), variables(&[]));
        assert!(resolved.ignored.is_empty());
        let identity = resolved.identity;
        assert_eq!(identity.service, "orders-api");
        assert_eq!(identity.build, "unknown");
        assert_eq!(identity.known_build(), None);
        assert_eq!(identity.slot_or_unknown(), "unknown");
        assert_eq!(identity.release_or_unknown(), "unknown");
        assert_eq!(identity.environment_or_unknown(), "unknown");
    }

    #[test]
    fn default_env_vars_fill_unset_identity_fields() {
        let resolved = resolve(
            CONFIGURED,
            &IdentityEnvNames::default(),
            variables(&[
                (OXI_RELEASE_DIGEST, " sha256:5d41402abc4b2a76 "),
                (OXI_DEPLOYMENT_SLOT, "Green"),
                (OXI_ENVIRONMENT, "staging"),
                (OTEL_SERVICE_NAME, "orders-worker"),
            ]),
        );
        assert!(resolved.ignored.is_empty());
        let identity = resolved.identity;
        assert_eq!(identity.service, "orders-worker");
        assert_eq!(identity.slot, Some(DeploymentSlot::Green));
        assert_eq!(identity.release_or_unknown(), "sha256:5d41402abc4b2a76");
        assert_eq!(identity.environment, Some(DeploymentEnvironment::Staging));
    }

    #[test]
    fn custom_identity_env_names_are_respected() {
        let custom = IdentityEnvNames {
            service_name: "APP_SERVICE_NAME".to_owned(),
            deployment_slot: "APP_SLOT".to_owned(),
            release_digest: "APP_RELEASE".to_owned(),
            environment: "APP_ENV".to_owned(),
        };
        let resolved = resolve(
            CONFIGURED,
            &custom,
            variables(&[
                ("APP_SERVICE_NAME", "billing-worker"),
                ("APP_SLOT", "canary"),
                ("APP_RELEASE", "sha256:1234abcd"),
                ("APP_ENV", "production"),
            ]),
        );
        assert!(resolved.ignored.is_empty());
        assert_eq!(resolved.identity.service, "billing-worker");
        assert_eq!(resolved.identity.slot, Some(DeploymentSlot::Canary));
        assert_eq!(resolved.identity.release_or_unknown(), "sha256:1234abcd");
        assert_eq!(
            resolved.identity.environment,
            Some(DeploymentEnvironment::Production)
        );
    }

    #[test]
    fn explicit_config_wins_over_environment_variables() {
        let resolved = resolve(
            Configured {
                build: "1.4.2",
                slot: Some(DeploymentSlot::Blue),
                release_digest: Some("sha256:aaaa"),
                ..CONFIGURED
            },
            &IdentityEnvNames::default(),
            variables(&[
                (OXI_RELEASE_DIGEST, "sha256:bbbb"),
                (OXI_DEPLOYMENT_SLOT, "green"),
            ]),
        );
        let identity = resolved.identity;
        assert_eq!(identity.known_build(), Some("1.4.2"));
        assert_eq!(identity.slot, Some(DeploymentSlot::Blue));
        assert_eq!(identity.release_or_unknown(), "sha256:aaaa");
    }

    #[test]
    fn invalid_values_are_ignored_and_only_variable_names_are_recorded() {
        let resolved = resolve(
            CONFIGURED,
            &IdentityEnvNames::default(),
            variables(&[
                (OXI_RELEASE_DIGEST, "release of Alex Sample"),
                (OXI_DEPLOYMENT_SLOT, "purple"),
                (OXI_ENVIRONMENT, "local laptop"),
                (OTEL_SERVICE_NAME, "Orders API"),
            ]),
        );
        assert_eq!(
            resolved.ignored,
            [
                OTEL_SERVICE_NAME,
                OXI_DEPLOYMENT_SLOT,
                OXI_RELEASE_DIGEST,
                OXI_ENVIRONMENT
            ]
        );
        let identity = resolved.identity;
        assert_eq!(identity.service, "orders-api");
        assert_eq!(identity.slot_or_unknown(), "unknown");
        assert_eq!(identity.release_or_unknown(), "unknown");
        assert_eq!(identity.environment_or_unknown(), "unknown");
    }

    #[test]
    fn empty_variable_counts_as_missing() {
        let resolved = resolve(
            CONFIGURED,
            &IdentityEnvNames::default(),
            variables(&[(OXI_DEPLOYMENT_SLOT, "  "), (OXI_ENVIRONMENT, "")]),
        );
        assert!(resolved.ignored.is_empty());
        assert_eq!(resolved.identity.slot, None);
        assert_eq!(resolved.identity.environment, None);
    }
}
