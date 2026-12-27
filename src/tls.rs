use std::sync::Arc;

use crate::error::TlsError;

/// Outcome of verifying or installing the process-wide AWS-LC `rustls` crypto provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProviderStatus {
    /// AWS-LC was installed as the default process crypto provider by this call.
    InstalledByUs,
    /// AWS-LC was already installed as the default process crypto provider.
    AlreadyInstalledAwsLc,
}

fn is_aws_lc_provider(provider: &rustls::crypto::CryptoProvider) -> bool {
    let reference = rustls::crypto::aws_lc_rs::default_provider();
    let installed_debug = format!("{provider:?}");
    let reference_debug = format!("{reference:?}");
    installed_debug == reference_debug
}

/// Installs the `rustls` AWS-LC crypto provider once and verifies no non-AWS-LC incumbent exists.
///
/// Unlike blindly ignoring `install_default().err()`, this fails closed with
/// [`TlsError::UnexpectedIncumbentProvider`] if another provider was installed earlier in the
/// process.
pub fn install_aws_lc_provider() -> Result<TlsProviderStatus, TlsError> {
    if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
        return if is_aws_lc_provider(existing) {
            Ok(TlsProviderStatus::AlreadyInstalledAwsLc)
        } else {
            Err(TlsError::UnexpectedIncumbentProvider)
        };
    }

    match rustls::crypto::aws_lc_rs::default_provider().install_default() {
        Ok(()) => Ok(TlsProviderStatus::InstalledByUs),
        Err(_) => match rustls::crypto::CryptoProvider::get_default() {
            Some(existing) if is_aws_lc_provider(existing) => {
                Ok(TlsProviderStatus::AlreadyInstalledAwsLc)
            }
            _ => Err(TlsError::UnexpectedIncumbentProvider),
        },
    }
}

/// Builds an explicit `rustls::ClientConfig` pinned to `aws-lc-rs` and `webpki-roots`.
///
/// Libraries, tests, and FFI consumers should prefer injecting this explicit config rather
/// than relying solely on process-global provider state.
pub fn build_aws_lc_client_config(
    alpn_protocols: &[&[u8]],
) -> Result<rustls::ClientConfig, TlsError> {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::ClientConfigBuild(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    }
    Ok(config)
}
