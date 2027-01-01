use std::fmt;
use std::fs::File;
use std::hint::black_box;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};

use rustls::pki_types::pem::{Error as PemError, PemObject as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::TlsError;

/// Maximum PEM file size accepted when loading TLS certificates or private keys from disk (1 MiB).
pub const MAX_TLS_PEM_FILE_BYTES: usize = 1024 * 1024;

/// Outcome of verifying or installing the process-wide AWS-LC `rustls` crypto provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProviderStatus {
    /// AWS-LC was installed as the default process crypto provider by this call.
    InstalledByUs,
    /// AWS-LC was already installed as the default process crypto provider.
    AlreadyInstalledAwsLc,
}

/// Safe owned byte buffer whose contents are overwritten with zeroes on drop and redacted in Debug.
#[derive(Clone)]
struct ScrubbedBytes(Vec<u8>);

impl ScrubbedBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    fn take_unscrubbed(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl fmt::Debug for ScrubbedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for ScrubbedBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = black_box(self.0.as_slice());
        compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

/// Client mTLS certificate chain and drop-zeroized private key in PEM format.
///
/// The private key buffer is overwritten with zeroes on drop and is always redacted by
/// [`fmt::Debug`].
#[derive(Clone)]
pub struct ClientTlsIdentity {
    cert_chain_pem: Vec<u8>,
    private_key_pem: ScrubbedBytes,
}

impl fmt::Debug for ClientTlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsIdentity")
            .field("cert_chain_pem_bytes", &self.cert_chain_pem.len())
            .field("private_key_pem", &"<redacted>")
            .finish()
    }
}

impl ClientTlsIdentity {
    /// Constructs a client mTLS identity from in-memory PEM certificate chain and private key bytes.
    #[must_use]
    pub fn from_pem(
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            cert_chain_pem: cert_chain_pem.into(),
            private_key_pem: ScrubbedBytes::new(private_key_pem.into()),
        }
    }

    /// Reads a client mTLS certificate chain and private key from PEM files on disk.
    ///
    /// Fails closed on missing, directory, empty, or oversized (`>` [`MAX_TLS_PEM_FILE_BYTES`])
    /// files without embedding private key bytes in returned errors.
    pub fn from_pem_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        let cert_chain_pem =
            read_bounded_public_pem_file(cert_path.as_ref(), "client certificate")?;
        let private_key_pem = read_bounded_tls_bytes(key_path.as_ref(), "client private key")?;
        Ok(Self {
            cert_chain_pem,
            private_key_pem,
        })
    }

    /// Returns the PEM-encoded client certificate chain bytes.
    #[must_use]
    pub fn cert_chain_pem(&self) -> &[u8] {
        &self.cert_chain_pem
    }

    #[cfg(feature = "otlp")]
    pub(crate) fn private_key_pem(&self) -> &[u8] {
        self.private_key_pem.as_slice()
    }
}

/// Optional custom CA root bundle and client mTLS identity for AWS-LC `rustls` clients.
///
/// [`Default::default`] trusts `webpki-roots` only with no client authentication, matching
/// [`build_aws_lc_client_config`].
#[derive(Clone, Default)]
pub struct ClientTlsOptions {
    /// Optional PEM-encoded custom CA certificate bundle.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// When `true`, disables `webpki-roots` and trusts only [`Self::custom_ca_pem`].
    /// Fails closed with [`TlsError::EmptyCaBundle`] if [`Self::custom_ca_pem`] is `None`.
    pub replace_webpki_roots: bool,
    /// Optional client mTLS certificate chain and drop-zeroized private key.
    pub client_identity: Option<ClientTlsIdentity>,
}

impl fmt::Debug for ClientTlsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsOptions")
            .field(
                "custom_ca_pem_bytes",
                &self.custom_ca_pem.as_ref().map(Vec::len),
            )
            .field("replace_webpki_roots", &self.replace_webpki_roots)
            .field("client_identity", &self.client_identity)
            .finish()
    }
}

impl ClientTlsOptions {
    /// Adds one or more custom PEM-encoded CA certificates in addition to `webpki-roots`.
    #[must_use]
    pub fn with_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_pem = Some(pem.into());
        self.replace_webpki_roots = false;
        self
    }

    /// Trusts ONLY the provided custom PEM-encoded CA certificates (disabling `webpki-roots`).
    #[must_use]
    pub fn with_only_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_pem = Some(pem.into());
        self.replace_webpki_roots = true;
        self
    }

    /// Reads custom PEM-encoded CA certificates from `path` (bounded to [`MAX_TLS_PEM_FILE_BYTES`])
    /// in addition to `webpki-roots`.
    pub fn with_custom_ca_file(mut self, path: impl AsRef<Path>) -> Result<Self, TlsError> {
        let pem = read_bounded_public_pem_file(path.as_ref(), "CA certificate")?;
        self.custom_ca_pem = Some(pem);
        self.replace_webpki_roots = false;
        Ok(self)
    }

    /// Reads custom PEM-encoded CA certificates from `path` (bounded to [`MAX_TLS_PEM_FILE_BYTES`])
    /// and disables `webpki-roots`.
    pub fn with_only_custom_ca_file(mut self, path: impl AsRef<Path>) -> Result<Self, TlsError> {
        let pem = read_bounded_public_pem_file(path.as_ref(), "CA certificate")?;
        self.custom_ca_pem = Some(pem);
        self.replace_webpki_roots = true;
        Ok(self)
    }

    /// Configures an optional client mTLS certificate chain and drop-zeroized private key identity.
    #[must_use]
    pub fn with_client_identity(mut self, identity: ClientTlsIdentity) -> Self {
        self.client_identity = Some(identity);
        self
    }

    /// Validates these TLS options fail-closed (root bundle, PEM syntax, and client certificate
    /// and key consistency) without opening any network sockets.
    pub fn validate(&self) -> Result<(), TlsError> {
        let _ = build_aws_lc_client_config_with_options(&[], self)?;
        Ok(())
    }
}

fn read_bounded_tls_bytes(path: &Path, kind: &'static str) -> Result<ScrubbedBytes, TlsError> {
    let file = File::open(path).map_err(|err| TlsError::TlsFileRead {
        kind,
        detail: err.to_string(),
    })?;
    if let Ok(meta) = file.metadata() {
        if meta.is_dir() {
            return Err(TlsError::TlsFileRead {
                kind,
                detail: "path is a directory".to_owned(),
            });
        }
        if meta.is_file() && meta.len() > MAX_TLS_PEM_FILE_BYTES as u64 {
            return Err(TlsError::TlsFileRead {
                kind,
                detail: format!(
                    "file exceeds maximum allowed size of {MAX_TLS_PEM_FILE_BYTES} bytes"
                ),
            });
        }
    }
    let mut buf = ScrubbedBytes::new(Vec::new());
    let limit = (MAX_TLS_PEM_FILE_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(buf.as_mut_vec())
        .map_err(|err| TlsError::TlsFileRead {
            kind,
            detail: err.to_string(),
        })?;
    if buf.as_slice().len() > MAX_TLS_PEM_FILE_BYTES {
        return Err(TlsError::TlsFileRead {
            kind,
            detail: format!("file exceeds maximum allowed size of {MAX_TLS_PEM_FILE_BYTES} bytes"),
        });
    }
    if buf.as_slice().is_empty() || buf.as_slice().iter().all(u8::is_ascii_whitespace) {
        return Err(TlsError::TlsFileRead {
            kind,
            detail: "file is empty".to_owned(),
        });
    }
    Ok(buf)
}

fn read_bounded_public_pem_file(path: &Path, kind: &'static str) -> Result<Vec<u8>, TlsError> {
    let mut buf = read_bounded_tls_bytes(path, kind)?;
    Ok(buf.take_unscrubbed())
}

fn sanitize_pem_error(err: &PemError) -> String {
    match err {
        PemError::MissingSectionEnd { .. } => "missing PEM section END marker".to_owned(),
        PemError::IllegalSectionStart { .. } => "malformed PEM section BEGIN marker".to_owned(),
        PemError::Base64Decode(_) => "invalid base64 payload in PEM block".to_owned(),
        PemError::Io(_) => "I/O error while parsing PEM".to_owned(),
        PemError::NoItemsFound => "no PEM blocks found".to_owned(),
        PemError::SectionTooLarge => "PEM block exceeds maximum allowed size".to_owned(),
        _ => "malformed PEM content".to_owned(),
    }
}

fn parse_pem_boundary<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let rest = line.strip_prefix(prefix)?;
    let label = rest.strip_suffix(b"-----")?;
    (!label.is_empty()).then_some(label)
}

fn validate_pem_blocks(pem: &[u8], allowed_labels: &[&'static [u8]]) -> Result<(), String> {
    let mut active_label: Option<&'static [u8]> = None;
    for raw_line in pem.split(|&b| b == b'\n' || b == b'\r') {
        let line = raw_line.trim_ascii_end();
        if line.starts_with(b"-----BEGIN ") {
            if active_label.is_some() {
                return Err("nested or unclosed PEM BEGIN marker".to_owned());
            }
            let Some(label) = parse_pem_boundary(line, b"-----BEGIN ") else {
                return Err("malformed PEM section BEGIN marker".to_owned());
            };
            match allowed_labels
                .iter()
                .copied()
                .find(|&allowed| allowed == label)
            {
                Some(matched) => active_label = Some(matched),
                None => return Err("unexpected or unsupported PEM section header".to_owned()),
            }
        } else if line.starts_with(b"-----END ") {
            let Some(label) = parse_pem_boundary(line, b"-----END ") else {
                return Err("malformed PEM section END marker".to_owned());
            };
            match active_label {
                Some(expected) if expected == label => active_label = None,
                _ => return Err("unexpected or mismatched PEM END marker".to_owned()),
            }
        }
    }
    if active_label.is_some() {
        return Err("missing PEM section END marker".to_owned());
    }
    Ok(())
}

fn parse_certificate_chain_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    validate_pem_blocks(pem, &[b"CERTIFICATE"])?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        match item {
            Ok(cert) => certs.push(cert),
            Err(err) => return Err(sanitize_pem_error(&err)),
        }
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE PEM block found".to_owned());
    }
    Ok(certs)
}

fn parse_single_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    if pem.is_empty() || pem.iter().all(u8::is_ascii_whitespace) {
        return Err(TlsError::InvalidClientKeyPem(
            "client private key PEM is empty".to_owned(),
        ));
    }
    validate_pem_blocks(
        pem,
        &[b"PRIVATE KEY", b"RSA PRIVATE KEY", b"EC PRIVATE KEY"],
    )
    .map_err(TlsError::InvalidClientKeyPem)?;

    let mut iter = PrivateKeyDer::pem_slice_iter(pem);
    let first = match iter.next() {
        Some(Ok(key)) => key,
        Some(Err(err)) => return Err(TlsError::InvalidClientKeyPem(sanitize_pem_error(&err))),
        None => {
            return Err(TlsError::InvalidClientKeyPem(
                "no private key PEM block found".to_owned(),
            ));
        }
    };
    if let Some(extra) = iter.next() {
        return match extra {
            Ok(_) => Err(TlsError::InvalidClientKeyPem(
                "expected exactly one private key PEM block, found multiple".to_owned(),
            )),
            Err(err) => Err(TlsError::InvalidClientKeyPem(sanitize_pem_error(&err))),
        };
    }
    Ok(first)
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
    build_aws_lc_client_config_with_options(alpn_protocols, &ClientTlsOptions::default())
}

/// Builds an explicit `rustls::ClientConfig` pinned to `aws-lc-rs` using [`ClientTlsOptions`].
///
/// - When `options` is [`ClientTlsOptions::default`], matches [`build_aws_lc_client_config`]
///   (`webpki-roots` only, no client authentication).
/// - Fails closed on empty CA stores, malformed or unexpected PEM blocks, unparseable CA X.509
///   certificates, missing or duplicate private keys, or mismatched client certificate/key pairs.
pub fn build_aws_lc_client_config_with_options(
    alpn_protocols: &[&[u8]],
    options: &ClientTlsOptions,
) -> Result<rustls::ClientConfig, TlsError> {
    if options.replace_webpki_roots && options.custom_ca_pem.is_none() {
        return Err(TlsError::EmptyCaBundle);
    }

    let mut roots = if options.replace_webpki_roots {
        rustls::RootCertStore::empty()
    } else {
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()
    };

    if let Some(ca_pem) = &options.custom_ca_pem {
        if ca_pem.is_empty() || ca_pem.iter().all(u8::is_ascii_whitespace) {
            return Err(TlsError::EmptyCaBundle);
        }
        let certs = parse_certificate_chain_pem(ca_pem).map_err(TlsError::InvalidCaPem)?;
        let (added, ignored) = roots.add_parsable_certificates(certs);
        if ignored > 0 {
            return Err(TlsError::InvalidCaPem(format!(
                "{ignored} certificate(s) in custom CA bundle failed X.509 parsing"
            )));
        }
        if added == 0 {
            return Err(TlsError::EmptyCaBundle);
        }
    }

    if roots.is_empty() {
        return Err(TlsError::EmptyCaBundle);
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsError::ClientConfigBuild(err.to_string()))?
        .with_root_certificates(roots);

    let mut config = match &options.client_identity {
        Some(identity) => {
            if identity.cert_chain_pem.is_empty()
                || identity.cert_chain_pem.iter().all(u8::is_ascii_whitespace)
            {
                return Err(TlsError::InvalidClientCertPem(
                    "client certificate PEM is empty".to_owned(),
                ));
            }
            let certs = parse_certificate_chain_pem(&identity.cert_chain_pem)
                .map_err(TlsError::InvalidClientCertPem)?;
            let key = parse_single_private_key_pem(identity.private_key_pem.as_slice())?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| TlsError::InvalidClientIdentity(err.to_string()))?
        }
        None => builder.with_no_client_auth(),
    };

    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn unique_temp_path(label: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "oxi-telemetry-tls-unit-{}-{}-{label}",
            std::process::id(),
            n
        ))
    }

    #[test]
    fn default_options_match_build_aws_lc_client_config() {
        let cfg = build_aws_lc_client_config(&[b"h2", b"http/1.1"]).expect("default config");
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        ClientTlsOptions::default()
            .validate()
            .expect("default options validate cleanly");
    }

    #[test]
    fn replace_webpki_roots_without_custom_ca_fails_closed() {
        let opts = ClientTlsOptions {
            custom_ca_pem: None,
            replace_webpki_roots: true,
            client_identity: None,
        };
        assert_eq!(
            build_aws_lc_client_config_with_options(&[], &opts).unwrap_err(),
            TlsError::EmptyCaBundle
        );

        let empty_opts = ClientTlsOptions::default().with_only_custom_ca_pem(b"   \n\t ");
        assert_eq!(
            build_aws_lc_client_config_with_options(&[], &empty_opts).unwrap_err(),
            TlsError::EmptyCaBundle
        );
    }

    #[test]
    fn malformed_ca_and_identity_pems_fail_closed_without_leaking_key_bytes() {
        let bad_ca = ClientTlsOptions::default().with_custom_ca_pem(b"not a pem");
        assert!(matches!(
            build_aws_lc_client_config_with_options(&[], &bad_ca),
            Err(TlsError::InvalidCaPem(_))
        ));

        let corrupt_der_ca = ClientTlsOptions::default().with_only_custom_ca_pem(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        assert!(matches!(
            build_aws_lc_client_config_with_options(&[], &corrupt_der_ca),
            Err(TlsError::InvalidCaPem(_))
        ));

        let truncated_ca = ClientTlsOptions::default()
            .with_only_custom_ca_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n");
        assert!(matches!(
            build_aws_lc_client_config_with_options(&[], &truncated_ca),
            Err(TlsError::InvalidCaPem(_))
        ));

        let key_canary = "secretKeySentinelPayload9876543210";
        let malformed_key = format!("-----BEGIN {}-----\n{key_canary}\n", "PRIVATE KEY");
        let id = ClientTlsIdentity::from_pem(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            malformed_key.as_bytes(),
        );
        let debug_id = format!("{id:?}");
        assert!(debug_id.contains("<redacted>"));
        assert!(!debug_id.contains(key_canary));
        assert!(!debug_id.contains("PRIVATE KEY"));

        let opts = ClientTlsOptions::default().with_client_identity(id);
        let debug_opts = format!("{opts:?}");
        assert!(debug_opts.contains("<redacted>"));
        assert!(!debug_opts.contains(key_canary));
        assert!(!debug_opts.contains("PRIVATE KEY"));

        let err = build_aws_lc_client_config_with_options(&[], &opts).unwrap_err();
        assert!(matches!(err, TlsError::InvalidClientKeyPem(_)));
        assert!(
            !err.to_string().contains(key_canary),
            "error must never leak raw key bytes: {err}"
        );
    }

    #[test]
    fn pem_file_loaders_fail_closed_on_missing_empty_directory_and_oversized() {
        let missing = unique_temp_path("missing.pem");
        assert!(matches!(
            ClientTlsOptions::default().with_custom_ca_file(&missing),
            Err(TlsError::TlsFileRead {
                kind: "CA certificate",
                ..
            })
        ));
        assert!(matches!(
            ClientTlsIdentity::from_pem_files(&missing, &missing),
            Err(TlsError::TlsFileRead {
                kind: "client certificate",
                ..
            })
        ));

        let empty_file = unique_temp_path("empty.pem");
        fs::write(&empty_file, b"   \n").expect("write empty file");
        let empty_res = ClientTlsOptions::default().with_custom_ca_file(&empty_file);
        let _ = fs::remove_file(&empty_file);
        assert!(matches!(
            empty_res,
            Err(TlsError::TlsFileRead {
                kind: "CA certificate",
                ..
            })
        ));

        let oversized_file = unique_temp_path("oversized.pem");
        fs::write(&oversized_file, vec![b'A'; MAX_TLS_PEM_FILE_BYTES + 1])
            .expect("write oversized file");
        let oversized_res = ClientTlsOptions::default().with_custom_ca_file(&oversized_file);
        let _ = fs::remove_file(&oversized_file);
        assert!(matches!(
            oversized_res,
            Err(TlsError::TlsFileRead {
                kind: "CA certificate",
                ..
            })
        ));

        let dir_path = unique_temp_path("dir");
        fs::create_dir_all(&dir_path).expect("create dir");
        let dir_res = ClientTlsOptions::default().with_custom_ca_file(&dir_path);
        let _ = fs::remove_dir_all(&dir_path);
        assert!(matches!(
            dir_res,
            Err(TlsError::TlsFileRead {
                kind: "CA certificate",
                ..
            })
        ));
    }

    #[test]
    fn scrubbed_bytes_redacts_debug_and_drops_cleanly() {
        let secret = ScrubbedBytes::new(b"sensitive-key-bytes".to_vec());
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert_eq!(secret.as_slice(), b"sensitive-key-bytes");
        drop(secret);
    }
}
