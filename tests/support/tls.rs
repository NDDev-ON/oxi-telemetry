//! Ephemeral test PKI generator (via `openssl` CLI, zero `openssl` crate dependency) and real
//! loopback TLS/mTLS servers for OTLP/HTTP (HTTP/1.1 via `rustls::StreamOwned`) and OTLP/gRPC
//! (HTTP/2 via `tonic::transport::Server` + `ServerTlsConfig`) using zero additional dependencies.

use std::convert::Infallible;
use std::fs;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use oxi_telemetry::OTLP_HTTP_CONTENT_TYPE_PROTOBUF;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

/// Scoped temporary directory for PEM file tests; cleans up automatically on drop.
pub struct TempPemDir {
    dir: PathBuf,
}

impl TempPemDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oxi-telemetry-mtls-test-{}-{}-{label}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp PEM dir");
        Self { dir }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn write_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, bytes).expect("write temp PEM file");
        path
    }
}

impl Drop for TempPemDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Complete ephemeral test PKI with separate server CA, trusted client CA (plus intermediate CA),
/// RSA PKCS#1 client identity, encrypted private key, and untrusted client CA.
pub struct TestPki {
    pub server_ca_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pkcs8_pem: Vec<u8>,
    pub client_key_sec1_pem: Vec<u8>,
    pub client_key_with_ec_params_pem: Vec<u8>,
    pub encrypted_client_key_pem: Vec<u8>,
    pub client_intermediate_cert_pem: Vec<u8>,
    pub chained_client_cert_pem: Vec<u8>,
    pub chained_client_key_pem: Vec<u8>,
    pub rsa_client_cert_pem: Vec<u8>,
    pub rsa_client_key_pkcs1_pem: Vec<u8>,
    pub wrong_client_cert_pem: Vec<u8>,
    pub wrong_client_key_pem: Vec<u8>,
}

impl TestPki {
    /// Returns a process-wide cached ephemeral PKI so integration tests run quickly.
    pub fn shared() -> &'static Self {
        static PKI: OnceLock<TestPki> = OnceLock::new();
        PKI.get_or_init(Self::generate)
    }

    fn generate() -> Self {
        let temp = TempPemDir::new("pki");
        let dir = temp.path();

        let (server_ca_pem, server_ca_crt, server_ca_key) =
            generate_ca(dir, "server-ca", "Test Server Root CA", "10");
        let (client_ca_pem, client_ca_crt, client_ca_key) =
            generate_ca(dir, "client-ca", "Test Client Root CA", "20");
        let (_rogue_ca_pem, rogue_ca_crt, rogue_ca_key) =
            generate_ca(dir, "rogue-ca", "Untrusted Client Root CA", "30");

        let (server_cert_pem, server_key_pem, _server_key_sec1) = generate_leaf(
            dir,
            "server",
            "localhost",
            "101",
            &server_ca_crt,
            &server_ca_key,
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = serverAuth\n\
             subjectAltName = IP:127.0.0.1, DNS:localhost\n",
        );

        let (client_cert_pem, client_key_pkcs8_pem, client_key_sec1_pem) = generate_leaf(
            dir,
            "client",
            "client.tenant-a.example",
            "201",
            &client_ca_crt,
            &client_ca_key,
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = clientAuth\n",
        );

        let client_key_with_ec_params_pem =
            generate_ec_key_with_params_block(dir, "client-ec-params");
        let encrypted_client_key_pem =
            generate_encrypted_pkcs8_key(dir, "client-encrypted", &dir.join("client.key.pem"));

        let (client_intermediate_cert_pem, inter_crt, inter_key) = generate_intermediate_ca(
            dir,
            "client-inter",
            "Test Client Intermediate CA",
            "210",
            &client_ca_crt,
            &client_ca_key,
        );
        let (chained_client_cert_pem, chained_client_key_pem, _chained_sec1) = generate_leaf(
            dir,
            "chained-client",
            "chained.tenant-a.example",
            "211",
            &inter_crt,
            &inter_key,
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = clientAuth\n",
        );

        let (rsa_client_cert_pem, rsa_client_key_pkcs1_pem) = generate_rsa_pkcs1_leaf(
            dir,
            "rsa-client",
            "rsa-client.tenant-a.example",
            "221",
            &client_ca_crt,
            &client_ca_key,
        );

        let (wrong_client_cert_pem, wrong_client_key_pem, _wrong_sec1) = generate_leaf(
            dir,
            "wrong-client",
            "rogue-client.tenant-b.example",
            "301",
            &rogue_ca_crt,
            &rogue_ca_key,
            "basicConstraints = critical, CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = clientAuth\n",
        );

        Self {
            server_ca_pem,
            server_cert_pem,
            server_key_pem,
            client_ca_pem,
            client_cert_pem,
            client_key_pkcs8_pem,
            client_key_sec1_pem,
            client_key_with_ec_params_pem,
            encrypted_client_key_pem,
            client_intermediate_cert_pem,
            chained_client_cert_pem,
            chained_client_key_pem,
            rsa_client_cert_pem,
            rsa_client_key_pkcs1_pem,
            wrong_client_cert_pem,
            wrong_client_key_pem,
        }
    }
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl CLI for ephemeral test PKI");
    assert!(
        output.status.success(),
        "openssl {:?} failed (status={}): {}",
        args,
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_ec_key(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let sec1_path = dir.join(format!("{name}.ec.pem"));
    let pkcs8_path = dir.join(format!("{name}.key.pem"));
    let sec1_str = sec1_path.to_str().expect("utf-8 sec1 path");
    let pkcs8_str = pkcs8_path.to_str().expect("utf-8 pkcs8 path");

    run_openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        sec1_str,
    ]);
    run_openssl(&[
        "pkcs8", "-topk8", "-nocrypt", "-in", sec1_str, "-out", pkcs8_str,
    ]);
    (pkcs8_path, sec1_path)
}

fn generate_ec_key_with_params_block(dir: &Path, name: &str) -> Vec<u8> {
    let out_path = dir.join(format!("{name}.pem"));
    run_openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-out",
        out_path.to_str().expect("ec params path"),
    ]);
    let bytes = fs::read(&out_path).expect("read EC key with EC PARAMETERS");
    assert!(
        bytes
            .windows(b"EC PARAMETERS".len())
            .any(|w| w == b"EC PARAMETERS"),
        "expected EC PARAMETERS block in generated test fixture"
    );
    bytes
}

fn generate_encrypted_pkcs8_key(dir: &Path, name: &str, source_key: &Path) -> Vec<u8> {
    let out_path = dir.join(format!("{name}.pem"));
    run_openssl(&[
        "pkcs8",
        "-topk8",
        "-v2",
        "aes-256-cbc",
        "-passout",
        "pass:test-only-ephemeral",
        "-in",
        source_key.to_str().expect("source key path"),
        "-out",
        out_path.to_str().expect("encrypted key path"),
    ]);
    let bytes = fs::read(&out_path).expect("read encrypted PKCS#8 key");
    assert!(
        bytes
            .windows(b"ENCRYPTED PRIVATE KEY".len())
            .any(|w| w == b"ENCRYPTED PRIVATE KEY"),
        "expected ENCRYPTED PRIVATE KEY header in generated test fixture"
    );
    bytes
}

fn generate_ca(dir: &Path, name: &str, cn: &str, serial: &str) -> (Vec<u8>, PathBuf, PathBuf) {
    let (key_path, _sec1) = generate_ec_key(dir, name);
    let crt_path = dir.join(format!("{name}.crt.pem"));
    let cnf_path = dir.join(format!("{name}.cnf"));

    let cnf = format!(
        "[req]\n\
         distinguished_name = dn\n\
         x509_extensions = v3_ca\n\
         prompt = no\n\
         \n\
         [dn]\n\
         CN = {cn}\n\
         \n\
         [v3_ca]\n\
         basicConstraints = critical, CA:TRUE\n\
         keyUsage = critical, keyCertSign, cRLSign\n\
         subjectKeyIdentifier = hash\n"
    );
    fs::write(&cnf_path, cnf).expect("write CA openssl config");

    run_openssl(&[
        "req",
        "-new",
        "-x509",
        "-sha256",
        "-key",
        key_path.to_str().expect("key path"),
        "-out",
        crt_path.to_str().expect("crt path"),
        "-days",
        "365",
        "-set_serial",
        serial,
        "-config",
        cnf_path.to_str().expect("cnf path"),
        "-extensions",
        "v3_ca",
    ]);

    let cert_pem = fs::read(&crt_path).expect("read CA cert PEM");
    (cert_pem, crt_path, key_path)
}

fn generate_intermediate_ca(
    dir: &Path,
    name: &str,
    cn: &str,
    serial: &str,
    root_crt: &Path,
    root_key: &Path,
) -> (Vec<u8>, PathBuf, PathBuf) {
    let (key_path, _sec1) = generate_ec_key(dir, name);
    let csr_path = dir.join(format!("{name}.csr.pem"));
    let crt_path = dir.join(format!("{name}.crt.pem"));
    let cnf_path = dir.join(format!("{name}.cnf"));

    let cnf = format!(
        "[req]\n\
         distinguished_name = dn\n\
         prompt = no\n\
         \n\
         [dn]\n\
         CN = {cn}\n\
         \n\
         [v3_inter]\n\
         basicConstraints = critical, CA:TRUE, pathlen:0\n\
         keyUsage = critical, keyCertSign, cRLSign\n\
         subjectKeyIdentifier = hash\n"
    );
    fs::write(&cnf_path, cnf).expect("write intermediate CA openssl config");

    run_openssl(&[
        "req",
        "-new",
        "-sha256",
        "-key",
        key_path.to_str().expect("inter key"),
        "-out",
        csr_path.to_str().expect("inter csr"),
        "-config",
        cnf_path.to_str().expect("inter cnf"),
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        csr_path.to_str().expect("inter csr"),
        "-CA",
        root_crt.to_str().expect("root crt"),
        "-CAkey",
        root_key.to_str().expect("root key"),
        "-set_serial",
        serial,
        "-out",
        crt_path.to_str().expect("inter crt"),
        "-days",
        "365",
        "-extfile",
        cnf_path.to_str().expect("inter cnf"),
        "-extensions",
        "v3_inter",
    ]);

    let cert_pem = fs::read(&crt_path).expect("read intermediate CA cert PEM");
    (cert_pem, crt_path, key_path)
}

fn generate_leaf(
    dir: &Path,
    name: &str,
    cn: &str,
    serial: &str,
    ca_crt: &Path,
    ca_key: &Path,
    ext_body: &str,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (key_path, sec1_path) = generate_ec_key(dir, name);
    let csr_path = dir.join(format!("{name}.csr.pem"));
    let crt_path = dir.join(format!("{name}.crt.pem"));
    let cnf_path = dir.join(format!("{name}.cnf"));

    let cnf = format!(
        "[req]\n\
         distinguished_name = dn\n\
         prompt = no\n\
         \n\
         [dn]\n\
         CN = {cn}\n\
         \n\
         [v3_leaf]\n\
         {ext_body}"
    );
    fs::write(&cnf_path, cnf).expect("write leaf openssl config");

    run_openssl(&[
        "req",
        "-new",
        "-sha256",
        "-key",
        key_path.to_str().expect("leaf key"),
        "-out",
        csr_path.to_str().expect("leaf csr"),
        "-config",
        cnf_path.to_str().expect("leaf cnf"),
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        csr_path.to_str().expect("leaf csr"),
        "-CA",
        ca_crt.to_str().expect("ca crt"),
        "-CAkey",
        ca_key.to_str().expect("ca key"),
        "-set_serial",
        serial,
        "-out",
        crt_path.to_str().expect("leaf crt"),
        "-days",
        "365",
        "-extfile",
        cnf_path.to_str().expect("leaf cnf"),
        "-extensions",
        "v3_leaf",
    ]);

    let cert_pem = fs::read(&crt_path).expect("read leaf cert PEM");
    let pkcs8_pem = fs::read(&key_path).expect("read leaf pkcs8 PEM");
    let sec1_pem = fs::read(&sec1_path).expect("read leaf sec1 PEM");
    (cert_pem, pkcs8_pem, sec1_pem)
}

fn generate_rsa_pkcs1_leaf(
    dir: &Path,
    name: &str,
    cn: &str,
    serial: &str,
    ca_crt: &Path,
    ca_key: &Path,
) -> (Vec<u8>, Vec<u8>) {
    let key_path = dir.join(format!("{name}.pkcs1.pem"));
    let key_str = key_path.to_str().expect("rsa key path");

    // OpenSSL 3.x requires `-traditional` for PKCS#1 (`RSA PRIVATE KEY`); LibreSSL emits PKCS#1 by default.
    let traditional = Command::new("openssl")
        .args(["genrsa", "-traditional", "-out", key_str, "2048"])
        .output()
        .expect("run openssl genrsa");
    if !traditional.status.success() {
        run_openssl(&["genrsa", "-out", key_str, "2048"]);
    }

    let key_pem = fs::read(&key_path).expect("read RSA PKCS#1 key PEM");
    assert!(
        key_pem
            .windows(b"RSA PRIVATE KEY".len())
            .any(|w| w == b"RSA PRIVATE KEY"),
        "expected PKCS#1 RSA key header in generated test fixture"
    );

    let csr_path = dir.join(format!("{name}.csr.pem"));
    let crt_path = dir.join(format!("{name}.crt.pem"));
    let cnf_path = dir.join(format!("{name}.cnf"));

    let cnf = format!(
        "[req]\n\
         distinguished_name = dn\n\
         prompt = no\n\
         \n\
         [dn]\n\
         CN = {cn}\n\
         \n\
         [v3_leaf]\n\
         basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature\n\
         extendedKeyUsage = clientAuth\n"
    );
    fs::write(&cnf_path, cnf).expect("write RSA leaf openssl config");

    run_openssl(&[
        "req",
        "-new",
        "-sha256",
        "-key",
        key_str,
        "-out",
        csr_path.to_str().expect("rsa csr"),
        "-config",
        cnf_path.to_str().expect("rsa cnf"),
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        csr_path.to_str().expect("rsa csr"),
        "-CA",
        ca_crt.to_str().expect("ca crt"),
        "-CAkey",
        ca_key.to_str().expect("ca key"),
        "-set_serial",
        serial,
        "-out",
        crt_path.to_str().expect("rsa crt"),
        "-days",
        "365",
        "-extfile",
        cnf_path.to_str().expect("rsa cnf"),
        "-extensions",
        "v3_leaf",
    ]);

    let cert_pem = fs::read(&crt_path).expect("read RSA leaf cert PEM");
    (cert_pem, key_pem)
}

fn build_server_config(
    pki: &TestPki,
    require_client_auth: bool,
    alpn_protocols: &[&[u8]],
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&pki.server_cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse test server cert");
    let server_key =
        PrivateKeyDer::from_pem_slice(&pki.server_key_pem).expect("parse test server key");

    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("safe TLS protocol versions");

    let mut cfg = if require_client_auth {
        let mut client_roots = rustls::RootCertStore::empty();
        let client_ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&pki.client_ca_pem)
                .collect::<Result<Vec<_>, _>>()
                .expect("parse test client CA");
        let (added, ignored) = client_roots.add_parsable_certificates(client_ca_certs);
        assert!(added > 0 && ignored == 0, "valid test client CA");
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider)
                .build()
                .expect("build WebPkiClientVerifier");
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_certs, server_key)
            .expect("build mTLS server config")
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .expect("build TLS server config")
    };

    cfg.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    Arc::new(cfg)
}

/// Captured OTLP protobuf request (HTTP/1.1 or HTTP/2 gRPC) received after TLS/mTLS verification.
#[derive(Debug, Clone)]
pub struct CapturedOtlpRequest {
    pub path: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

fn spawn_rustls_accept_loop<F>(
    server_cfg: Arc<rustls::ServerConfig>,
    handshakes_ok: Arc<AtomicUsize>,
    handshakes_failed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    on_stream: F,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)>
where
    F: Fn(rustls::StreamOwned<rustls::ServerConnection, StdTcpStream>) + Send + Sync + 'static,
{
    let listener = StdTcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let handler = Arc::new(on_stream);

    let thread = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                    let cfg = Arc::clone(&server_cfg);
                    let ok_cnt = Arc::clone(&handshakes_ok);
                    let fail_cnt = Arc::clone(&handshakes_failed);
                    let handler = Arc::clone(&handler);
                    std::thread::spawn(move || {
                        let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                            fail_cnt.fetch_add(1, Ordering::SeqCst);
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        while tls.conn.is_handshaking() {
                            if tls.conn.complete_io(&mut tls.sock).is_err() {
                                fail_cnt.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                        }
                        ok_cnt.fetch_add(1, Ordering::SeqCst);
                        handler(tls);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok((addr, thread))
}

/// Real loopback HTTPS OTLP/HTTP server built directly on `rustls::StreamOwned` (zero extra deps).
pub struct MtlsHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedOtlpRequest>>>,
    handshakes_ok: Arc<AtomicUsize>,
    handshakes_failed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MtlsHttpServer {
    pub fn start(pki: &TestPki, require_client_auth: bool) -> std::io::Result<Self> {
        let server_cfg = build_server_config(pki, require_client_auth, &[b"http/1.1"]);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handshakes_ok = Arc::new(AtomicUsize::new(0));
        let handshakes_failed = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let req_store = Arc::clone(&requests);
        let (addr, thread) = spawn_rustls_accept_loop(
            server_cfg,
            Arc::clone(&handshakes_ok),
            Arc::clone(&handshakes_failed),
            Arc::clone(&stop),
            move |mut tls| {
                let mut buf = Vec::new();
                while let Some(req) = read_http1_request_sync(&mut tls, &mut buf) {
                    req_store
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(req);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {OTLP_HTTP_CONTENT_TYPE_PROTOBUF}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                    );
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        break;
                    }
                }
            },
        )?;

        Ok(Self {
            addr,
            requests,
            handshakes_ok,
            handshakes_failed,
            stop,
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn requests(&self) -> Vec<CapturedOtlpRequest> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn handshakes_ok(&self) -> usize {
        self.handshakes_ok.load(Ordering::SeqCst)
    }

    pub fn handshakes_failed(&self) -> usize {
        self.handshakes_failed.load(Ordering::SeqCst)
    }
}

impl Drop for MtlsHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn read_http1_request_sync<R: std::io::Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
) -> Option<CapturedOtlpRequest> {
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let path = request_line.split_whitespace().nth(1)?.to_owned();

    let mut content_type = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(trimmed.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = trimmed.parse::<usize>().unwrap_or(0);
            }
        }
    }

    let total = header_end + content_length;
    while buf.len() < total {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = buf[header_end..total].to_vec();
    buf.drain(..total);
    Some(CapturedOtlpRequest {
        path,
        content_type,
        body,
    })
}

/// Real loopback TLS/mTLS handshake probe advertising ALPN `h2` (`rustls::StreamOwned`) used to
/// prove gRPC clients observe real TLS rejections at the `rustls` handshake boundary.
pub struct MtlsGrpcHandshakeProbe {
    addr: SocketAddr,
    handshakes_ok: Arc<AtomicUsize>,
    handshakes_failed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MtlsGrpcHandshakeProbe {
    pub fn start(pki: &TestPki, require_client_auth: bool) -> std::io::Result<Self> {
        let server_cfg = build_server_config(pki, require_client_auth, &[b"h2"]);
        let handshakes_ok = Arc::new(AtomicUsize::new(0));
        let handshakes_failed = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let (addr, thread) = spawn_rustls_accept_loop(
            server_cfg,
            Arc::clone(&handshakes_ok),
            Arc::clone(&handshakes_failed),
            Arc::clone(&stop),
            |_tls| {},
        )?;

        Ok(Self {
            addr,
            handshakes_ok,
            handshakes_failed,
            stop,
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn handshakes_ok(&self) -> usize {
        self.handshakes_ok.load(Ordering::SeqCst)
    }

    pub fn handshakes_failed(&self) -> usize {
        self.handshakes_failed.load(Ordering::SeqCst)
    }
}

impl Drop for MtlsGrpcHandshakeProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RawBytesCodec;

#[derive(Debug, Clone, Default)]
struct RawBytesEncoder;

#[derive(Debug, Clone, Default)]
struct RawBytesDecoder;

impl tonic::codec::Encoder for RawBytesEncoder {
    type Item = Vec<u8>;
    type Error = tonic::Status;

    fn encode(
        &mut self,
        item: Self::Item,
        dst: &mut tonic::codec::EncodeBuf<'_>,
    ) -> Result<(), Self::Error> {
        use prost::bytes::BufMut as _;
        dst.put_slice(&item);
        Ok(())
    }
}

impl tonic::codec::Decoder for RawBytesDecoder {
    type Item = Vec<u8>;
    type Error = tonic::Status;

    fn decode(
        &mut self,
        src: &mut tonic::codec::DecodeBuf<'_>,
    ) -> Result<Option<Self::Item>, Self::Error> {
        use prost::bytes::Buf as _;
        let len = src.remaining();
        let mut out = vec![0u8; len];
        src.copy_to_slice(&mut out);
        Ok(Some(out))
    }
}

impl tonic::codec::Codec for RawBytesCodec {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = RawBytesEncoder;
    type Decoder = RawBytesDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawBytesEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawBytesDecoder
    }
}

/// Real loopback HTTPS OTLP/gRPC (HTTP/2) server built directly on `tonic::transport::Server` and
/// `ServerTlsConfig` (AWS-LC + `WebPkiClientVerifier`, zero additional dependencies).
pub struct MtlsGrpcServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedOtlpRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MtlsGrpcServer {
    pub async fn start(pki: &TestPki, require_client_auth: bool) -> std::io::Result<Self> {
        let mut tls_cfg = ServerTlsConfig::new().identity(Identity::from_pem(
            &pki.server_cert_pem,
            &pki.server_key_pem,
        ));
        if require_client_auth {
            tls_cfg = tls_cfg.client_ca_root(Certificate::from_pem(&pki.client_ca_pem));
        }

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("parse loopback bind addr");
        let incoming = TcpIncoming::bind(bind_addr)?;
        let addr = incoming.local_addr()?;

        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_store = Arc::clone(&requests);

        let svc = tower::service_fn(move |req: http::Request<tonic::body::Body>| {
            let req_store = Arc::clone(&req_store);
            async move {
                let path = req.uri().path().to_owned();
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let unary = tower::service_fn(move |grpc_req: tonic::Request<Vec<u8>>| {
                    let req_store = Arc::clone(&req_store);
                    let path = path.clone();
                    let content_type = content_type.clone();
                    async move {
                        req_store
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(CapturedOtlpRequest {
                                path,
                                content_type,
                                body: grpc_req.into_inner(),
                            });
                        Ok::<_, tonic::Status>(tonic::Response::new(Vec::new()))
                    }
                });
                let mut grpc = tonic::server::Grpc::new(RawBytesCodec);
                Ok::<_, Infallible>(grpc.unary(unary, req).await)
            }
        });

        let server = Server::builder()
            .tls_config(tls_cfg)
            .map_err(|err| std::io::Error::other(format!("tonic ServerTlsConfig failed: {err}")))?;

        let task = tokio::spawn(async move {
            let _ = server.serve_with_incoming(svc, incoming).await;
        });

        Ok(Self {
            addr,
            requests,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn requests(&self) -> Vec<CapturedOtlpRequest> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for MtlsGrpcServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
