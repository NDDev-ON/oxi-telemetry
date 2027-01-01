#![cfg(feature = "otlp")]

//! Real loopback TLS/mTLS integration and fail-closed unit proofs for OTLP/HTTP (`http/protobuf`)
//! and OTLP/gRPC (`grpc`) exporters backed exclusively by `rustls` + `aws-lc-rs`.

mod support {
    pub mod tls;
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use oxi_telemetry::{
    AllowedDestination, AllowlistProjection, ClientTlsIdentity, ClientTlsOptions,
    ComplianceProfile, DestinationKind, OTEL_EXPORTER_OTLP_CERTIFICATE,
    OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE, OTEL_EXPORTER_OTLP_CLIENT_KEY,
    OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_PROTOCOL, OTLP_HTTP_CONTENT_TYPE_PROTOBUF,
    OtlpConfig, OtlpProviders, OtlpServiceIdentity, ResidencyRegion, TelemetryConfig,
    TelemetryError, TelemetryPerimeter, TlsError, build_aws_lc_client_config_with_options,
    build_otlp_providers_with_endpoints, install_aws_lc_provider,
};
use prost::Message as _;
use support::tls::{
    CapturedOtlpRequest, MtlsGrpcHandshakeProbe, MtlsGrpcServer, MtlsHttpServer, TempPemDir,
    TestPki,
};
use tracing_subscriber::layer::SubscriberExt as _;

fn isolated_loopback_config(addr: SocketAddr, mut otlp: OtlpConfig) -> TelemetryConfig {
    otlp.export_timeout = Duration::from_secs(2);
    otlp.shutdown_timeout = Duration::from_secs(2);
    otlp.scheduled_delay = Duration::from_secs(60);
    otlp.metrics_export_interval = Duration::from_secs(60);

    let region = ResidencyRegion::new("region-a").expect("region-a");
    let perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region.clone(),
        allowed_destinations: vec![AllowedDestination {
            destination_id: "tenant-a-loopback-mtls".to_owned(),
            kind: DestinationKind::OtlpCollector,
            scheme: "https".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: Some(addr.port()),
            region,
            operator_evidence: "policy-ref-mtls-test".to_owned(),
            project_binding: Some("tenant-a".to_owned()),
            is_shared_hub: false,
            allow_insecure_local_collector: false,
            performs_collection_storage: true,
        }],
        denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
    };

    let mut cfg = TelemetryConfig::offline("mtls-api", ComplianceProfile::None, perimeter);
    cfg.build = "0.1.0".to_owned();
    cfg.enable_network = true;
    cfg.otlp = Some(otlp);
    cfg
}

async fn emit_correlated_signals_and_shutdown(cfg: &TelemetryConfig) {
    let _ = install_aws_lc_provider().expect("install AWS-LC provider");
    let plan = cfg.validate().expect("validate telemetry config");
    let mut providers: OtlpProviders = build_otlp_providers_with_endpoints(
        cfg.otlp.as_ref().expect("otlp config"),
        plan.validated_otlp_endpoints
            .as_ref()
            .expect("validated endpoints"),
        plan.compliance,
        Arc::new(AllowlistProjection::new(plan.scrubber)),
        OtlpServiceIdentity {
            service_alias: "mtls-api",
            build: "0.1.0",
            slot: None,
            release_digest: None,
        },
    )
    .expect("build OTLP providers");

    {
        let tracer = providers
            .tracer_provider
            .as_ref()
            .expect("tracer provider")
            .tracer("mtls-test-tracer");
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .with(providers.tracing_log_bridge().expect("log bridge"));
        let _guard = tracing::subscriber::set_default(subscriber);

        let span = tracing::info_span!("mtls.correlated.request", route = "/v1/orders");
        let _entered = span.enter();
        tracing::info!(
            event = "mtls.order.accepted",
            "correlated log over custom CA mTLS"
        );
    }

    let meter = providers
        .meter_provider
        .as_ref()
        .expect("meter provider")
        .meter("mtls-test-meter");
    let counter = meter.u64_counter("mtls_exports_total").build();
    counter.add(1, &[KeyValue::new("route", "/v1/orders")]);

    providers.shutdown_async().await;
}

fn assert_correlated_signals_decoded(
    requests: &[CapturedOtlpRequest],
    traces_path: &str,
    logs_path: &str,
    metrics_path: &str,
) {
    let traces_req = requests
        .iter()
        .find(|r| r.path == traces_path)
        .unwrap_or_else(|| {
            panic!(
                "missing traces request at {traces_path}; received: {:?}",
                requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
            )
        });
    let logs_req = requests
        .iter()
        .find(|r| r.path == logs_path)
        .unwrap_or_else(|| {
            panic!(
                "missing logs request at {logs_path}; received: {:?}",
                requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
            )
        });
    let metrics_req = requests
        .iter()
        .find(|r| r.path == metrics_path)
        .unwrap_or_else(|| {
            panic!(
                "missing metrics request at {metrics_path}; received: {:?}",
                requests.iter().map(|r| r.path.as_str()).collect::<Vec<_>>()
            )
        });

    let decoded_traces =
        ExportTraceServiceRequest::decode(traces_req.body.as_slice()).expect("decode traces");
    let span = decoded_traces
        .resource_spans
        .iter()
        .flat_map(|rs| &rs.scope_spans)
        .flat_map(|ss| &ss.spans)
        .find(|s| s.name == "mtls.correlated.request")
        .expect("correlated span received over mTLS");
    assert_eq!(span.trace_id.len(), 16);
    assert_eq!(span.span_id.len(), 8);

    let decoded_logs =
        ExportLogsServiceRequest::decode(logs_req.body.as_slice()).expect("decode logs");
    let matching_log = decoded_logs
        .resource_logs
        .iter()
        .flat_map(|rl| &rl.scope_logs)
        .flat_map(|sl| &sl.log_records)
        .find(|lr| lr.trace_id == span.trace_id && lr.span_id == span.span_id)
        .expect("log record must share exact W3C trace_id and span_id with span");
    assert!(!matching_log.trace_id.is_empty());

    let decoded_metrics =
        ExportMetricsServiceRequest::decode(metrics_req.body.as_slice()).expect("decode metrics");
    let metric = decoded_metrics
        .resource_metrics
        .iter()
        .flat_map(|rm| &rm.scope_metrics)
        .flat_map(|sm| &sm.metrics)
        .find(|m| m.name == "mtls_exports_total")
        .expect("mtls_exports_total metric received over mTLS");
    assert_eq!(metric.name, "mtls_exports_total");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_webpki_only_rejects_private_ca_server_on_http_and_grpc() {
    let pki = TestPki::shared();

    let http_server = MtlsHttpServer::start(pki, false).expect("start private-CA HTTPS server");
    let http_cfg = isolated_loopback_config(
        http_server.addr(),
        OtlpConfig::http_protobuf(format!("https://{}", http_server.addr())),
    );
    emit_correlated_signals_and_shutdown(&http_cfg).await;
    assert!(
        http_server.requests().is_empty(),
        "default WebPKI roots must NOT trust a private CA over OTLP/HTTP"
    );
    assert_eq!(http_server.handshakes_ok(), 0);
    assert!(
        http_server.handshakes_failed() >= 1,
        "server must observe a real rejected TLS handshake on OTLP/HTTP"
    );

    let grpc_probe =
        MtlsGrpcHandshakeProbe::start(pki, false).expect("start private-CA gRPC handshake probe");
    let grpc_probe_cfg = isolated_loopback_config(
        grpc_probe.addr(),
        OtlpConfig::new(format!("https://{}", grpc_probe.addr())),
    );
    emit_correlated_signals_and_shutdown(&grpc_probe_cfg).await;
    assert_eq!(grpc_probe.handshakes_ok(), 0);
    assert!(
        grpc_probe.handshakes_failed() >= 1,
        "server must observe a real rejected TLS handshake on OTLP/gRPC"
    );

    let grpc_server = MtlsGrpcServer::start(pki, false)
        .await
        .expect("start private-CA tonic gRPC server");
    let grpc_cfg = isolated_loopback_config(
        grpc_server.addr(),
        OtlpConfig::new(format!("https://{}", grpc_server.addr())),
    );
    emit_correlated_signals_and_shutdown(&grpc_cfg).await;
    assert!(
        grpc_server.requests().is_empty(),
        "default WebPKI roots must NOT deliver OTLP/gRPC RPCs to a private CA server"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_without_client_cert_fails_against_mtls_server_on_http_and_grpc() {
    let pki = TestPki::shared();

    let http_server = MtlsHttpServer::start(pki, true).expect("start mTLS HTTP server");
    let http_cfg = isolated_loopback_config(
        http_server.addr(),
        OtlpConfig::http_protobuf(format!("https://{}", http_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone()),
    );
    emit_correlated_signals_and_shutdown(&http_cfg).await;
    assert!(
        http_server.requests().is_empty(),
        "mTLS HTTP server must reject clients without a client certificate"
    );
    assert_eq!(http_server.handshakes_ok(), 0);
    assert!(http_server.handshakes_failed() >= 1);

    let grpc_probe =
        MtlsGrpcHandshakeProbe::start(pki, true).expect("start mTLS gRPC handshake probe");
    let grpc_probe_cfg = isolated_loopback_config(
        grpc_probe.addr(),
        OtlpConfig::new(format!("https://{}", grpc_probe.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone()),
    );
    emit_correlated_signals_and_shutdown(&grpc_probe_cfg).await;
    assert_eq!(grpc_probe.handshakes_ok(), 0);
    assert!(grpc_probe.handshakes_failed() >= 1);

    let grpc_server = MtlsGrpcServer::start(pki, true)
        .await
        .expect("start mTLS tonic gRPC server");
    let grpc_cfg = isolated_loopback_config(
        grpc_server.addr(),
        OtlpConfig::new(format!("https://{}", grpc_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone()),
    );
    emit_correlated_signals_and_shutdown(&grpc_cfg).await;
    assert!(
        grpc_server.requests().is_empty(),
        "mTLS gRPC server must reject clients without a client certificate"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_with_wrong_ca_client_cert_fails_against_mtls_server_on_http_and_grpc() {
    let pki = TestPki::shared();
    let wrong_identity = ClientTlsIdentity::from_pem(
        pki.wrong_client_cert_pem.clone(),
        pki.wrong_client_key_pem.clone(),
    );

    let http_server = MtlsHttpServer::start(pki, true).expect("start mTLS HTTP server");
    let http_cfg = isolated_loopback_config(
        http_server.addr(),
        OtlpConfig::http_protobuf(format!("https://{}", http_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone())
            .with_client_identity(wrong_identity.clone()),
    );
    emit_correlated_signals_and_shutdown(&http_cfg).await;
    assert!(
        http_server.requests().is_empty(),
        "mTLS HTTP server must reject client cert signed by untrusted CA"
    );
    assert_eq!(http_server.handshakes_ok(), 0);
    assert!(http_server.handshakes_failed() >= 1);

    let grpc_probe =
        MtlsGrpcHandshakeProbe::start(pki, true).expect("start mTLS gRPC handshake probe");
    let grpc_probe_cfg = isolated_loopback_config(
        grpc_probe.addr(),
        OtlpConfig::new(format!("https://{}", grpc_probe.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone())
            .with_client_identity(wrong_identity.clone()),
    );
    emit_correlated_signals_and_shutdown(&grpc_probe_cfg).await;
    assert_eq!(grpc_probe.handshakes_ok(), 0);
    assert!(grpc_probe.handshakes_failed() >= 1);

    let grpc_server = MtlsGrpcServer::start(pki, true)
        .await
        .expect("start mTLS tonic gRPC server");
    let grpc_cfg = isolated_loopback_config(
        grpc_server.addr(),
        OtlpConfig::new(format!("https://{}", grpc_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone())
            .with_client_identity(wrong_identity),
    );
    emit_correlated_signals_and_shutdown(&grpc_cfg).await;
    assert!(
        grpc_server.requests().is_empty(),
        "mTLS gRPC server must reject client cert signed by untrusted CA"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_and_valid_mtls_succeeds_over_loopback_http_and_grpc_with_ip_san() {
    let pki = TestPki::shared();
    let valid_identity = ClientTlsIdentity::from_pem(
        pki.client_cert_pem.clone(),
        pki.client_key_pkcs8_pem.clone(),
    );

    // 1. OTLP/HTTP (:4318-style) with only custom CA + valid PKCS#8 client mTLS identity.
    let http_server = MtlsHttpServer::start(pki, true).expect("start mTLS HTTP server");
    let http_cfg = isolated_loopback_config(
        http_server.addr(),
        OtlpConfig::http_protobuf(format!("https://{}", http_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone())
            .with_client_identity(valid_identity.clone()),
    );
    emit_correlated_signals_and_shutdown(&http_cfg).await;

    let http_reqs = http_server.requests();
    assert!(http_server.handshakes_ok() >= 1);
    assert_eq!(http_server.handshakes_failed(), 0);
    for req in &http_reqs {
        assert_eq!(
            req.content_type.as_deref(),
            Some(OTLP_HTTP_CONTENT_TYPE_PROTOBUF)
        );
    }
    assert_correlated_signals_decoded(&http_reqs, "/v1/traces", "/v1/logs", "/v1/metrics");

    // 2. OTLP/gRPC (:4317-style) over IP-SAN 127.0.0.1 with only custom CA + valid mTLS identity.
    let grpc_server = MtlsGrpcServer::start(pki, true)
        .await
        .expect("start mTLS tonic gRPC server");
    let grpc_cfg = isolated_loopback_config(
        grpc_server.addr(),
        OtlpConfig::new(format!("https://{}", grpc_server.addr()))
            .with_only_custom_ca_pem(pki.server_ca_pem.clone())
            .with_client_identity(valid_identity),
    );
    emit_correlated_signals_and_shutdown(&grpc_cfg).await;

    let grpc_reqs = grpc_server.requests();
    for req in &grpc_reqs {
        assert_eq!(req.content_type.as_deref(), Some("application/grpc"));
    }
    assert_correlated_signals_decoded(
        &grpc_reqs,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );

    // 3. Env-var PEM file loading (`OTEL_EXPORTER_OTLP_*`, additive CA + SEC1 EC key) parity
    //    across BOTH OTLP/HTTP (`http/protobuf`) and OTLP/gRPC (`grpc`).
    let pem_dir = TempPemDir::new("env-mtls");
    let ca_file = pem_dir.write_file("ca.pem", &pki.server_ca_pem);
    let cert_file = pem_dir.write_file("client.crt.pem", &pki.client_cert_pem);
    let sec1_key_file = pem_dir.write_file("client.sec1.key.pem", &pki.client_key_sec1_pem);

    let http_server_env = MtlsHttpServer::start(pki, true).expect("start env mTLS HTTP server");
    let http_endpoint = format!("https://{}", http_server_env.addr());
    let env_http_otlp = OtlpConfig::from_env_with(|var| match var {
        OTEL_EXPORTER_OTLP_ENDPOINT => Some(http_endpoint.clone()),
        OTEL_EXPORTER_OTLP_PROTOCOL => Some("http/protobuf".to_owned()),
        OTEL_EXPORTER_OTLP_CERTIFICATE => Some(ca_file.display().to_string()),
        OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE => Some(cert_file.display().to_string()),
        OTEL_EXPORTER_OTLP_CLIENT_KEY => Some(sec1_key_file.display().to_string()),
        _ => None,
    })
    .expect("from_env_with valid TLS files for HTTP")
    .expect("configured HTTP OtlpConfig");
    assert!(!env_http_otlp.tls.replace_webpki_roots);
    let env_http_cfg = isolated_loopback_config(http_server_env.addr(), env_http_otlp);
    emit_correlated_signals_and_shutdown(&env_http_cfg).await;

    assert!(http_server_env.handshakes_ok() >= 1);
    assert_eq!(http_server_env.handshakes_failed(), 0);
    assert_correlated_signals_decoded(
        &http_server_env.requests(),
        "/v1/traces",
        "/v1/logs",
        "/v1/metrics",
    );

    let grpc_server_env = MtlsGrpcServer::start(pki, true)
        .await
        .expect("start env mTLS gRPC server");
    let grpc_endpoint = format!("https://{}", grpc_server_env.addr());
    let env_grpc_otlp = OtlpConfig::from_env_with(|var| match var {
        OTEL_EXPORTER_OTLP_ENDPOINT => Some(grpc_endpoint.clone()),
        OTEL_EXPORTER_OTLP_PROTOCOL => Some("grpc".to_owned()),
        OTEL_EXPORTER_OTLP_CERTIFICATE => Some(ca_file.display().to_string()),
        OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE => Some(cert_file.display().to_string()),
        OTEL_EXPORTER_OTLP_CLIENT_KEY => Some(sec1_key_file.display().to_string()),
        _ => None,
    })
    .expect("from_env_with valid TLS files for gRPC")
    .expect("configured gRPC OtlpConfig");
    assert!(!env_grpc_otlp.tls.replace_webpki_roots);
    let env_grpc_cfg = isolated_loopback_config(grpc_server_env.addr(), env_grpc_otlp);
    emit_correlated_signals_and_shutdown(&env_grpc_cfg).await;

    assert_correlated_signals_decoded(
        &grpc_server_env.requests(),
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );
}

#[test]
fn pre_network_fail_closed_validation_and_debug_redaction() {
    let pki = TestPki::shared();

    // 1. Empty CA with replace_webpki_roots = true fails closed on BOTH HTTP and gRPC pre-network.
    let empty_ca_opts = ClientTlsOptions {
        custom_ca_pem: None,
        replace_webpki_roots: true,
        client_identity: None,
    };
    assert_eq!(
        build_aws_lc_client_config_with_options(&[b"http/1.1"], &empty_ca_opts).unwrap_err(),
        TlsError::EmptyCaBundle
    );
    for otlp in [
        OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
            .with_tls_options(empty_ca_opts.clone()),
        OtlpConfig::new("https://otel.tenant-a.example:4317").with_tls_options(empty_ca_opts),
    ] {
        let mut cfg = TelemetryConfig::offline(
            "mtls-api",
            ComplianceProfile::None,
            TelemetryPerimeter::SharedInfra,
        );
        cfg.enable_network = true;
        cfg.otlp = Some(otlp);
        assert!(matches!(
            cfg.validate(),
            Err(TelemetryError::Tls(TlsError::EmptyCaBundle))
        ));
    }

    // 2. Malformed CA PEM (including mixed valid + corrupt cert or private key inside CA bundle).
    let mut mixed_ca = pki.server_ca_pem.clone();
    mixed_ca.extend_from_slice(b"\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    assert!(matches!(
        build_aws_lc_client_config_with_options(
            &[b"h2"],
            &ClientTlsOptions::default().with_only_custom_ca_pem(mixed_ca),
        ),
        Err(TlsError::InvalidCaPem(_))
    ));

    let mut key_in_ca = pki.server_ca_pem.clone();
    key_in_ca.extend_from_slice(&pki.client_key_pkcs8_pem);
    assert!(matches!(
        build_aws_lc_client_config_with_options(
            &[b"h2"],
            &ClientTlsOptions::default().with_only_custom_ca_pem(key_in_ca),
        ),
        Err(TlsError::InvalidCaPem(_))
    ));

    // 3. Malformed client cert PEM.
    let bad_client_cert = ClientTlsOptions::default().with_client_identity(
        ClientTlsIdentity::from_pem(b"not a certificate", pki.client_key_pkcs8_pem.clone()),
    );
    assert!(matches!(
        build_aws_lc_client_config_with_options(&[b"http/1.1"], &bad_client_cert),
        Err(TlsError::InvalidClientCertPem(_))
    ));

    // 4. Malformed / duplicate client key PEM.
    let bad_client_key = ClientTlsOptions::default().with_client_identity(
        ClientTlsIdentity::from_pem(pki.client_cert_pem.clone(), b"not a key"),
    );
    assert!(matches!(
        build_aws_lc_client_config_with_options(&[b"http/1.1"], &bad_client_key),
        Err(TlsError::InvalidClientKeyPem(_))
    ));

    let mut duplicate_keys = pki.client_key_pkcs8_pem.clone();
    duplicate_keys.extend_from_slice(&pki.wrong_client_key_pem);
    let dup_key_opts = ClientTlsOptions::default().with_client_identity(
        ClientTlsIdentity::from_pem(pki.client_cert_pem.clone(), duplicate_keys),
    );
    assert!(matches!(
        build_aws_lc_client_config_with_options(&[b"h2"], &dup_key_opts),
        Err(TlsError::InvalidClientKeyPem(_))
    ));

    // 5. Mismatched client cert/key pair fails closed pre-network for BOTH HTTP and gRPC.
    let mismatched_identity = ClientTlsIdentity::from_pem(
        pki.client_cert_pem.clone(),
        pki.wrong_client_key_pem.clone(),
    );
    let mismatched_opts = ClientTlsOptions::default()
        .with_only_custom_ca_pem(pki.server_ca_pem.clone())
        .with_client_identity(mismatched_identity);
    assert!(matches!(
        build_aws_lc_client_config_with_options(&[b"http/1.1"], &mismatched_opts),
        Err(TlsError::InvalidClientIdentity(_))
    ));
    for otlp in [
        OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
            .with_tls_options(mismatched_opts.clone()),
        OtlpConfig::new("https://otel.tenant-a.example:4317").with_tls_options(mismatched_opts),
    ] {
        let mut tcfg = TelemetryConfig::offline(
            "mtls-api",
            ComplianceProfile::None,
            TelemetryPerimeter::SharedInfra,
        );
        tcfg.enable_network = true;
        tcfg.otlp = Some(otlp);
        assert!(matches!(
            tcfg.validate(),
            Err(TelemetryError::Tls(TlsError::InvalidClientIdentity(_)))
        ));
    }

    // 6. Half-configured OTLP client mTLS env vars fail closed with IncompleteClientIdentity.
    let pem_dir = TempPemDir::new("env-fail-closed");
    let cert_file = pem_dir.write_file("client.crt.pem", &pki.client_cert_pem);
    let key_file = pem_dir.write_file("client.key.pem", &pki.client_key_pkcs8_pem);

    let cert_only_err = OtlpConfig::from_env_with(|var| match var {
        OTEL_EXPORTER_OTLP_ENDPOINT => Some("https://otel.tenant-a.example:4318".to_owned()),
        OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE => Some(cert_file.display().to_string()),
        _ => None,
    })
    .unwrap_err();
    assert!(matches!(
        cert_only_err,
        TelemetryError::Tls(TlsError::IncompleteClientIdentity)
    ));

    let key_only_err = OtlpConfig::from_env_with(|var| match var {
        OTEL_EXPORTER_OTLP_ENDPOINT => Some("https://otel.tenant-a.example:4318".to_owned()),
        OTEL_EXPORTER_OTLP_CLIENT_KEY => Some(key_file.display().to_string()),
        _ => None,
    })
    .unwrap_err();
    assert!(matches!(
        key_only_err,
        TelemetryError::Tls(TlsError::IncompleteClientIdentity)
    ));

    // 7. Nonexistent cert file fails closed via TlsFileRead.
    let missing_path = pem_dir.path().join("does-not-exist.pem");
    let missing_ca_err = OtlpConfig::from_env_with(|var| match var {
        OTEL_EXPORTER_OTLP_ENDPOINT => Some("https://otel.tenant-a.example:4318".to_owned()),
        OTEL_EXPORTER_OTLP_CERTIFICATE => Some(missing_path.display().to_string()),
        _ => None,
    })
    .unwrap_err();
    assert!(matches!(
        missing_ca_err,
        TelemetryError::Tls(TlsError::TlsFileRead {
            kind: "CA certificate",
            ..
        })
    ));

    // 8. Debug redaction: private key PEM header and body bytes NEVER appear in Debug output.
    let valid_identity = ClientTlsIdentity::from_pem(
        pki.client_cert_pem.clone(),
        pki.client_key_pkcs8_pem.clone(),
    );
    let key_text = String::from_utf8_lossy(&pki.client_key_pkcs8_pem);
    let key_body_line = key_text
        .lines()
        .find(|line| !line.starts_with("-----") && line.len() >= 16)
        .expect("non-header base64 line in generated test key");

    let otlp_cfg = OtlpConfig::http_protobuf("https://otel.tenant-a.example:4318")
        .with_only_custom_ca_pem(pki.server_ca_pem.clone())
        .with_client_identity(valid_identity.clone());

    for debug_repr in [
        format!("{valid_identity:?}"),
        format!("{:?}", otlp_cfg.tls),
        format!("{otlp_cfg:?}"),
    ] {
        assert!(
            debug_repr.contains("<redacted>"),
            "Debug output must explicitly redact private key: {debug_repr}"
        );
        assert!(
            !debug_repr.contains("PRIVATE KEY"),
            "Debug output must never contain PEM private key header: {debug_repr}"
        );
        assert!(
            !debug_repr.contains(key_body_line),
            "Debug output must never contain private key bytes"
        );
    }
}
