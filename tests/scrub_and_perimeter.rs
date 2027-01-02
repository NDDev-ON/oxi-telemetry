use std::collections::BTreeMap;
use std::io;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxi_telemetry::{
    AllowedDestination, AllowlistProjection, ComplianceProfile, DeploymentSlot, DestinationKind,
    ErrorCategory, LatencyBucket, PerimeterError, ProjectedMethod, ProjectingStderrLayer,
    ResidencyRegion, ScrubError, ScrubProfile, Scrubber, StatusClass, TelemetryConfig,
    TelemetryError, TelemetryPerimeter, TransferDecision, build_aws_lc_client_config,
    install_aws_lc_provider, validate_destination_with_proxy_env,
};
use serde_json::json;
use tracing_subscriber::layer::SubscriberExt as _;

#[test]
fn secrets_default_scrubs_all_credential_classes_and_is_idempotent() {
    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
    let tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let age = concat!("AGE-SECRET-", "KEY-1TESTEXAMPLEVALUE0000000000000000");
    let jwt = concat!(
        "eyJhbGciOiJFZERTQSJ9.",
        "eyJzdWIiOiJ1c2VyXzEyMyJ9.",
        "c2lnbmF0dXJlX2J5dGVzXzAxMjM0NTY3ODk"
    );
    let dsn = concat!(
        "https://",
        "0123456789abcdef0123456789abcdef",
        "@o12345.ingest.example.invalid/67890"
    );
    let cred_url = concat!(
        "postgres://",
        "admin:sup3rS3cret",
        "@db.tenant-a.example:5432/app"
    );
    let pem = concat!(
        "-----BEGIN PRIVATE ",
        "KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE ",
        "KEY-----"
    );
    let input = format!(
        "email=ops@example.org ip=10.42.8.9 Authorization: Bearer abcdef1234567890 \
         url={cred_url}?token=qrySecret99&api_key=keyVal42 \
         json={{\"password\":\"top-secret\"}} jwt={jwt} tok={tok} age={age} dsn={dsn} key={pem}"
    );

    let actual = scrubber.scrub_text(&input);

    for leaked in [
        "ops@example.org",
        "10.42.8.9",
        "abcdef1234567890",
        "sup3rS3cret",
        "qrySecret99",
        "keyVal42",
        "top-secret",
        jwt,
        tok,
        age,
        dsn,
        "MIIEvQIBADANBg",
    ] {
        assert!(
            !actual.contains(leaked),
            "secret '{leaked}' leaked in: {actual}"
        );
    }
    assert!(actual.contains("[REDACTED_EMAIL]"));
    assert!(actual.contains("[REDACTED_IP]"));
    assert!(actual.contains("[REDACTED_CREDENTIALS]"));
    assert!(actual.contains("[REDACTED_JWT]"));
    assert!(actual.contains("[REDACTED_TOKEN]"));
    assert!(actual.contains("[REDACTED_DSN]"));
    assert!(actual.contains("[REDACTED_PRIVATE_KEY]"));

    assert_eq!(scrubber.scrub_text(&actual), actual);
}

#[test]
fn strict_profile_scrubs_ipv6_phones_cards_unicode_obfuscation_and_denies_free_text() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    // Includes Unicode en-dash (\u{2013}), non-breaking space (\u{00A0}), zero-width space (\u{200B}),
    // and fullwidth ASCII digits (\u{FF14}) to exercise NFKC and confusable normalization.
    let input = "at 2026-12-17T15:00:00Z rust=std::fmt::Display \
         phone=+44\u{00A0}(20)\u{2013}7946-0958 \
         card=\u{FF14}000\u{2013}0000\u{200B}-0000-0002 \
         passport=DOC-99887766 full_name=Alex Sample, \
         ipv6=::ffff:192.0.2.1 full_v6=2001:db8:85a3::8a2e:370:7334 \
         address=742 Sample Way";

    let actual = scrubber.scrub_text(input);
    assert!(
        actual.contains("2026-12-17T15:00:00Z"),
        "timestamp damaged: {actual}"
    );
    assert!(
        actual.contains("rust=std::fmt::Display"),
        "rust path damaged: {actual}"
    );

    for leaked in [
        "7946-0958",
        "4000-0000-0000-0002",
        "0000-0002",
        "DOC-99887766",
        "Alex Sample",
        "742 Sample Way",
        "192.0.2.1",
        "2001:db8:85a3::8a2e:370:7334",
    ] {
        assert!(
            !actual.contains(leaked),
            "strict token '{leaked}' leaked in: {actual}"
        );
    }

    assert!(actual.contains("[REDACTED_PHONE]"), "actual={actual}");
    assert!(actual.contains("[REDACTED_CARD]"), "actual={actual}");
    assert!(actual.contains("[REDACTED_DOC_ID]"), "actual={actual}");
    assert!(actual.contains("[REDACTED_NAME]"), "actual={actual}");
    assert!(actual.contains("[REDACTED_ADDRESS]"), "actual={actual}");
    assert!(actual.contains("[REDACTED_IP]"), "actual={actual}");

    let payload = json!({
        "phone": "+1 202-555-0142",
        "passport": "P99887766",
        "full_name": "Alex Sample",
        "address": "742 Sample Way",
        "status": "ok"
    });
    let cleaned = scrubber.scrub_json(&payload);
    assert_eq!(cleaned["phone"], "[REDACTED]");
    assert_eq!(cleaned["passport"], "[REDACTED]");
    assert_eq!(cleaned["full_name"], "[REDACTED]");
    assert_eq!(cleaned["address"], "[REDACTED]");
    assert_eq!(cleaned["status"], "ok");

    assert_eq!(
        scrubber.scrub_free_text("arbitrary note with name"),
        "[REDACTED_FREE_TEXT]"
    );
    assert_eq!(scrubber.scrub_text(&actual), actual);
}

#[test]
fn compliance_profiles_fail_closed_on_unknown_downgrades_and_invalid_custom_regex() {
    for unknown in ["lab", "standard", "gdpr", "custom-law"] {
        assert!(
            unknown.parse::<ComplianceProfile>().is_err(),
            "'{unknown}' must fail closed"
        );
    }
    assert_eq!(
        "minimized".parse::<ComplianceProfile>().expect("minimized"),
        ComplianceProfile::Minimized
    );
    assert_eq!(
        "strict".parse::<ComplianceProfile>().expect("strict"),
        ComplianceProfile::Strict
    );
    assert!(
        ComplianceProfile::Strict
            .validate_scrub_profile(ScrubProfile::SecretsDefault)
            .is_err()
    );
    assert_eq!(
        ComplianceProfile::Minimized
            .validate_scrub_profile(ScrubProfile::Strict)
            .expect("upgrade allowed"),
        ScrubProfile::Strict
    );

    let mut cfg = TelemetryConfig::offline(
        "orders-api",
        ComplianceProfile::Strict,
        TelemetryPerimeter::SharedInfra,
    );
    cfg.extra_scrub_patterns = vec!["[unclosed-regex".to_owned()];
    let err = oxi_telemetry::init(&cfg)
        .err()
        .expect("invalid regex must stop init");
    assert!(matches!(
        err,
        TelemetryError::Scrub(ScrubError::InvalidPattern { .. })
    ));

    // Strict compliance with network enabled MUST reject SharedInfra perimeter even without exporters.
    let mut strict_shared = TelemetryConfig::offline(
        "orders-api",
        ComplianceProfile::Strict,
        TelemetryPerimeter::SharedInfra,
    );
    strict_shared.enable_network = true;
    let err = strict_shared
        .validate()
        .expect_err("Strict + SharedInfra + enable_network must fail closed");
    assert!(matches!(
        err,
        TelemetryError::Perimeter(PerimeterError::ResidencyViolation { .. })
    ));
}

#[test]
fn allowlist_projection_keeps_only_bounded_domain_fields_and_strips_everything_else() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = AllowlistProjection::new(scrubber);

    let mut raw = BTreeMap::new();
    raw.insert("service_alias".to_owned(), json!("orders-api"));
    raw.insert("build".to_owned(), json!("0.1.0+abc1234"));
    raw.insert("route_template".to_owned(), json!("/v1/orders/{id}"));
    raw.insert("method".to_owned(), json!("POST"));
    raw.insert("status_class".to_owned(), json!("2xx"));
    raw.insert("latency_bucket".to_owned(), json!("50_250ms"));
    raw.insert("error_category".to_owned(), json!("validation"));
    raw.insert("slot".to_owned(), json!("blue"));
    raw.insert(
        "release_digest".to_owned(),
        json!("sha256:deadbeef01234567"),
    );
    raw.insert(
        "trace_id".to_owned(),
        json!("4bf92f3577b34da6a3ce929d0e0e4736"),
    );
    raw.insert(
        "raw_path".to_owned(),
        json!("/v1/orders/123456789012?token=abc"),
    );
    raw.insert("cookie".to_owned(), json!("sid=secret"));
    raw.insert("client_ip".to_owned(), json!("192.168.1.50"));
    raw.insert("user_id".to_owned(), json!("usr_9988"));
    raw.insert("headers".to_owned(), json!({"authorization": "Bearer xyz"}));
    raw.insert("breadcrumbs".to_owned(), json!(["raw step"]));
    raw.insert(
        "panic_locals".to_owned(),
        json!({"card": "4000-0000-0000-0002"}),
    );

    let projected = projection.project_map(&raw);
    assert_eq!(projected.service_alias.as_deref(), Some("orders-api"));
    assert_eq!(projected.route_template.as_deref(), Some("/v1/orders/{id}"));
    assert_eq!(projected.method, Some(ProjectedMethod::Post));
    assert_eq!(projected.status_class, Some(StatusClass::Success2xx));
    assert_eq!(projected.latency_bucket, Some(LatencyBucket::Ms50To250));
    assert_eq!(projected.error_category, Some(ErrorCategory::Validation));
    assert_eq!(projected.slot, Some(DeploymentSlot::Blue));
    assert_eq!(projected.dropped_fields, 7);
    assert_eq!(projected.rejected_values, 0);

    let out_json = projected.to_json_value();
    let serialized = out_json.to_string();
    for forbidden in [
        "123456789012",
        "sid=secret",
        "192.168.1.50",
        "usr_9988",
        "Bearer",
        "4000-0000",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "leaked '{forbidden}' in {serialized}"
        );
    }

    let bad = projection.project_json(&json!({
        "route_template": "/v1/orders/550e8400-e29b-41d4-a716-446655440000",
        "method": "DROP_TABLE",
        "status_class": "999",
        "trace_id": "00000000000000000000000000000000",
        "service_alias": {"nested": "bad"}
    }));
    assert_eq!(bad.route_template, None);
    assert_eq!(bad.method, None);
    assert_eq!(bad.status_class, None);
    assert_eq!(bad.trace_id, None);
    assert_eq!(bad.service_alias, None);
    assert_eq!(bad.rejected_values, 5);
}

#[test]
fn perimeter_rejects_denied_hosts_shared_hub_proxies_unattested_localhost_and_unapproved_transfers()
{
    let region_a = ResidencyRegion::new("region-a").expect("region-a");
    let region_b = ResidencyRegion::new("region-b").expect("region-b");

    let region_a_destination = AllowedDestination {
        destination_id: "tenant-a-otel".to_owned(),
        kind: DestinationKind::OtlpCollector,
        scheme: "https".to_owned(),
        host: "otel.tenant-a.example".to_owned(),
        port: Some(4317),
        region: region_a.clone(),
        operator_evidence: "policy-ref-001".to_owned(),
        project_binding: Some("tenant-a".to_owned()),
        is_shared_hub: false,
        allow_insecure_local_collector: false,
        performs_collection_storage: true,
    };

    let shared_hub_flagged = AllowedDestination {
        destination_id: "flagged-hub".to_owned(),
        kind: DestinationKind::OtlpCollector,
        scheme: "https".to_owned(),
        host: "flagged.tenant-a.example".to_owned(),
        port: Some(4317),
        region: region_a.clone(),
        operator_evidence: "policy-ref-001".to_owned(),
        project_binding: Some("tenant-a".to_owned()),
        is_shared_hub: true,
        allow_insecure_local_collector: false,
        performs_collection_storage: true,
    };

    let isolated_perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region_a.clone(),
        allowed_destinations: vec![region_a_destination, shared_hub_flagged],
        denied_hosts: vec!["shared-hub.example.invalid".to_owned()],
    };

    // Approved in-region destination succeeds.
    let ok = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "https://otel.tenant-a.example:4317",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    );
    assert!(ok.is_ok(), "approved collector must pass: {ok:?}");

    // Caller-supplied denied_hosts (exact and subdomain) fail closed with SharedHubForbidden.
    for denied in [
        "https://shared-hub.example.invalid:4317",
        "https://ingest.shared-hub.example.invalid:4317",
    ] {
        let hub_err = validate_destination_with_proxy_env(
            &isolated_perimeter,
            ComplianceProfile::Strict,
            denied,
            DestinationKind::OtlpCollector,
            &[],
            |_| None,
        )
        .expect_err("denied host must be rejected on Isolated");
        assert!(matches!(hub_err, PerimeterError::SharedHubForbidden { .. }));
    }

    // Destination flagged is_shared_hub = true fails closed with SharedHubForbidden.
    let flagged_err = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "https://flagged.tenant-a.example:4317",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    )
    .expect_err("is_shared_hub destination must be rejected on Isolated");
    assert!(matches!(
        flagged_err,
        PerimeterError::SharedHubForbidden { .. }
    ));

    // Unattested localhost is NEVER implicitly trusted.
    let local_err = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "http://127.0.0.1:4317",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    )
    .expect_err("unattested localhost must be rejected");
    assert!(matches!(
        local_err,
        PerimeterError::DestinationNotAllowlisted { .. }
    ));

    // Ambient HTTPS_PROXY override rejected on Isolated.
    let proxy_err = validate_destination_with_proxy_env(
        &isolated_perimeter,
        ComplianceProfile::Strict,
        "https://otel.tenant-a.example:4317",
        DestinationKind::OtlpCollector,
        &[],
        |k| (k == "HTTPS_PROXY").then(|| "http://proxy.example.invalid:3128".to_owned()),
    )
    .expect_err("ambient proxy override must be rejected");
    assert!(matches!(proxy_err, PerimeterError::ProxyViolation { .. }));

    // Out-of-region destination denied by default without an active TransferDecision.
    let cross_region_dest = AllowedDestination {
        destination_id: "region-b-sink".to_owned(),
        kind: DestinationKind::OtlpCollector,
        scheme: "https".to_owned(),
        host: "otel.region-b.example".to_owned(),
        port: Some(4317),
        region: region_b.clone(),
        operator_evidence: "policy-ref-002".to_owned(),
        project_binding: Some("tenant-a".to_owned()),
        is_shared_hub: false,
        allow_insecure_local_collector: false,
        performs_collection_storage: true,
    };
    let transfer_perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region_a.clone(),
        allowed_destinations: vec![cross_region_dest],
        denied_hosts: Vec::new(),
    };

    let denied_default = validate_destination_with_proxy_env(
        &transfer_perimeter,
        ComplianceProfile::Strict,
        "https://otel.region-b.example:4317",
        DestinationKind::OtlpCollector,
        &[],
        |_| None,
    )
    .expect_err("out-of-region destination must be denied without TransferDecision");
    assert!(matches!(
        denied_default,
        PerimeterError::ResidencyViolation { .. }
    ));

    // Decision that is unapproved or lacks collection-stage authorization still fails closed.
    let unapproved_decision = TransferDecision {
        decision_id: "DEC-2026-01".to_owned(),
        purpose: "observability".to_owned(),
        authority_ref: "policy-ref-002".to_owned(),
        destination_region: region_b.clone(),
        destination_host: "otel.region-b.example".to_owned(),
        approved: false,
        revoked: false,
        allows_collection_storage: true,
    };
    assert!(
        validate_destination_with_proxy_env(
            &transfer_perimeter,
            ComplianceProfile::Strict,
            "https://otel.region-b.example:4317",
            DestinationKind::OtlpCollector,
            std::slice::from_ref(&unapproved_decision),
            |_| None,
        )
        .is_err()
    );

    let no_collection_decision = TransferDecision {
        approved: true,
        allows_collection_storage: false,
        ..unapproved_decision.clone()
    };
    assert!(
        validate_destination_with_proxy_env(
            &transfer_perimeter,
            ComplianceProfile::Strict,
            "https://otel.region-b.example:4317",
            DestinationKind::OtlpCollector,
            std::slice::from_ref(&no_collection_decision),
            |_| None,
        )
        .is_err()
    );

    // Complete approved decision passes.
    let valid_decision = TransferDecision {
        approved: true,
        allows_collection_storage: true,
        ..unapproved_decision
    };
    assert!(
        validate_destination_with_proxy_env(
            &transfer_perimeter,
            ComplianceProfile::Strict,
            "https://otel.region-b.example:4317",
            DestinationKind::OtlpCollector,
            std::slice::from_ref(&valid_decision),
            |_| None,
        )
        .is_ok()
    );

    // Any revoked decision for (host, region) overrides earlier approved grants.
    let mut revoked_decision = valid_decision.clone();
    revoked_decision.decision_id = "DEC-2026-02-REVOKED".to_owned();
    revoked_decision.revoked = true;
    assert!(
        validate_destination_with_proxy_env(
            &transfer_perimeter,
            ComplianceProfile::Strict,
            "https://otel.region-b.example:4317",
            DestinationKind::OtlpCollector,
            &[valid_decision, revoked_decision],
            |_| None,
        )
        .is_err(),
        "revocation must override prior grants"
    );

    // Sentry DSN credentials must be stripped from ValidatedDestination.canonical_url.
    let sentry_perimeter = TelemetryPerimeter::Isolated {
        project_id: "tenant-a".to_owned(),
        allowed_region: region_a.clone(),
        allowed_destinations: vec![AllowedDestination {
            destination_id: "tenant-a-sentry".to_owned(),
            kind: DestinationKind::SentryIngest,
            scheme: "https".to_owned(),
            host: "sentry.tenant-a.example".to_owned(),
            port: Some(443),
            region: region_a,
            operator_evidence: "policy-ref-001".to_owned(),
            project_binding: Some("tenant-a".to_owned()),
            is_shared_hub: false,
            allow_insecure_local_collector: false,
            performs_collection_storage: true,
        }],
        denied_hosts: Vec::new(),
    };
    let validated_sentry = validate_destination_with_proxy_env(
        &sentry_perimeter,
        ComplianceProfile::Strict,
        "https://0123456789abcdef0123456789abcdef:secretPass@sentry.tenant-a.example/42",
        DestinationKind::SentryIngest,
        &[],
        |_| None,
    )
    .expect("approved Sentry DSN must validate");
    assert_eq!(
        validated_sentry.canonical_url,
        "https://sentry.tenant-a.example/42"
    );
    assert!(!validated_sentry.canonical_url.contains("0123456789abcdef"));
    assert!(!validated_sentry.canonical_url.contains("secretPass"));
}

#[derive(Clone, Default)]
struct BufferMakeWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

struct BufferWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl io::Write for BufferWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Ok(mut guard) = self.buf.lock() {
            guard.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferMakeWriter {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter {
            buf: Arc::clone(&self.buf),
        }
    }
}

#[test]
fn stderr_layer_projects_and_scrubs_events_before_writing() {
    let scrubber = Scrubber::new(ScrubProfile::Strict).expect("scrubber");
    let projection = Arc::new(AllowlistProjection::new(scrubber));
    let sink = BufferMakeWriter::default();
    let layer = ProjectingStderrLayer::with_writer(projection, true, sink.clone());
    let subscriber = tracing_subscriber::registry().with(layer);

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            service_alias = "orders-api",
            route_template = "/v1/orders/{id}",
            method = "POST",
            card_number = "4000-0000-0000-0002",
            user_id = "usr_999",
            cookie = "sid=secretCookieVal",
            "customer Alex Sample failed with Bearer rawToken123"
        );
    });

    let written = String::from_utf8(sink.buf.lock().expect("lock").clone()).expect("utf8");
    let parsed: serde_json::Value = serde_json::from_str(written.trim()).expect("json line");
    assert_eq!(parsed["fields"]["service_alias"], "orders-api");
    assert_eq!(parsed["fields"]["route_template"], "/v1/orders/{id}");
    assert_eq!(parsed["fields"]["method"], "POST");
    assert_eq!(parsed["message"], "[REDACTED_FREE_TEXT]");
    assert_eq!(parsed["dropped_fields"], 3);

    for leaked in [
        "4000-0000-0000-0002",
        "usr_999",
        "secretCookieVal",
        "Alex Sample",
        "rawToken123",
    ] {
        assert!(
            !written.contains(leaked),
            "raw PII/secret '{leaked}' leaked to stderr: {written}"
        );
    }
}

#[test]
fn stderr_layer_keeps_the_given_event_name_and_drops_the_made_up_one() {
    for (profile, strict) in [
        (ScrubProfile::Strict, true),
        (ScrubProfile::SecretsDefault, false),
    ] {
        let scrubber = Scrubber::new(profile).expect("scrubber");
        let sink = BufferMakeWriter::default();
        let layer = ProjectingStderrLayer::with_writer(
            Arc::new(AllowlistProjection::new(scrubber)),
            strict,
            sink.clone(),
        );
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
            tracing::warn!(name: "key_file_rejected", error_category = "config", "why it failed");
            tracing::warn!(error_category = "config", "no name was given");
            tracing::warn!(name: "user@example.invalid", "not a technical name");
        });

        let written = String::from_utf8(sink.buf.lock().expect("lock").clone()).expect("utf8");
        let lines: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["event"], "key_file_rejected");
        assert_eq!(lines[0]["fields"]["error_category"], "config");
        assert_eq!(lines[0]["message"] == "[REDACTED_FREE_TEXT]", strict);
        for line in &lines[1..] {
            assert!(line.get("event").is_none(), "{line}");
        }
        assert!(!written.contains("scrub_and_perimeter.rs"), "{written}");
    }
}

#[test]
fn denied_destination_and_offline_mode_make_zero_network_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback canary");
    let addr = listener.local_addr().expect("local addr");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking canary");

    let connections = Arc::new(AtomicUsize::new(0));
    let conn_counter = Arc::clone(&connections);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            if listener.accept().is_ok() {
                conn_counter.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let region_a = ResidencyRegion::new("region-a").expect("region-a");
    let offline_cfg = TelemetryConfig::offline(
        "canary-svc",
        ComplianceProfile::Strict,
        TelemetryPerimeter::Isolated {
            project_id: "tenant-a".to_owned(),
            allowed_region: region_a.clone(),
            allowed_destinations: Vec::new(),
            denied_hosts: Vec::new(),
        },
    );
    let guard = oxi_telemetry::init(&offline_cfg).expect("offline init must succeed");
    assert!(!guard.network_enabled());
    drop(guard);

    #[cfg(feature = "otlp")]
    {
        let mut denied_cfg = TelemetryConfig::offline(
            "canary-svc",
            ComplianceProfile::Strict,
            TelemetryPerimeter::Isolated {
                project_id: "tenant-a".to_owned(),
                allowed_region: region_a,
                allowed_destinations: Vec::new(),
                denied_hosts: Vec::new(),
            },
        );
        denied_cfg.enable_network = true;
        denied_cfg.otlp = Some(oxi_telemetry::OtlpConfig::new(format!("http://{addr}")));
        let err = oxi_telemetry::init(&denied_cfg)
            .err()
            .expect("denied destination must fail init");
        assert!(matches!(err, TelemetryError::Perimeter(_)));
    }

    let _ = addr;
    std::thread::sleep(Duration::from_millis(60));
    stop.store(true, Ordering::Relaxed);
    thread.join().expect("join canary thread");

    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "offline/denied telemetry must perform ZERO network connection attempts"
    );
}

#[test]
fn aws_lc_tls_provider_install_and_explicit_client_config_succeed() {
    let first = install_aws_lc_provider().expect("AWS-LC install/verify must succeed");
    let second = install_aws_lc_provider().expect("second check must see AWS-LC incumbent");
    assert_eq!(
        second,
        oxi_telemetry::TlsProviderStatus::AlreadyInstalledAwsLc
    );
    let _ = first;

    let client_cfg = build_aws_lc_client_config(&[b"h2", b"http/1.1"])
        .expect("explicit AWS-LC ClientConfig must build");
    assert_eq!(client_cfg.alpn_protocols.len(), 2);
}

#[test]
fn redaction_parity_covers_refresh_google_scram_proxy_and_session_keys_on_stderr_and_json() {
    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault).expect("scrubber");
    let ghr = concat!("ghr_", "aaaa0000bbbb1111cccc2222dddd3333eeee");
    let gapi = concat!("AIza", "SyAA0000bbbb1111cccc2222dddd3333eee");
    let scram_salt = "YWFhYWFhYWFhYWFhYWFhYQ==";
    let scram_stored = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi";
    let scram_server = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj";
    let scram = format!("SCRAM-SHA-256$4096:{scram_salt}${scram_stored}:{scram_server}");
    let header_val = concat!("Basic ", "YWFhYWFhYWFhYWFhYWFh");

    // End-to-end ProjectingStderrLayer scenario (real tracing subscriber -> JSON line output).
    let buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    struct SharedBufWriter(Arc<Mutex<Vec<u8>>>);
    impl io::Write for SharedBufWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock buf").extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let writer_buf = Arc::clone(&buf);
    let layer = ProjectingStderrLayer::with_writer(
        Arc::new(AllowlistProjection::new(scrubber.clone())),
        false,
        move || SharedBufWriter(Arc::clone(&writer_buf)),
    );
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            proxy_authorization = header_val,
            credential = "credSecretCanary",
            session_id = "sessIdCanary",
            session_count = 7_u64,
            "sync ghr={ghr} gapi={gapi} pg={scram}"
        );
    });

    let line = String::from_utf8(buf.lock().expect("lock buf").clone()).expect("utf8 stderr json");
    for forbidden in [
        ghr,
        gapi,
        "SCRAM-SHA-256",
        scram_salt,
        scram_stored,
        scram_server,
        "YWFhYWFhYWFhYWFhYWFh",
        "credSecretCanary",
        "sessIdCanary",
    ] {
        assert!(
            !line.contains(forbidden),
            "synthetic secret '{forbidden}' leaked into stderr JSON: {line}"
        );
    }
    assert!(line.contains("[REDACTED_TOKEN]"), "line={line}");
    assert!(line.contains("[REDACTED]"), "line={line}");
    assert!(
        line.contains("\"session_count\":\"7\"") || line.contains("\"session_count\":7"),
        "ordinary technical counter session_count must be preserved: {line}"
    );

    // Structured JSON scrubbing preserves benign technical metadata while redacting sensitive keys.
    let payload = json!({
        "gen_ai.input.messages_ref.0": "ref-canary-0",
        "gen-ai:output/messages_ref-1": "ref-canary-1",
        "gen_ai.system_instructions_ref.0": "sys-ref-canary",
        "gen_ai.usage.input_tokens": 42,
        "gen_ai.provider.name": "synthetic-provider",
        "credential": "credSecretCanary",
        "session_id": "sessIdCanary",
        "session_count": 7
    });
    let scrubbed_json = scrubber.scrub_json(&payload);
    assert_eq!(scrubbed_json["gen_ai.input.messages_ref.0"], "[REDACTED]");
    assert_eq!(scrubbed_json["gen-ai:output/messages_ref-1"], "[REDACTED]");
    assert_eq!(
        scrubbed_json["gen_ai.system_instructions_ref.0"],
        "[REDACTED]"
    );
    assert_eq!(scrubbed_json["gen_ai.usage.input_tokens"], 42);
    assert_eq!(scrubbed_json["gen_ai.provider.name"], "synthetic-provider");
    assert_eq!(scrubbed_json["credential"], "[REDACTED]");
    assert_eq!(scrubbed_json["session_id"], "[REDACTED]");
    assert_eq!(scrubbed_json["session_count"], 7);
}
