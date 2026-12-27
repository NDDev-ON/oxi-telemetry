//! Verifies that the panic hook emits one structured `process.panicked` line on stderr with source
//! location, thread name, and active `trace_id`, without leaking panic text, and that invalid
//! delivery environment variables emit `telemetry.variable_ignored` naming only the variable.

use std::process::Command;
use std::str::FromStr as _;

use oxi_telemetry::{ComplianceProfile, TelemetryConfig, TelemetryPerimeter};
use serde_json::Value;

const CHILD_PROFILE: &str = "OXI_TELEMETRY_PANIC_PROFILE";
const CHILD_TEST: &str = "the_program_that_panics";
const PERSON: &str = "Alex Sample";
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const INVALID_SLOT: &str = "purple-slot-secret";

#[test]
fn a_panic_is_one_line_with_its_place_and_its_trace_number_and_without_its_text() {
    if std::env::var_os(CHILD_PROFILE).is_some() {
        return;
    }
    for profile in ["none", "minimized", "strict"] {
        let mut child = Command::new(std::env::current_exe().expect("this test"));
        child
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads", "1"])
            .env_clear()
            .env(CHILD_PROFILE, profile)
            .env(oxi_telemetry::OXI_DEPLOYMENT_SLOT, INVALID_SLOT);
        for kept in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "SYSTEMROOT"] {
            if let Some(value) = std::env::var_os(kept) {
                child.env(kept, value);
            }
        }
        let output = child.output().expect("child process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{profile}:\n{stdout}\n{stderr}");
        assert!(
            !stderr.contains(PERSON) && !stdout.contains(PERSON),
            "{profile}: the text of the panic was written:\n{stdout}\n{stderr}"
        );

        let lines: Vec<Value> = stderr
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let panics: Vec<&Value> = lines
            .iter()
            .filter(|line| line["event"] == "process.panicked")
            .collect();
        assert_eq!(panics.len(), 1, "{profile}:\n{stderr}");
        let line = panics[0];
        assert_eq!(line["level"], "ERROR", "{profile}");
        assert_eq!(line["trace_id"], TRACE, "{profile}");
        assert_eq!(line["fields"]["thread"], "orders-worker", "{profile}");
        let place = line["fields"]["location"].as_str().expect("location");
        assert!(place.contains("panic_line.rs:"), "{profile}: {place}");
        assert!(line.get("message").is_none(), "{profile}: {line}");

        let ignored: Vec<&Value> = lines
            .iter()
            .filter(|line| line["event"] == "telemetry.variable_ignored")
            .collect();
        assert_eq!(ignored.len(), 1, "{profile}:\n{stderr}");
        assert_eq!(ignored[0]["level"], "WARN", "{profile}");
        assert_eq!(
            ignored[0]["fields"]["variable"], "OXI_DEPLOYMENT_SLOT",
            "{profile}"
        );
        assert!(
            !stderr.contains(INVALID_SLOT),
            "{profile}: the invalid variable value leaked"
        );
    }
}

#[test]
fn the_program_that_panics() {
    let Ok(profile) = std::env::var(CHILD_PROFILE) else {
        return;
    };
    let config = TelemetryConfig::offline(
        "shop-api",
        ComplianceProfile::from_str(&profile).expect("profile"),
        TelemetryPerimeter::SharedInfra,
    );
    let guard = oxi_telemetry::init(&config).expect("telemetry starts");
    assert!(guard.subscriber_installed());
    assert_eq!(guard.identity().slot_or_unknown(), "unknown");
    guard.install_panic_hook();

    let worker = std::thread::Builder::new()
        .name("orders-worker".to_owned())
        .spawn(|| {
            let job = tracing::info_span!("job", trace_id = TRACE);
            let _inside = job.enter();
            panic!("no row for {PERSON}");
        })
        .expect("thread");
    assert!(worker.join().is_err(), "the thread did not panic");
}
