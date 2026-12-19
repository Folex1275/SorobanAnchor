//! Process-level JSON output, diagnostic stream, and exit-code regressions.
#![cfg(feature = "std")]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "anchorkit-output-{}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(path.join(".anchorkit")).unwrap();
        std::fs::write(path.join(".anchorkit/networks.json"), "[]").unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_anchorkit"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env_remove("STELLAR_NETWORK")
            .env_remove("ANCHOR_CONTRACT_ID")
            .env_remove("ANCHORKIT_EPHEMERAL_TOKEN")
            .env_remove("ANCHORKIT_NO_INTERACTIVE")
            .output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deployment_history_is_json_even_with_informational_diagnostics() {
    let sandbox = Sandbox::new();
    for records in [
        serde_json::json!([]),
        serde_json::json!([{
            "contract_id": "synthetic-contract", "network": "testnet",
            "timestamp": 1, "initialized": false
        }]),
    ] {
        std::fs::write(sandbox.0.join(".anchorkit/deployments.json"), records.to_string()).unwrap();
        let output = sandbox.run(&["deploy", "--list"]);
        assert_eq!(output.status.code(), Some(0));
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed, records);
        assert!(String::from_utf8_lossy(&output.stderr).contains("note: STELLAR_NETWORK not set"));
    }
}

#[test]
fn operational_error_uses_stderr_and_exit_one() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--network", "testnet", "deploy", "--upgrade"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error: --contract-id"));
}

#[test]
fn usage_error_uses_stderr_and_exit_two() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--definitely-invalid-option"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));
}

#[test]
fn help_uses_stdout_and_exit_zero() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
    assert!(output.stderr.is_empty());
}

#[test]
fn deploy_dry_run_prints_summary_without_network_action() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&[
        "--network",
        "testnet",
        "deploy",
        "--contract-id",
        "synthetic-contract",
        "--dry-run",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("synthetic-contract"));
    assert!(stdout.contains("testnet"));
    assert!(!sandbox.0.join(".anchorkit/deployments.json").exists());
}

#[test]
fn doctor_json_reports_stable_machine_readable_fields() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = parsed
        .get("checks")
        .and_then(|value| value.as_array())
        .expect("doctor JSON must contain a checks array");
    assert!(!checks.is_empty());
    for check in checks {
        assert!(check.get("name").and_then(|v| v.as_str()).is_some());
        assert!(check.get("status").and_then(|v| v.as_str()).is_some());
        assert!(check.get("remediation").is_some());
    }
}

#[test]
fn report_rejects_missing_parent_directory_without_partial_output() {
    let sandbox = Sandbox::new();
    let target = sandbox.0.join("missing-dir/report.json");
    let output = sandbox.run(&[
        "report",
        "--output",
        target.to_str().unwrap(),
    ]);
    assert_ne!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));
    assert!(!target.exists());
    assert!(!sandbox.0.join("missing-dir").exists());
}

#[test]
fn report_rejects_existing_directory_target_without_partial_output() {
    let sandbox = Sandbox::new();
    let target = sandbox.0.join("report-dir");
    std::fs::create_dir_all(&target).unwrap();
    let output = sandbox.run(&[
        "report",
        "--output",
        target.to_str().unwrap(),
    ]);
    assert_ne!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));
    assert!(target.is_dir());
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}
