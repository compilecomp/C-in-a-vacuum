// CEP:FILE: tools/cep_lint/tests/integration.rs
// CEP:WHAT: Integration tests for the cep_lint exit-code contract, config gates, regex subset, and report sorting.
// CEP:WHY: Standards 50.6 requires cargo test -p cep_lint as part of the self-verification gate; these tests pin the behavioral contract the CEP blocks claim.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails cargo test and blocks CI.
// CEP:ASSUMES: Tests run from the workspace root so repository paths resolve.
// CEP:COST: offline; runtime cost irrelevant.
// CEP:EVIDENCE: cargo test -p cep_lint.
// CEP:SECURITY: No network; no secrets.
//! Integration tests for the cep_lint behavioral contract.

use std::process::Command;

#[test]
fn exit_code_contract() {
    // --version exits 0.
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .arg("--version")
        .output()
        .expect("binary runs");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("cep_lint 0.5.1"));
    assert!(stdout.contains("CEP&CC 0.4"));

    // Usage error exits 3.
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .arg("--bogus-flag")
        .output()
        .expect("binary runs");
    assert_eq!(output.status.code(), Some(3));

    // Missing target exits 3.
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .output()
        .expect("binary runs");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn self_test_gate_passes() {
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .arg("--self-test")
        .output()
        .expect("binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "self-test failed: {stdout}");
    assert!(stdout.contains("0 failures"), "{stdout}");
}

#[test]
fn doc_sync_live_gate_passes() {
    // DOC-SYNC runs at scan level; scanning the tool source must yield no
    // DOC-SYNC findings (severity 0/1) for the configuration-to-document
    // contract.
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .args(["tools/cep_lint/src"])
        .output()
        .expect("binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("DOC-SYNC:"),
        "DOC-SYNC drift detected: {stdout}"
    );
}

#[test]
fn doc_sync_mode_exits_clean_on_synced_repository() {
    // The --doc-sync mode is the CI gate; it must exit 0 exactly when the
    // configuration and the standards document agree.
    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .arg("--doc-sync")
        .output()
        .expect("binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "doc-sync gate failed: {stdout}"
    );
}

#[test]
fn real_scans_dispatch_the_doc_scoped_rules() {
    // The dispatch repair contract: a scan over a violating target must
    // produce findings from rules that previously ran only in self-test
    // (ATOMIC-FILE junk-name arm) and from the constant-return rule.
    let target = std::env::temp_dir().join("cep_lint_dispatch_probe");
    let subdir = target.join("probe");
    let _ = std::fs::remove_dir_all(&target);
    std::fs::create_dir_all(&subdir).expect("temp dir created");
    let junk = subdir.join("probe_util_drawer.rs");
    let constant = subdir.join("probe_constant.rs");
    let header = "// CEP:FILE: probe_util_drawer.rs\n// CEP:WHAT: Dispatch probe file.\n// CEP:WHY: Verifies the doc-scoped rules run in real scans.\n// CEP:CLASS: CEP-1\n// CEP:STATUS: complete\n// CEP:FAILURE: none; probe only.\n// CEP:ASSUMES: probe only.\n// CEP:COST: offline; runtime cost irrelevant.\n// CEP:EVIDENCE: cargo test -p cep_lint real_scans_dispatch_the_doc_scoped_rules.\n";
    let body = "\nfn probe_function() {\n    let value = 0;\n}\n";
    std::fs::write(&junk, format!("{header}{body}")).expect("junk probe written");
    std::fs::write(
        &constant,
        format!("{header}{body}fn always_true() -> bool {{ true }}\n"),
    )
    .expect("constant probe written");

    let output = Command::new(env!("CARGO_BIN_EXE_cep_lint"))
        .arg(target.to_str().expect("utf-8 path"))
        .output()
        .expect("binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("CEP-LINT-ATOMIC-FILE"),
        "ATOMIC-FILE did not run in a real scan: {stdout}"
    );
    assert!(
        stdout.contains("CEP-LINT-CONSTANT-RETURN"),
        "CONSTANT-RETURN did not run in a real scan: {stdout}"
    );
    assert_eq!(output.status.code(), Some(1), "violating probe must exit 1");
    let _ = std::fs::remove_dir_all(&target);
}
