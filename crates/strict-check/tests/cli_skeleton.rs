use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn cli_lists_five_lean_subcommands_in_help() -> TestResult {
    strict_check_cmd()?
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("init"))
        .stdout(predicate::str::contains("fast"))
        .stdout(predicate::str::contains("add"))
        .stdout(predicate::str::contains("verify"))
        .stdout(predicate::str::contains("explain"))
        .stdout(predicate::str::contains("hook").not())
        .stdout(predicate::str::contains("lock").not());
    Ok(())
}

#[test]
fn explain_returns_rule_details_and_rejects_unknown() -> TestResult {
    let ok = strict_check_cmd()?.args(["explain", "SR-L-UNWRAP"]).output()?;
    check_eq(ok.status.code(), Some(0), "explain SR-L-UNWRAP")?;
    let val: Value = serde_json::from_slice(&ok.stdout)?;
    check_eq(val.get("status").and_then(Value::as_str), Some("pass"), "explain status")?;

    let prot = strict_check_cmd()?.args(["explain", "SR-T-PROTECTED"]).output()?;
    check_eq(prot.status.code(), Some(0), "explain SR-T-PROTECTED")?;

    let bad = strict_check_cmd()?.args(["explain", "SR-DOES-NOT-EXIST"]).output()?;
    check_eq(bad.status.code(), Some(1), "explain unknown")?;
    let bad_val: Value = serde_json::from_slice(&bad.stdout)?;
    check_eq(
        bad_val.get("status").and_then(Value::as_str),
        Some("fail"),
        "unknown status",
    )?;
    Ok(())
}

#[test]
fn text_format_uses_two_line_layout() -> TestResult {
    strict_check_cmd()?
        .args(["--format", "text", "explain", "SR-UNKNOWN-999"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("VIOLATION SR-UNKNOWN-RULE"))
        .stdout(predicate::str::contains("FIX HINT  "));
    Ok(())
}

fn strict_check_cmd() -> Result<Command, assert_cmd::cargo::CargoError> {
    Command::cargo_bin("strict-check")
}

fn check_eq<T: PartialEq + std::fmt::Debug>(
    actual: T,
    expected: T,
    context: &str,
) -> TestResult {
    if actual != expected {
        return Err(format!("{context}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}
