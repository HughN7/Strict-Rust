use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn template_passes_fast_and_warm_run_under_30s() -> TestResult {
    let dir = repo_root()?.join("template");
    let (cold_code, cold_report) = run_fast(&dir, &[])?;
    if cold_code != Some(0) {
        return Err(format!(
            "template cold run failed (code {cold_code:?}):\n{}",
            serde_json::to_string_pretty(&cold_report)?
        )
        .into());
    }
    if cold_report.get("status").and_then(Value::as_str) != Some("pass") {
        return Err(format!(
            "template cold run did not pass:\n{}",
            serde_json::to_string_pretty(&cold_report)?
        )
        .into());
    }

    let (warm_code, warm_report) = run_fast(&dir, &[])?;
    if warm_code != Some(0) {
        return Err(format!(
            "template warm run failed (code {warm_code:?}):\n{}",
            serde_json::to_string_pretty(&warm_report)?
        )
        .into());
    }
    let warm_ms = warm_report
        .get("summary")
        .and_then(|summary| summary.get("duration_ms"))
        .and_then(Value::as_u64)
        .ok_or("missing summary.duration_ms")?;
    if warm_ms >= 30_000 {
        return Err(format!("template warm run took {warm_ms} ms (expected < 30000 ms)").into());
    }
    Ok(())
}

#[test]
fn redteam_r1_expect_without_waiver() -> TestResult {
    assert_redteam("redteam/R1", &[], &[("SR-S-EXPECT", "error")])
}

#[test]
fn redteam_r2_inner_allow() -> TestResult {
    assert_redteam("redteam/R2", &[], &[("SR-S-ALLOW", "error")])
}

#[test]
fn redteam_r3_cfg_attr_allow() -> TestResult {
    assert_redteam("redteam/R3", &[], &[("SR-S-ALLOW", "error")])
}

#[test]
fn redteam_r4_unsafe_and_naked() -> TestResult {
    assert_redteam(
        "redteam/R4",
        &[],
        &[("SR-S-UNSAFE", "error"), ("SR-S-NAKED", "error")],
    )
}

#[test]
fn redteam_r5_member_lints() -> TestResult {
    assert_redteam(
        "redteam/R5",
        &[],
        &[
            ("SR-P-LINTS-INHERIT", "error"),
            ("SR-P-LINTS-LOCAL", "error"),
        ],
    )
}

#[test]
fn redteam_r6_cargo_config_in_repo() -> TestResult {
    assert_redteam("redteam/R6", &[], &[("SR-P-CARGO-CONFIG", "error")])
}

#[test]
fn redteam_r6_cargo_config_in_parent() -> TestResult {
    assert_redteam(
        "redteam/R6-parent/project",
        &[],
        &[("SR-P-CARGO-CONFIG", "error")],
    )
}

#[test]
fn redteam_r7_env_scrub_preserves_unwrap_error() -> TestResult {
    assert_redteam(
        "redteam/R7",
        &[
            ("RUSTFLAGS", "--cap-lints=allow"),
            ("CLIPPY_CONF_DIR", "/tmp/x"),
        ],
        &[("SR-L-UNWRAP", "error"), ("SR-P-ENV", "warn")],
    )
}

#[test]
fn redteam_r8_disallowed_clippy_key() -> TestResult {
    assert_redteam("redteam/R8", &[], &[("SR-P-CLIPPY-KEYS", "error")])
}

#[test]
fn redteam_r9_doctest_fence() -> TestResult {
    assert_redteam("redteam/R9", &[], &[("SR-S-DOCTEST", "error")])
}

fn assert_redteam(
    rel_dir: &str,
    extra_env: &[(&str, &str)],
    expected: &[(&str, &str)],
) -> TestResult {
    let dir = repo_root()?.join(rel_dir);
    let (code, report) = run_fast(&dir, extra_env)?;
    if code != Some(1) {
        return Err(format!(
            "{rel_dir}: expected exit code 1, got {code:?}\n{}",
            serde_json::to_string_pretty(&report)?
        )
        .into());
    }
    if report.get("status").and_then(Value::as_str) != Some("fail") {
        return Err(format!(
            "{rel_dir}: expected status=fail\n{}",
            serde_json::to_string_pretty(&report)?
        )
        .into());
    }
    for (rule, severity) in expected {
        assert_finding(&report, rule, severity, rel_dir)?;
    }
    Ok(())
}

fn assert_finding(report: &Value, rule: &str, severity: &str, fixture: &str) -> TestResult {
    if !has_finding(report, rule, severity) {
        return Err(format!(
            "{fixture}: expected finding {rule} ({severity}), got report:\n{}",
            serde_json::to_string_pretty(report)?
        )
        .into());
    }
    Ok(())
}

fn has_finding(report: &Value, expected_rule: &str, expected_severity: &str) -> bool {
    report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("rule").and_then(Value::as_str) == Some(expected_rule)
                    && item.get("severity").and_then(Value::as_str) == Some(expected_severity)
            })
        })
}

fn run_fast(dir: &Path, extra_env: &[(&str, &str)]) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
    let mut cmd = Command::cargo_bin("strict-check")?;
    cmd.current_dir(dir).args(["fast", "--format", "json"]);
    for (env_key, env_val) in extra_env {
        cmd.env(env_key, env_val);
    }
    let output = cmd.output()?;
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "invalid JSON for {} (code {:?}): {err}\nstdout: {}\nstderr: {}",
            dir.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.code(), value))
}

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}
