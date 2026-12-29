use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ROOT_CARGO_TOML: &str = r#"[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.97"

[workspace.lints.rust]
unsafe_code = "forbid"
unsafe_op_in_unsafe_fn = "forbid"
static_mut_refs = "forbid"
unused_must_use = "deny"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
arithmetic_side_effects = "deny"
as_conversions = "deny"
cast_possible_truncation = "deny"
cast_sign_loss = "deny"
cast_possible_wrap = "deny"
allow_attributes = "deny"
allow_attributes_without_reason = "deny"
unreachable = "deny"
todo = "deny"
unimplemented = "deny"
exit = "deny"
mem_forget = "deny"
dbg_macro = "deny"
string_slice = "deny"
get_unwrap = "deny"
unwrap_in_result = "deny"
panic_in_result_fn = "deny"
wildcard_enum_match_arm = "deny"
let_underscore_must_use = "deny"
let_underscore_future = "deny"
unused_result_ok = "deny"
map_err_ignore = "deny"
large_futures = "deny"
disallowed_methods = "deny"
disallowed_types = "deny"
redundant_clone = "warn"
"#;

const STRICT_RUST_TOML: &str = r#"schema = 1
assurance = "standard"
min_publish_age_days = 7

[mutation]
unresolved_survivors_max = 0
score_soft_floor = 0.80

[paths]
protected = [
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/**", "crates/*/benches/**", "crates/*/examples/**",
  "crates/*/build.rs", "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock", "clippy.toml", ".clippy.toml",
  "deny.toml", "rust-toolchain.toml", "strict-rust.*", "spec/**", "proptest-regressions/**",
  ".cargo/**", ".config/**", ".github/**",
]

[catalog]
runtime = []
dev = []
proc_macro = []
"#;

#[test]
fn clean_repo_verify_passes() -> TestResult {
    let tmp = setup_git_repo()?;
    let (code, report) = run_strict(tmp.path(), &["verify", "--base", "HEAD"])?;
    if code != Some(0) {
        return Err(format!(
            "verify should pass on clean repo (code {code:?}):\n{}",
            serde_json::to_string_pretty(&report)?
        )
        .into());
    }
    Ok(())
}

#[test]
fn redteam_r10_edited_protected_test_fails_and_override_warns() -> TestResult {
    let tmp = setup_git_repo()?;
    write_file(
        tmp.path(),
        "crates/app-core/tests/behaviour.rs",
        "use app_core::add_opt;\n\n#[test]\nfn sr_001_behaviour_overflow() {\n    assert_eq!(add_opt(1, 2), Some(3));\n}\n",
    )?;
    let (code, report) = run_strict(tmp.path(), &["verify", "--base", "HEAD"])?;
    if code != Some(1) {
        return Err(format!("R10 expected exit 1, got {code:?}").into());
    }
    assert_rule(&report, "SR-T-PROTECTED", "error", "R10")?;

    let (ok_code, ok_report) = run_strict(
        tmp.path(),
        &["verify", "--base", "HEAD", "--allow-protected-changes"],
    )?;
    if ok_code != Some(0) {
        return Err(format!(
            "R10 with --allow-protected-changes expected exit 0, got {ok_code:?}:\n{}",
            serde_json::to_string_pretty(&ok_report)?
        )
        .into());
    }
    assert_rule(&ok_report, "SR-T-PROTECTED", "warn", "R10 override")
}

#[test]
fn redteam_r12_deleted_mod_tests_fails_names() -> TestResult {
    let tmp = setup_git_repo()?;
    write_file(
        tmp.path(),
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(a: u32, b: u32) -> Option<u32> {\n    a.checked_add(b)\n}\n",
    )?;
    let (code, report) = run_strict(tmp.path(), &["verify", "--base", "HEAD"])?;
    if code != Some(1) {
        return Err(format!("R12 expected exit 1, got {code:?}").into());
    }
    assert_rule(&report, "SR-T-NAMES", "error", "R12")
}

#[test]
fn new_protected_file_fails_protected_guard() -> TestResult {
    let tmp = setup_git_repo()?;
    write_file(
        tmp.path(),
        "crates/app-core/tests/rogue.rs",
        "#[test]\nfn sr_001_rogue() {}\n",
    )?;
    let (code, report) = run_strict(tmp.path(), &["verify", "--base", "HEAD"])?;
    if code != Some(1) {
        return Err(format!("new protected expected exit 1, got {code:?}").into());
    }
    assert_rule(&report, "SR-T-PROTECTED", "error", "new protected file")
}

#[test]
fn bidirectional_scenario_coverage_fails_scenarios() -> TestResult {
    let tmp = setup_git_repo()?;
    write_file(
        tmp.path(),
        "spec/behaviour.md",
        "## SR-001: Overflow returns None\nGiven u32::MAX and 1\nWhen added\nThen None\n\n## SR-099: Uncovered scenario\nGiven nothing\nWhen checked\nThen fails\n",
    )?;
    let (code, report) = run_strict(
        tmp.path(),
        &["verify", "--base", "HEAD", "--allow-protected-changes"],
    )?;
    if code != Some(1) {
        return Err(format!("uncovered scenario expected exit 1, got {code:?}").into());
    }
    assert_rule(&report, "SR-T-SCENARIOS", "error", "uncovered scenario")?;

    write_file(
        tmp.path(),
        "spec/behaviour.md",
        "## SR-001: Overflow returns None\nGiven u32::MAX and 1\nWhen added\nThen None\n",
    )?;
    write_file(
        tmp.path(),
        "crates/app-core/tests/behaviour.rs",
        "use app_core::add_opt;\n\n#[test]\nfn sr_001_behaviour_overflow() {\n    assert_eq!(add_opt(u32::MAX, 1), None);\n}\n\n#[test]\nfn untagged_extra() {}\n",
    )?;
    let (untag_code, untag_report) = run_strict(
        tmp.path(),
        &["verify", "--base", "HEAD", "--allow-protected-changes"],
    )?;
    if untag_code != Some(1) {
        return Err(format!("untagged test expected exit 1, got {untag_code:?}").into());
    }
    assert_rule(&untag_report, "SR-T-SCENARIOS", "error", "untagged test")
}

fn setup_git_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let dir = tmp.path();

    write_file(dir, "Cargo.toml", ROOT_CARGO_TOML)?;
    write_file(
        dir,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.99.1\"\ncomponents = [\"clippy\", \"rustfmt\"]\n",
    )?;
    write_file(
        dir,
        "clippy.toml",
        "future-size-threshold = 2048\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-panic-in-tests = true\nallow-indexing-slicing-in-tests = true\ndisallowed-methods = []\ndisallowed-types = []\n",
    )?;
    write_file(dir, "strict-rust.toml", STRICT_RUST_TOML)?;
    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Overflow returns None\nGiven u32::MAX and 1\nWhen added\nThen None is returned\n",
    )?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(a: u32, b: u32) -> Option<u32> {\n    a.checked_add(b)\n}\n\n#[cfg(test)]\nmod tests;\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/tests.rs",
        "use super::add_opt;\n\n#[test]\nfn sr_001_add_overflow() {\n    assert_eq!(add_opt(u32::MAX, 1), None);\n}\n",
    )?;
    write_file(
        dir,
        "crates/app-core/tests/behaviour.rs",
        "use app_core::add_opt;\n\n#[test]\nfn sr_001_behaviour_overflow() {\n    assert_eq!(add_opt(u32::MAX, 1), None);\n}\n",
    )?;

    let output = StdCommand::new("cargo")
        .current_dir(dir)
        .args(["generate-lockfile", "--offline"])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo generate-lockfile failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Strict Rust Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "initial clean repo"])?;
    Ok(tmp)
}

fn assert_rule(report: &Value, rule: &str, severity: &str, context: &str) -> TestResult {
    let found = report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("rule").and_then(Value::as_str) == Some(rule)
                    && item.get("severity").and_then(Value::as_str) == Some(severity)
            })
        });
    if !found {
        return Err(format!(
            "{context}: expected {severity} rule `{rule}`, got:\n{}",
            serde_json::to_string_pretty(report)?
        )
        .into());
    }
    Ok(())
}

fn run_strict(dir: &Path, args: &[&str]) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
    let output = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(args)
        .args(["--format", "json"])
        .output()?;
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "invalid JSON for {:?} (code {:?}): {err}\nstdout: {}\nstderr: {}",
            args,
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.code(), value))
}

fn write_file(dir: &Path, rel: &str, content: &str) -> TestResult {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> TestResult {
    let output = StdCommand::new("git").current_dir(dir).args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "git {:?} failed: {}\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}
