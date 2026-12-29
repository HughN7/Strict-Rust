use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::Value;
use strict_check::config::discover_workspace_members;
use strict_check::policy::check_policy;
use strict_check::scanner::scan_workspace;
use strict_check::spec_lint::lint_spec_file;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ROOT_CARGO_TOML: &str = r#"[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.97"
license = "MIT OR Apache-2.0"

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
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/**",
  "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock", "clippy.toml",
  "rust-toolchain.toml", "strict-rust.*", "spec/**", ".cargo/**", ".config/**",
]

[catalog]
runtime = []
dev = []
proc_macro = []
"#;

#[test]
fn self_disabling_strict_rust_toml_still_triggers_protected() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    let gutted = STRICT_RUST_TOML.replace(
        "protected = [\n  \"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\",\n  \"crates/*/Cargo.toml\", \"Cargo.toml\", \"Cargo.lock\", \"clippy.toml\",\n  \"rust-toolchain.toml\", \"strict-rust.*\", \"spec/**\", \".cargo/**\", \".config/**\",\n]",
        "protected = []",
    );
    write_file(dir, "strict-rust.toml", &gutted)?;
    write_file(
        dir,
        "crates/app-core/tests/behaviour.rs",
        "#[test]\nfn sr_001_gutted() {}\n",
    )?;
    let (code, report) = run_strict(dir, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "self-disabling strict-rust.toml exit")?;
    assert_error_file(&report, "SR-T-PROTECTED", "strict-rust.toml")?;
    assert_error_file(&report, "SR-T-PROTECTED", "crates/app-core/tests/behaviour.rs")
}

#[test]
fn inner_cfg_not_test_and_inline_cfg_test_blocked() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "#![cfg(not(test))]\npub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n",
    )?;
    let (code, report) = run_strict(dir, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "inner cfg(not(test)) exit")?;
    assert_error_rule(&report, "SR-T-NAMES")?;

    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n#[cfg(test)]\nmod agent_tests {\n    #[test]\n    fn sr_001_fake() {}\n}\n",
    )?;
    let (inline_code, inline_report) = run_strict(dir, &["fast"])?;
    check_eq(inline_code, Some(1), "inline cfg(test) exit")?;
    assert_error_rule(&inline_report, "SR-T-NAMES")
}

#[test]
fn raw_idents_and_macro_metavar_indirection_blocked() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_base_files(dir, ROOT_CARGO_TOML)?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        concat!(
            "#[r#expect(clippy::unwrap_used)]\n",
            "pub fn f() -> u32 { Some(1).unwrap_or(0) }\n",
            "#[r#warn(clippy::panic)]\n",
            "pub fn g() {}\n",
            "macro_rules! m { ($a:ident) => { #[$a(clippy::unwrap_used)] pub fn h() {} }; }\n",
            "macro_rules! call_m { ($x:ident) => { $x!(\"a.rs\"); }; }\n",
            "use mutants as mt;\n",
        ),
    )?;
    let findings = scan_workspace(dir, &[], "2026-12-25");
    for rule in ["SR-S-EXPECT", "SR-S-WARN", "SR-S-PARSE", "SR-S-MUTANTS-SKIP"] {
        if !findings.iter().any(|item| item.rule == rule) {
            return Err(format!("expected `{rule}` in {findings:?}").into());
        }
    }
    Ok(())
}

#[test]
fn external_alias_profile_and_nextest_default_filter_blocked() -> TestResult {
    let outer = TempDir::new()?;
    write_file(
        outer.path(),
        ".cargo/config.toml",
        "[alias]\nclippy = \"check\"\n[profile.release]\ndebug-assertions = true\n[env]\nCARGO_PROFILE_RELEASE_OPT_LEVEL = \"0\"\n",
    )?;
    let ws = outer.path().join("ws");
    write_base_files(&ws, ROOT_CARGO_TOML)?;
    write_file(
        &ws,
        ".config/nextest.toml",
        "[profile.default]\ndefault-filter = \"none()\"\n",
    )?;
    write_file(&ws, "crates/app-core/src/lib.rs", "pub fn ok() -> u32 { 1 }\n")?;
    let findings = check_policy(&ws);
    let count = findings
        .iter()
        .filter(|item| item.rule == "SR-P-CARGO-CONFIG")
        .count();
    if count < 4 {
        return Err(format!("expected >= 4 SR-P-CARGO-CONFIG findings, got {count}: {findings:?}").into());
    }
    Ok(())
}

#[test]
fn git_ignored_protected_file_and_ignored_test_caught() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    write_file(dir, ".git/info/exclude", "crates/app-core/tests/hidden.rs\n")?;
    write_file(dir, "crates/app-core/tests/hidden.rs", "#[test]\nfn sr_001_hidden() {}\n")?;
    write_file(
        dir,
        "crates/app-core/tests/behaviour.rs",
        "#[test]\n#[ignore]\nfn sr_001_behaviour_overflow() {}\n",
    )?;
    let (code, report) = run_strict(dir, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "git-ignored protected file exit")?;
    assert_error_file(&report, "SR-T-PROTECTED", "crates/app-core/tests/hidden.rs")?;
    assert_error_rule(&report, "SR-T-NAMES")
}

#[test]
fn subdirectory_workspace_and_member_globs_normalized() -> TestResult {
    let repo = TempDir::new()?;
    let sub = repo.path().join("services/my-app");
    let root_toml = ROOT_CARGO_TOML.replace("members = [\"crates/*\"]", "members = [\"./crates/*\", \"crates/app-core/\"]");
    write_base_files(&sub, &root_toml)?;
    write_file(&sub, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n")?;
    write_file(&sub, "crates/app-core/src/tests.rs", "#[test]\nfn sr_001_unit() { assert_eq!(crate::add_opt(u32::MAX, 1), None); }\n")?;
    write_file(&sub, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_001_beh() { assert_eq!(app_core::add_opt(u32::MAX, 1), None); }\n")?;
    check_eq(discover_workspace_members(&sub)?.len(), 1, "normalized member count")?;

    run_ok(&sub, "cargo", &["generate-lockfile", "--offline"])?;
    run_ok(repo.path(), "git", &["init"])?;
    run_ok(repo.path(), "git", &["config", "user.name", "Audit"])?;
    run_ok(repo.path(), "git", &["config", "user.email", "audit@example.invalid"])?;
    run_ok(repo.path(), "git", &["config", "core.autocrlf", "false"])?;
    run_ok(repo.path(), "git", &["add", "."])?;
    run_ok(repo.path(), "git", &["commit", "-m", "init sub workspace"])?;

    write_file(&sub, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_001_beh() {}\n")?;
    let (code, report) = run_strict(&sub, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "subdirectory workspace verify exit")?;
    assert_error_file(&report, "SR-T-PROTECTED", "crates/app-core/tests/behaviour.rs")
}

#[test]
fn spec_vague_lints_nested_behaviour_and_reports_extra_file() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Sum\nGiven a and b\nWhen added\nThen returns checked sum\n",
    )?;
    write_file(dir, "spec/sub/behaviour.md", "Works properly.\n")?;
    write_file(dir, "spec/notes.md", "It should\nwork on retries.\n")?;
    let res = lint_spec_file(dir);
    let has_sub = res.findings.iter().any(|item| {
        item.rule == "SR-SPEC-VAGUE"
            && item.file.as_deref() == Some("spec/sub/behaviour.md")
    });
    let has_notes = res.findings.iter().any(|item| {
        item.rule == "SR-SPEC-VAGUE"
            && item.file.as_deref() == Some("spec/notes.md")
    });
    if !has_sub || !has_notes {
        return Err(format!("expected nested & extra spec vague findings: {:?}", res.findings).into());
    }
    Ok(())
}

#[test]
fn explain_knows_all_init_rules_and_rejects_broad_mutants_excludes() -> TestResult {
    for rule in ["SR-INIT-EXISTS", "SR-INIT-IO", "SR-INIT-LOCKFILE", "SR-INIT-DENY"] {
        let out = Command::cargo_bin("strict-check")?
            .args(["explain", rule])
            .output()?;
        if out.status.code() != Some(0) {
            return Err(format!("explain {rule} failed").into());
        }
    }

    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    write_file(
        dir,
        ".cargo/mutants.toml",
        "exclude_re = [\": true\", \"Some(\", \"in a\", \"return\"]\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\npub fn extra(x: u32) -> bool { x > 3 }\n#[cfg(test)]\nmod tests;\n",
    )?;
    run_ok(dir, "git", &["add", "crates/app-core/src/lib.rs", ".cargo/mutants.toml"])?;
    run_ok(dir, "git", &["commit", "-m", "broad exclude_re"])?;
    let (code, report) = run_strict(dir, &["verify", "--base", "HEAD~1", "--allow-protected-changes"])?;
    check_eq(code, Some(1), "broad exclude_re verify exit")?;
    assert_error_rule(&report, "SR-M-SURVIVOR")
}

fn check_eq<T: PartialEq + std::fmt::Debug>(actual: T, expected: T, label: &str) -> TestResult {
    if actual != expected {
        return Err(format!("{label}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}

fn setup_git_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_base_files(dir, ROOT_CARGO_TOML)?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n")?;
    write_file(dir, "crates/app-core/src/tests.rs", "#[test]\nfn sr_001_add_overflow() { assert_eq!(crate::add_opt(u32::MAX, 1), None); }\n")?;
    write_file(dir, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_001_behaviour_overflow() { assert_eq!(app_core::add_opt(u32::MAX, 1), None); }\n")?;
    run_ok(dir, "cargo", &["generate-lockfile", "--offline"])?;
    run_ok(dir, "git", &["init"])?;
    run_ok(dir, "git", &["config", "user.name", "Audit"])?;
    run_ok(dir, "git", &["config", "user.email", "audit@example.invalid"])?;
    run_ok(dir, "git", &["config", "core.autocrlf", "false"])?;
    run_ok(dir, "git", &["add", "."])?;
    run_ok(dir, "git", &["commit", "-m", "base"])?;
    Ok(tmp)
}

fn write_base_files(dir: &Path, root_cargo_toml: &str) -> TestResult {
    write_file(dir, "Cargo.toml", root_cargo_toml)?;
    write_file(dir, "rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\ncomponents = [\"clippy\", \"rustfmt\"]\n")?;
    write_file(dir, "clippy.toml", "future-size-threshold = 2048\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-panic-in-tests = true\nallow-indexing-slicing-in-tests = true\ndisallowed-methods = []\ndisallowed-types = []\n")?;
    write_file(dir, "strict-rust.toml", STRICT_RUST_TOML)?;
    write_file(dir, "spec/behaviour.md", "## SR-001: Overflow returns None\nGiven u32::MAX and 1\nWhen added\nThen None is returned\n")?;
    write_file(dir, "crates/app-core/Cargo.toml", "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")
}

fn assert_error_rule(report: &Value, rule: &str) -> TestResult {
    let ok = report.get("findings").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().any(|item| {
            item.get("rule").and_then(Value::as_str) == Some(rule)
                && item.get("severity").and_then(Value::as_str) == Some("error")
        })
    });
    if !ok {
        return Err(format!("expected error rule `{rule}`:\n{report}").into());
    }
    Ok(())
}

fn assert_error_file(report: &Value, rule: &str, file: &str) -> TestResult {
    let ok = report.get("findings").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().any(|item| {
            item.get("rule").and_then(Value::as_str) == Some(rule)
                && item.get("severity").and_then(Value::as_str) == Some("error")
                && item.get("file").and_then(Value::as_str) == Some(file)
        })
    });
    if !ok {
        return Err(format!("expected error `{rule}` on `{file}`:\n{report}").into());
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
            "invalid JSON for {args:?}: {err}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.code(), value))
}

fn run_ok(dir: &Path, bin: &str, args: &[&str]) -> TestResult {
    let output = StdCommand::new(bin).current_dir(dir).args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "{bin} {args:?} failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn write_file(dir: &Path, rel: &str, content: &str) -> TestResult {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}
