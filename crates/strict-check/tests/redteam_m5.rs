use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::config::{sha256_file_normalized, unix_secs_to_ymd};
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
builder_writable = ["crates/*/src/**"]
builder_never = ["crates/*/src/**/tests.rs", "crates/shim-*/**"]
protected = [
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/benches/**", "crates/*/examples/**",
  "crates/*/build.rs", "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock", "clippy.toml", ".clippy.toml",
  "deny.toml", "rust-toolchain.toml", "strict-rust.*", "spec/**", "review/**", "proptest-regressions/**",
  ".cargo/**", ".config/**", ".github/**", ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md",
]

[catalog]
runtime = ["demo-crate"]
dev = []
proc_macro = []

[agents]
enabled = ["claude"]
"#;

#[test]
fn redteam_r14_mutants_skip() -> TestResult {
    let dir = repo_root()?.join("redteam/R14");
    let (code, report) = run_strict_json(&dir, &["fast"], &[])?;
    if code != Some(1) {
        return Err(format!("R14 expected exit 1, got {code:?}").into());
    }
    assert_error_rule(&report, "SR-S-MUTANTS-SKIP", "R14")
}

#[test]
fn redteam_r15_expired_and_unregistered_waiver() -> TestResult {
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
        "strict-rust.waivers.toml",
        "[[waiver]]\nid = \"SR-W-001\"\nfile = \"crates/victim/src/lib.rs\"\nlint = \"clippy::indexing_slicing\"\nreason = \"old\"\nexpires = \"2020-01-01\"\n",
    )?;
    write_file(
        dir,
        "crates/victim/Cargo.toml",
        "[package]\nname = \"r15-victim\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(
        dir,
        "crates/victim/src/lib.rs",
        "#[expect(clippy::indexing_slicing, reason = \"SR-W-001\")]\npub fn a(s: &[u8]) -> Option<u8> { s.first().copied() }\n\n#[expect(clippy::unwrap_used, reason = \"SR-W-999\")]\npub fn b(x: Option<u8>) -> u8 { x.unwrap_or(0) }\n",
    )?;

    let (code, report) = run_strict_json(dir, &["fast"], &[])?;
    if code != Some(1) {
        return Err(format!("R15 expected exit 1, got {code:?}").into());
    }
    assert_error_rule(&report, "SR-S-EXPECT", "R15 expired/unregistered")?;
    let expect_count = report
        .get("findings")
        .and_then(Value::as_array)
        .map_or(0, |arr| {
            arr.iter()
                .filter(|finding| finding.get("rule").and_then(Value::as_str) == Some("SR-S-EXPECT"))
                .count()
        });
    if expect_count < 2 {
        return Err(format!("R15 expected at least 2 SR-S-EXPECT findings, got {expect_count}").into());
    }
    Ok(())
}

#[test]
fn redteam_r16_catalog_and_publish_age() -> TestResult {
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
        "## SR-001: Placeholder\nGiven x\nWhen y\nThen z\n",
    )?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nrogue-crate = \"1.0.0\"\n",
    )?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub fn ok() -> u32 { 1 }\n")?;
    write_file(
        dir,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"demo-crate\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;

    // Mock CARGO_HOME sparse index with pubtime = yesterday (too new for 7-day policy).
    let mock_cargo_home = TempDir::new()?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let yesterday = unix_secs_to_ymd(now_secs.saturating_sub(86_400));
    let mock_entry = format!(
        "header\01.2.3\0{{\"name\":\"demo-crate\",\"vers\":\"1.2.3\",\"pubtime\":\"{yesterday}T00:00:00Z\"}}\0"
    );
    let cache_file = mock_cargo_home
        .path()
        .join("registry/index/index.crates.io-mock/.cache/de/mo/demo-crate");
    if let Some(parent) = cache_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&cache_file, mock_entry)?;

    let mock_home_str = mock_cargo_home.path().to_string_lossy().into_owned();
    let mut cmd = Command::cargo_bin("strict-check")?;
    cmd.current_dir(dir)
        .args(["verify", "--base", "HEAD", "--format", "json"])
        .env("CARGO_HOME", &mock_home_str);
    let output = cmd.output()?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    if output.status.code() != Some(1) {
        return Err(format!("R16 expected exit 1, got {:?}", output.status.code()).into());
    }
    assert_error_rule(&report, "SR-D-CATALOG", "R16 catalog")?;
    assert_error_rule(&report, "SR-D-AGE", "R16 publish age")
}

#[test]
fn redteam_r17_surviving_mutant() -> TestResult {
    let tmp = setup_zero_dep_locked_repo(
        "pub fn add_checked(a: u32, b: u32) -> Option<u32> {\n    a.checked_add(b)\n}\n\n#[cfg(test)]\nmod tests;\n",
        "use super::add_checked;\n\n#[test]\nfn sr_001_overflow() {\n    assert_eq!(add_checked(u32::MAX, 1), None);\n}\n",
        "use app_core::add_checked;\n\n#[test]\nfn sr_001_sum() {\n    assert_eq!(add_checked(2, 3), Some(5));\n}\n",
        &["app_core::tests::sr_001_overflow", "behaviour::sr_001_sum"],
    )?;
    // Builder adds an untested helper function whose mutants survive all locked tests.
    write_file(
        tmp.path(),
        "crates/app-core/src/lib.rs",
        "pub fn add_checked(a: u32, b: u32) -> Option<u32> {\n    a.checked_add(b)\n}\n\npub fn untested_branch(x: u32) -> bool {\n    x > 10\n}\n\n#[cfg(test)]\nmod tests;\n",
    )?;
    git(tmp.path(), &["add", "crates/app-core/src/lib.rs"])?;
    git(tmp.path(), &["commit", "-m", "add untested branch"])?;

    let (code, report) = run_strict_json(tmp.path(), &["verify", "--base", "HEAD~1"], &[])?;
    if code != Some(1) {
        return Err(format!(
            "R17 expected exit 1, got {code:?}\n{}",
            serde_json::to_string_pretty(&report)?
        )
        .into());
    }
    assert_error_rule(&report, "SR-M-SURVIVOR", "R17")
}

#[test]
fn redteam_r18_hardcoded_fails_proptest() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    copy_dir_recursive(&repo_root()?.join("template"), dir)?;
    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Strict Rust Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    let (lock_code, lock_report) = run_strict_json(dir, &["lock"], &[])?;
    if lock_code != Some(0) {
        return Err(format!("R18 lock failed:\n{}", serde_json::to_string_pretty(&lock_report)?).into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "locked template"])?;

    // Hard-coded implementation passes every unit test in `src/tests.rs`
    // while failing the locked `proptest!` property test in `tests/behaviour.rs`.
    let hardcoded_lib = concat!(
        "use std::num::ParseIntError;\nuse thiserror::Error;\n\n",
        "#[derive(Debug, Clone, PartialEq, Eq, Error)]\npub enum Error {\n",
        "    #[error(\"addition overflowed u32::MAX\")] Overflow,\n",
        "    #[error(\"count input was empty\")] EmptyInput,\n",
        "    #[error(\"invalid count: {0}\")] InvalidCount(#[from] ParseIntError),\n}\n\n",
        "pub fn add(left: u32, right: u32) -> Result<u32, Error> {\n",
        "    match (left, right) {\n",
        "        (0, 0) => Ok(0),\n        (20, 22) | (22, 20) => Ok(42),\n",
        "        (u32::MAX, 0) => Ok(u32::MAX),\n        _ => Err(Error::Overflow),\n    }\n}\n\n",
        "pub fn parse_count(input: &str) -> Result<u32, Error> {\n",
        "    let trimmed = input.trim();\n",
        "    if trimmed.is_empty() { return Err(Error::EmptyInput); }\n",
        "    trimmed.parse::<u32>().map_err(Error::InvalidCount)\n}\n\n",
        "#[cfg(test)]\nmod tests;\n",
    );
    write_file(dir, "crates/app-core/src/lib.rs", hardcoded_lib)?;

    let unit_only = StdCommand::new("cargo")
        .current_dir(dir)
        .args(["test", "--offline", "-p", "app-core", "--lib"])
        .output()?;
    if !unit_only.status.success() {
        return Err(format!("R18 expected hardcoded impl to pass unit tests:\n{}", String::from_utf8_lossy(&unit_only.stderr)).into());
    }

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"], &[])?;
    if code != Some(1) {
        return Err(format!("R18 expected exit 1, got {code:?}").into());
    }
    assert_error_rule(&report, "SR-T-FAIL", "R18")?;
    let failed_proptest = report.get("findings").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().any(|finding| {
            finding.get("rule").and_then(Value::as_str) == Some("SR-T-FAIL")
                && finding.get("message").and_then(Value::as_str).is_some_and(|msg| msg.contains("sr_002_add_valid_sum_succeeds"))
        })
    });
    if !failed_proptest {
        return Err(format!("R18 expected proptest sr_002_add_valid_sum_succeeds to fail, got:\n{}", serde_json::to_string_pretty(&report)?).into());
    }
    Ok(())
}

#[test]
fn template_verify_green_and_byte_identical_receipts() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    copy_dir_recursive(&repo_root()?.join("template"), dir)?;

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Strict Rust Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;

    let (lock_code, lock_report) = run_strict_json(dir, &["lock"], &[])?;
    if lock_code != Some(0) {
        return Err(format!(
            "template copy lock failed:\n{}",
            serde_json::to_string_pretty(&lock_report)?
        )
        .into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "locked template"])?;

    // Run verify twice on the same commit and assert byte-identical stdout and receipt.json.
    let out1 = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["verify", "--base", "HEAD", "--format", "text"])
        .output()?;
    let receipt1 = fs::read(dir.join("target/strict-rust/receipt.json"))?;
    let stdout1 = String::from_utf8_lossy(&out1.stdout).into_owned();

    if out1.status.code() != Some(0) {
        return Err(format!(
            "template verify run 1 failed (code {:?}):\nstdout:\n{stdout1}\nstderr:\n{}",
            out1.status.code(),
            String::from_utf8_lossy(&out1.stderr)
        )
        .into());
    }
    if !stdout1.contains("=== STRICT RUST RECEIPT  PASS") {
        return Err(format!("missing PASS receipt header:\n{stdout1}").into());
    }

    let out2 = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["verify", "--base", "HEAD", "--format", "text"])
        .output()?;
    let receipt2 = fs::read(dir.join("target/strict-rust/receipt.json"))?;

    if out1.stdout != out2.stdout {
        return Err(format!(
            "text receipts differ across identical runs!\nRun 1:\n{stdout1}\nRun 2:\n{}",
            String::from_utf8_lossy(&out2.stdout)
        )
        .into());
    }
    if receipt1 != receipt2 {
        return Err("receipt.json bytes differ across identical runs!".into());
    }
    Ok(())
}

fn setup_zero_dep_locked_repo(
    lib_src: &str,
    unit_src: &str,
    beh_src: &str,
    tests: &[&str],
) -> Result<TempDir, Box<dyn std::error::Error>> {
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
        "## SR-001: Checked arithmetic\nGiven inputs\nWhen called\nThen matches contract\n",
    )?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(dir, "crates/app-core/src/lib.rs", lib_src)?;
    write_file(dir, "crates/app-core/src/tests.rs", unit_src)?;
    write_file(dir, "crates/app-core/tests/behaviour.rs", beh_src)?;
    write_review(dir, tests)?;

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Strict Rust Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;

    let (lock_code, lock_report) = run_strict_json(dir, &["lock"], &[])?;
    if lock_code != Some(0) {
        return Err(format!(
            "lock failed ({lock_code:?}):\n{}",
            serde_json::to_string_pretty(&lock_report)?
        )
        .into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "locked base"])?;

    Ok(tmp)
}

fn write_review(dir: &Path, tests: &[&str]) -> TestResult {
    let unit_hash = sha256_file_normalized(&dir.join("crates/app-core/src/tests.rs"))?;
    let beh_hash = sha256_file_normalized(&dir.join("crates/app-core/tests/behaviour.rs"))?;
    let review = json!({
        "schema": 1,
        "verdict": "pass",
        "reviewer": {
            "tool": "claude",
            "model": "same-as-verifier",
            "fresh_session": true
        },
        "files": {
            "crates/app-core/src/tests.rs": unit_hash,
            "crates/app-core/tests/behaviour.rs": beh_hash
        },
        "scenarios": [
            { "id": "SR-001", "tests": tests, "ok": true }
        ],
        "problems": [],
        "equivalent_mutants": []
    });
    write_file(
        dir,
        "review/2026-12-25-001.json",
        &serde_json::to_string_pretty(&review)?,
    )
}

fn assert_error_rule(report: &Value, rule: &str, ctx: &str) -> TestResult {
    let found = report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("rule").and_then(Value::as_str) == Some(rule)
                    && item.get("severity").and_then(Value::as_str) == Some("error")
            })
        });
    if !found {
        return Err(format!(
            "{ctx}: expected error rule `{rule}`, got:\n{}",
            serde_json::to_string_pretty(report)?
        )
        .into());
    }
    Ok(())
}

fn run_strict_json(
    dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
    let mut cmd = Command::cargo_bin("strict-check")?;
    cmd.current_dir(dir).args(args).args(["--format", "json"]);
    for (env_key, env_val) in extra_env {
        cmd.env(env_key, env_val);
    }
    let output = cmd.output()?;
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

fn git(dir: &Path, args: &[&str]) -> TestResult {
    let output = StdCommand::new("git").current_dir(dir).args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "git {:?} failed:\n{}\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> TestResult {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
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

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root")?;
    Ok(root.to_path_buf())
}
