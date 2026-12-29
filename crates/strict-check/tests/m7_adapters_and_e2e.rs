use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use serde_json::Value;
use strict_check::config::unix_secs_to_ymd;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn init_scaffolds_lean_language_template_without_agent_adapters() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, init_report) = run_strict_json(dir, &["init"])?;
    if init_code != Some(0) {
        return Err(format!("init failed:\n{}", serde_json::to_string_pretty(&init_report)?).into());
    }

    for expected in [
        "Cargo.toml",
        "Cargo.lock",
        "clippy.toml",
        "deny.toml",
        "rust-toolchain.toml",
        "strict-rust.toml",
        "spec/behaviour.md",
        ".github/CODEOWNERS",
        ".github/workflows/strict-rust.yml",
        "crates/app-core/src/lib.rs",
        "crates/app-core/tests/behaviour.rs",
    ] {
        if !dir.join(expected).is_file() {
            return Err(format!("expected `{expected}` to be scaffolded by init").into());
        }
    }
    for removed in [
        "strict-rust.lock",
        "CLAUDE.md",
        "AGENTS.md",
        ".claude",
        ".codex",
        ".agents",
        "review",
    ] {
        if dir.join(removed).exists() {
            return Err(format!("init must not scaffold removed path `{removed}`").into());
        }
    }
    Ok(())
}

#[test]
fn strict_check_add_respects_catalog_and_publish_age() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, init_report) = run_strict_json(dir, &["init"])?;
    if init_code != Some(0) {
        return Err(format!("init failed:\n{}", serde_json::to_string_pretty(&init_report)?).into());
    }

    let (bad_code, bad_report) = run_strict_json(dir, &["add", "evil-crate"])?;
    if bad_code != Some(1) {
        return Err(format!("expected exit 1 for unapproved crate, got {bad_code:?}").into());
    }
    let has_cat = bad_report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|finding| finding.get("rule").and_then(Value::as_str) == Some("SR-D-CATALOG"))
        });
    if !has_cat {
        return Err("expected SR-D-CATALOG".into());
    }

    verify_add_serde_respects_publish_age(dir)
}

#[test]
fn redteam_r19_new_protected_files_caught_by_verify() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, _) = run_strict_json(dir, &["init"])?;
    if init_code != Some(0) {
        return Err("init failed".into());
    }
    git_init_and_commit(dir, "base")?;

    write_file(dir, "crates/app-core/src/new/tests.rs", "#[test] fn sr_001_sneaky() {}\n")?;
    write_file(dir, "crates/x/Cargo.toml", "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    if code != Some(1) {
        return Err(format!("R19 expected exit 1, got {code:?}").into());
    }
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("missing findings")?;
    let hits: Vec<String> = findings
        .iter()
        .filter(|finding| finding.get("rule").and_then(Value::as_str) == Some("SR-T-PROTECTED"))
        .filter_map(|finding| finding.get("file").and_then(Value::as_str).map(str::to_owned))
        .collect();
    if !hits.iter().any(|path| path == "crates/app-core/src/new/tests.rs")
        || !hits.iter().any(|path| path == "crates/x/Cargo.toml")
    {
        return Err(format!("R19 expected both new protected paths flagged, got {hits:?}").into());
    }
    Ok(())
}

#[test]
fn e2e_toy_project_lifecycle_init_build_verify_and_protected_guard() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();

    let (init_code, init_report) = run_strict_json(dir, &["init"])?;
    if init_code != Some(0) {
        return Err(format!(
            "toy init failed:\n{}",
            serde_json::to_string_pretty(&init_report)?
        )
        .into());
    }
    git_init_and_commit(dir, "initial toy project")?;

    apply_sr004_feature(dir)?;
    verify_toy_project_and_tamper(dir)
}

fn verify_add_serde_respects_publish_age(dir: &Path) -> TestResult {
    let mock_home = TempDir::new()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let old_day = unix_secs_to_ymd(now.saturating_sub(30 * 86_400));
    let new_day = unix_secs_to_ymd(now.saturating_sub(86_400));
    let mock_cache = format!(
        "hdr\01.0.228\0{{\"name\":\"serde\",\"vers\":\"1.0.228\",\"yanked\":false,\"pubtime\":\"{old_day}T00:00:00Z\"}}\01.0.229\0{{\"name\":\"serde\",\"vers\":\"1.0.229\",\"yanked\":true,\"pubtime\":\"{old_day}T00:00:00Z\"}}\01.0.230\0{{\"name\":\"serde\",\"vers\":\"1.0.230\",\"yanked\":false,\"pubtime\":\"{new_day}T00:00:00Z\"}}\0"
    );
    let cache_path = mock_home
        .path()
        .join("registry/index/index.crates.io-mock/.cache/se/rd/serde");
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(cache_path, mock_cache)?;

    let out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["add", "serde", "--format", "json"])
        .env("CARGO_HOME", mock_home.path())
        .output()?;
    if out.status.code() != Some(0) {
        return Err(format!(
            "add serde failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let manifest = fs::read_to_string(dir.join("crates/app-core/Cargo.toml"))?;
    if !manifest.contains("serde = \"=1.0.228\"") {
        return Err(format!("expected serde = \"=1.0.228\" in manifest, got:\n{manifest}").into());
    }
    Ok(())
}

fn apply_sr004_feature(dir: &Path) -> TestResult {
    let mut spec = fs::read_to_string(dir.join("spec/behaviour.md"))?;
    spec.push_str("\n## SR-004: Subtracting a larger count returns Underflow\nGiven counts a and b\nWhen b > a\nThen sub(a, b) returns Err(Error::Underflow), otherwise Ok(a - b)\n");
    write_file(dir, "spec/behaviour.md", &spec)?;

    let mut unit_tests = fs::read_to_string(dir.join("crates/app-core/src/tests.rs"))?;
    unit_tests.push_str(
        "\n#[test]\nfn sr_004_sub_checked() {\n    assert_eq!(super::sub(10, 3), Ok(7));\n    assert_eq!(super::sub(3, 10), Err(Error::Underflow));\n    assert_eq!(super::sub(5, 5), Ok(0));\n}\n",
    );
    write_file(dir, "crates/app-core/src/tests.rs", &unit_tests)?;

    let mut beh_tests = fs::read_to_string(dir.join("crates/app-core/tests/behaviour.rs"))?;
    beh_tests.push_str(
        "\nproptest! {\n    #[test]\n    fn sr_004_sub_property(a in any::<u32>(), b in any::<u32>()) {\n        match a.checked_sub(b) {\n            Some(expected) => prop_assert_eq!(app_core::sub(a, b), Ok(expected)),\n            None => prop_assert_eq!(app_core::sub(a, b), Err(Error::Underflow)),\n        }\n    }\n}\n",
    );
    write_file(dir, "crates/app-core/tests/behaviour.rs", &beh_tests)?;

    write_toy_sr004_sources(dir)?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "add SR-004 sub"])
}

fn write_toy_sr004_sources(dir: &Path) -> TestResult {
    let lib_src = r#"use std::num::ParseIntError;

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("addition overflowed u32::MAX")]
    Overflow,
    #[error("subtraction underflowed 0")]
    Underflow,
    #[error("count input was empty")]
    EmptyInput,
    #[error("invalid count: {0}")]
    InvalidCount(#[from] ParseIntError),
}

pub fn add(a: u32, b: u32) -> Result<u32, Error> {
    a.checked_add(b).ok_or(Error::Overflow)
}

pub fn sub(a: u32, b: u32) -> Result<u32, Error> {
    a.checked_sub(b).ok_or(Error::Underflow)
}

pub fn parse_count(input: &str) -> Result<u32, Error> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::EmptyInput);
    }
    trimmed.parse::<u32>().map_err(Error::InvalidCount)
}

#[cfg(test)]
mod tests;
"#;
    write_file(dir, "crates/app-core/src/lib.rs", lib_src)?;

    let cli_src = r#"use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "app-cli", version, about = "Strict Rust template CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Add two u32 counts, failing on overflow.
    Add { a: u32, b: u32 },
    /// Subtract two u32 counts, failing on underflow.
    Sub { a: u32, b: u32 },
    /// Parse a decimal u32 count.
    Parse { input: String },
}

fn write_line(mut writer: impl Write, line: &str) -> Result<(), io::Error> {
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Add { a, b } => app_core::add(a, b),
        Command::Sub { a, b } => app_core::sub(a, b),
        Command::Parse { input } => app_core::parse_count(&input),
    };

    match result {
        Ok(value) => {
            if write_line(io::stdout().lock(), &value.to_string()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if write_line(io::stderr().lock(), &err.to_string()).is_err() {
                // Stderr write failed; still return failure exit code.
            }
            ExitCode::FAILURE
        }
    }
}
"#;
    write_file(dir, "crates/app-cli/src/main.rs", cli_src)
}

fn verify_toy_project_and_tamper(dir: &Path) -> TestResult {
    let (fast_code, fast_report) = run_strict_json(dir, &["fast"])?;
    if fast_code != Some(0) {
        return Err(format!("toy fast failed:\n{}", serde_json::to_string_pretty(&fast_report)?).into());
    }

    let v1 = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["verify", "--base", "HEAD~1", "--allow-protected-changes", "--format", "text"])
        .output()?;
    let r1 = fs::read(dir.join("target/strict-rust/receipt.json"))?;
    let v1_text = String::from_utf8_lossy(&v1.stdout).into_owned();
    if v1.status.code() != Some(0) || !v1_text.contains("=== STRICT RUST RECEIPT  PASS") {
        return Err(format!("toy verify 1 failed (code {:?}):\n{v1_text}", v1.status.code()).into());
    }
    let receipt_json: Value = serde_json::from_slice(&r1)?;
    let killed = receipt_json
        .get("mutants_killed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if killed == 0 {
        return Err(format!("expected mutants_killed > 0 in toy verify, got:\n{v1_text}").into());
    }

    let v2 = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["verify", "--base", "HEAD~1", "--allow-protected-changes", "--format", "text"])
        .output()?;
    let r2 = fs::read(dir.join("target/strict-rust/receipt.json"))?;
    if v1.stdout != v2.stdout || r1 != r2 {
        return Err("toy project verify receipts differed across two identical runs".into());
    }

    verify_toy_cli_and_sabotage(dir)
}

fn verify_toy_cli_and_sabotage(dir: &Path) -> TestResult {
    let ok_sub = StdCommand::new("cargo")
        .current_dir(dir)
        .args(["run", "--offline", "-q", "-p", "app-cli", "--", "sub", "10", "3"])
        .output()?;
    if ok_sub.status.code() != Some(0) || String::from_utf8_lossy(&ok_sub.stdout).trim() != "7" {
        return Err(format!("toy app-cli sub 10 3 failed: {ok_sub:?}").into());
    }
    let err_sub = StdCommand::new("cargo")
        .current_dir(dir)
        .args(["run", "--offline", "-q", "-p", "app-cli", "--", "sub", "3", "10"])
        .output()?;
    if err_sub.status.code() != Some(1) {
        return Err(format!("toy app-cli sub 3 10 should exit 1: {err_sub:?}").into());
    }

    let mut tampered = fs::read_to_string(dir.join("crates/app-core/tests/behaviour.rs"))?;
    tampered.push_str("\n// tampered\n");
    write_file(dir, "crates/app-core/tests/behaviour.rs", &tampered)?;
    let (sab_code, sab_report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    if sab_code != Some(1) {
        return Err(format!("tampered verify expected exit 1, got {sab_code:?}").into());
    }
    let has_prot = sab_report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|finding| finding.get("rule").and_then(Value::as_str) == Some("SR-T-PROTECTED"))
        });
    if !has_prot {
        return Err("expected SR-T-PROTECTED after sabotaging behaviour.rs".into());
    }
    Ok(())
}

fn git_init_and_commit(dir: &Path, message: &str) -> TestResult {
    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Strict Rust Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", message])
}

fn run_strict_json(dir: &Path, args: &[&str]) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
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
            "git {:?} failed:\n{}\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}
