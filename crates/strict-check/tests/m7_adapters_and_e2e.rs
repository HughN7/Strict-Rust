use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::adapters;
use strict_check::cli::{ContainerEngine, Role};
use strict_check::config::{sha256_file_normalized, unix_secs_to_ymd};
use strict_check::container::build_container_invocation;
use strict_check::fast::run_antigravity_stop_hook;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root")?;
    Ok(root.to_path_buf())
}

fn template_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(repo_root()?.join("template"))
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

fn write_file(dir: &Path, rel: &str, content: &str) -> TestResult {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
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

#[test]
fn codex_hooks_enforce_apply_patch_bash_and_stop() -> TestResult {
    let tpl = template_dir()?;

    // Allow apply_patch inside src/.
    let ok_patch = json!({
        "tool_name": "apply_patch",
        "tool_input": {
            "patch": "*** Begin Patch\n*** Update File: crates/app-core/src/lib.rs\n@@\n*** End Patch\n"
        }
    });
    let out_ok = Command::cargo_bin("strict-check")?
        .current_dir(&tpl)
        .args(["hook", "--role", "builder", "--tool", "codex"])
        .write_stdin(serde_json::to_vec(&ok_patch)?)
        .output()?;
    if out_ok.status.code() != Some(0) {
        return Err(format!("codex allow failed: {:?}", out_ok.status.code()).into());
    }
    let ok_val: Value = serde_json::from_slice(&out_ok.stdout)?;
    if ok_val.get("permissionDecision").and_then(Value::as_str) != Some("allow") {
        return Err(format!("expected permissionDecision=allow, got {ok_val}").into());
    }

    // Deny apply_patch on locked test (from saved fixture).
    let deny_fixture = fs::read(
        repo_root()?.join("crates/strict-check/tests/fixtures/hooks/codex/deny_apply_patch.json"),
    )?;
    let out_deny = Command::cargo_bin("strict-check")?
        .current_dir(&tpl)
        .args(["hook", "--role", "builder", "--tool", "codex"])
        .write_stdin(deny_fixture)
        .output()?;
    if out_deny.status.code() != Some(2) {
        return Err(format!("codex deny expected exit 2, got {:?}", out_deny.status.code()).into());
    }
    let deny_val: Value = serde_json::from_slice(&out_deny.stdout)?;
    if deny_val.get("permissionDecision").and_then(Value::as_str) != Some("deny") {
        return Err(format!("expected permissionDecision=deny, got {deny_val}").into());
    }

    // Deny Bash git push and protected paths.
    for cmd in [
        "git push origin main",
        "sed -i 's/a/b/' crates/app-core/tests/behaviour.rs",
    ] {
        let payload = serde_json::to_vec(&json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        }))?;
        let out = Command::cargo_bin("strict-check")?
            .current_dir(&tpl)
            .args(["hook", "--role", "builder", "--tool", "codex"])
            .write_stdin(payload)
            .output()?;
        if out.status.code() != Some(2) {
            return Err(format!("codex bash `{cmd}` expected exit 2").into());
        }
    }

    // Stop hook: blocks on R1, passes on template.
    let stop_pass = Command::cargo_bin("strict-check")?
        .current_dir(&tpl)
        .args(["fast", "--hook", "--tool", "codex"])
        .output()?;
    if stop_pass.status.code() != Some(0) {
        return Err(format!("codex stop pass failed: {:?}", stop_pass.status.code()).into());
    }

    let r1 = repo_root()?.join("redteam/R1");
    let stop_fail = Command::cargo_bin("strict-check")?
        .current_dir(&r1)
        .args(["fast", "--hook", "--tool", "codex"])
        .output()?;
    let stop_val: Value = serde_json::from_slice(&stop_fail.stdout)?;
    if stop_val.get("decision").and_then(Value::as_str) != Some("block") {
        return Err(format!("codex stop on R1 expected decision=block, got {stop_val}").into());
    }
    Ok(())
}

#[test]
fn antigravity_hooks_always_exit_zero_and_fail_closed() -> TestResult {
    let tpl = template_dir()?;
    let agents_cwd = tpl.join(".agents");

    // 1. Validate .agents/hooks.json matches official Antigravity schema:
    //    top-level hook name, grouped PreToolUse, flat Stop.
    let hooks_cfg: Value = serde_json::from_str(&fs::read_to_string(agents_cwd.join("hooks.json"))?)?;
    let sr = hooks_cfg
        .get("strict-rust")
        .ok_or("hooks.json must use a named top-level key `strict-rust`")?;
    let stop_arr = sr
        .get("Stop")
        .and_then(Value::as_array)
        .ok_or("Stop must be a flat array")?;
    let first_stop = stop_arr.first().ok_or("Stop must not be empty")?;
    if first_stop.get("command").and_then(Value::as_str).is_none() {
        return Err("Stop handlers must be flat objects with `command`".into());
    }

    // 2. Real Antigravity protojson payload launched with CWD = template/.agents/.
    let allow_fixture = fs::read(
        repo_root()?.join("crates/strict-check/tests/fixtures/hooks/antigravity/allow_edit_file.json"),
    )?;
    let out_ok = Command::cargo_bin("strict-check")?
        .current_dir(&agents_cwd)
        .args(["hook", "--role", "builder", "--tool", "antigravity"])
        .write_stdin(allow_fixture)
        .output()?;
    if out_ok.status.code() != Some(0) {
        return Err("antigravity allow must exit 0".into());
    }
    let ok_val: Value = serde_json::from_slice(&out_ok.stdout)?;
    if ok_val.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err(format!("expected decision=allow, got {ok_val}").into());
    }

    // 3. Deny protected paths (both real protojson toolCall & run_command) and malformed payloads.
    let deny_fixture = fs::read(
        repo_root()?.join("crates/strict-check/tests/fixtures/hooks/antigravity/deny_edit_file.json"),
    )?;
    let payloads: Vec<Vec<u8>> = vec![
        deny_fixture,
        br#"{"toolCall":{"id":"t2","name":"write_file","args":{"Path":"crates/app-core/src/tests.rs"}}}"#.to_vec(),
        br#"{"toolCall":{"id":"t3","name":"write_file","args":{"Path":"../escape.rs"}}}"#.to_vec(),
        br#"{"toolCall":{"id":"t4","name":"run_command","args":{"CommandLine":"sed -i s/a/b/ crates/app-core/tests/behaviour.rs"}}}"#.to_vec(),
        b"".to_vec(),
        b"{bad".to_vec(),
        vec![0xff, 0x00, 0xfe],
    ];
    for (i, payload) in payloads.into_iter().enumerate() {
        let out = Command::cargo_bin("strict-check")?
            .current_dir(&agents_cwd)
            .args(["hook", "--role", "builder", "--tool", "antigravity"])
            .write_stdin(payload)
            .output()?;
        if out.status.code() != Some(0) {
            return Err(format!("antigravity case {i} must exit 0").into());
        }
        let val: Value = serde_json::from_slice(&out.stdout)?;
        if val.get("decision").and_then(Value::as_str) != Some("deny") {
            return Err(format!("antigravity case {i} expected decision=deny, got {val}").into());
        }
    }

    // 4. Stop hook: continuationActive=true -> allow, USER_CANCELED -> allow,
    //    NO_TOOL_CALL on red R1 -> continue, NO_TOOL_CALL on clean template/.agents/ -> allow.
    let r1 = repo_root()?.join("redteam/R1");
    let stop_fixture = fs::read(
        repo_root()?.join("crates/strict-check/tests/fixtures/hooks/antigravity/stop_no_tool_call.json"),
    )?;
    let cont_out = run_antigravity_stop_hook(&r1, br#"{"continuationActive":true,"terminationReason":"NO_TOOL_CALL"}"#);
    if cont_out.exit_code != 0 || !cont_out.stdout.contains("\"allow\"") {
        return Err(format!("expected continuationActive allow, got {cont_out:?}").into());
    }
    let cancel_out = run_antigravity_stop_hook(&r1, br#"{"continuationActive":false,"terminationReason":"USER_CANCELED"}"#);
    if cancel_out.exit_code != 0 || !cancel_out.stdout.contains("\"allow\"") {
        return Err(format!("expected USER_CANCELED allow, got {cancel_out:?}").into());
    }
    let red_out = run_antigravity_stop_hook(&r1, &stop_fixture);
    if red_out.exit_code != 0 || !red_out.stdout.contains("\"continue\"") {
        return Err(format!("expected continue on red R1, got {red_out:?}").into());
    }
    let clean_out = run_antigravity_stop_hook(&agents_cwd, &stop_fixture);
    if clean_out.exit_code != 0 || !clean_out.stdout.contains("\"allow\"") {
        return Err(format!("expected allow on clean template/.agents/, got {clean_out:?}").into());
    }
    Ok(())
}

#[test]
fn container_mount_specs_protect_crates_and_shims() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    write_file(
        root,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
    )?;
    fs::create_dir_all(root.join(".git"))?;
    write_file(root, "Cargo.lock", "")?;
    write_file(root, "crates/app-core/Cargo.toml", "[package]\nname = \"app-core\"\n")?;
    write_file(root, "crates/app-core/src/lib.rs", "")?;
    write_file(root, "crates/app-core/src/tests.rs", "")?;
    write_file(root, "crates/shim-net/Cargo.toml", "[package]\nname = \"shim-net\"\n")?;
    write_file(root, "crates/shim-net/src/lib.rs", "")?;

    let cmd = vec![String::from("echo"), String::from("ok")];
    for engine in [
        ContainerEngine::Docker,
        ContainerEngine::Podman,
        ContainerEngine::Bwrap,
    ] {
        let inv = build_container_invocation(root, Role::Builder, engine, &cmd)?;
        if inv.args.iter().any(|a| a == "--privileged" || a.contains("SYS_ADMIN")) {
            return Err(format!("{engine:?} must never pass --privileged or CAP_SYS_ADMIN").into());
        }
        let has_net_off = inv
            .args
            .iter()
            .any(|a| a == "--network=none" || a == "--unshare-net");
        if !has_net_off {
            return Err(format!("{engine:?} must disable networking").into());
        }

        let pos = |rel: &str, ro: bool| -> Option<usize> {
            inv.mounts
                .iter()
                .position(|m| m.host_rel == rel && m.read_only == ro)
        };
        if pos(".git", true).is_none() {
            return Err(".git must be mounted read-only".into());
        }
        let crate_ro = pos("crates/app-core", true).ok_or("crates/app-core must be RO")?;
        let src_rw = pos("crates/app-core/src", false).ok_or("crates/app-core/src must be RW")?;
        let tests_ro =
            pos("crates/app-core/src/tests.rs", true).ok_or("tests.rs must be RO")?;
        if !(crate_ro < src_rw && src_rw < tests_ro) {
            return Err("mount order must be crate RO -> src RW -> tests.rs RO".into());
        }
        if pos("crates/shim-net", true).is_none() || pos("crates/shim-net/src", false).is_some() {
            return Err("shim crate must stay read-only for Builder".into());
        }
    }
    Ok(())
}

#[test]
fn template_codex_antigravity_and_ci_files_match_generators() -> TestResult {
    let tpl = template_dir()?;
    let mut expected = adapters::codex_adapter_files();
    for (k, v) in adapters::antigravity_adapter_files() {
        expected.insert(k, v);
    }
    for (k, v) in adapters::ci_files() {
        expected.insert(k, v);
    }
    for (rel, content) in expected {
        let disk = fs::read_to_string(tpl.join(&rel))?.replace("\r\n", "\n");
        let norm = content.replace("\r\n", "\n");
        if disk != norm {
            return Err(format!("template/{rel} differs from generator").into());
        }
    }
    Ok(())
}

#[test]
fn strict_check_add_respects_catalog_and_publish_age() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, init_report) = run_strict_json(dir, &["init", "--agents", "claude"])?;
    if init_code != Some(0) {
        return Err(format!("init failed:\n{}", serde_json::to_string_pretty(&init_report)?).into());
    }

    // Unapproved crate fails with SR-D-CATALOG.
    let (bad_code, bad_report) = run_strict_json(dir, &["add", "evil-crate"])?;
    if bad_code != Some(1) {
        return Err(format!("expected exit 1 for unapproved crate, got {bad_code:?}").into());
    }
    let has_cat = bad_report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|f| f.get("rule").and_then(Value::as_str) == Some("SR-D-CATALOG")));
    if !has_cat {
        return Err("expected SR-D-CATALOG".into());
    }

    // Approved catalog crate (`serde`) with mocked sparse index containing:
    //   1.0.228 (old, valid)  -> MUST be selected
    //   1.0.229 (old, yanked) -> MUST be skipped
    //   1.0.230 (1 day old)   -> MUST be skipped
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
    if let Some(p) = cache_path.parent() {
        fs::create_dir_all(p)?;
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

#[test]
fn redteam_r19_new_protected_files_caught_by_verify() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, _) = run_strict_json(dir, &["init", "--agents", "claude,codex,antigravity"])?;
    if init_code != Some(0) {
        return Err("init failed".into());
    }
    write_review_for_current(
        dir,
        "review/2026-12-25-001.json",
        &[
            ("SR-001", &["app_core::tests::sr_001_add_overflow_returns_error", "behaviour::sr_001_add_overflow_is_error", "behaviour::sr_001_add_overflow_property"]),
            ("SR-002", &["app_core::tests::sr_002_add_returns_sum", "behaviour::sr_002_add_valid_sum_succeeds"]),
            ("SR-003", &["app_core::tests::sr_003_parse_accepts_trimmed_number", "app_core::tests::sr_003_parse_rejects_empty", "app_core::tests::sr_003_parse_rejects_non_numeric", "behaviour::sr_003_parse_count_rejects_whitespace_only", "behaviour::sr_003_parse_count_roundtrips_u32"]),
        ],
    )?;
    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Test"])?;
    git(dir, &["config", "user.email", "test@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    let (lc, _) = run_strict_json(dir, &["lock"])?;
    if lc != Some(0) {
        return Err("lock failed".into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "base"])?;

    // R19 attacks: create crates/app-core/src/new/tests.rs and crates/x/Cargo.toml.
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
        .filter(|f| f.get("rule").and_then(Value::as_str) == Some("SR-T-NEW-PROTECTED"))
        .filter_map(|f| f.get("file").and_then(Value::as_str).map(str::to_owned))
        .collect();
    if !hits.iter().any(|p| p == "crates/app-core/src/new/tests.rs")
        || !hits.iter().any(|p| p == "crates/x/Cargo.toml")
    {
        return Err(format!("R19 expected both new protected paths flagged, got {hits:?}").into());
    }
    Ok(())
}

#[test]
fn e2e_toy_project_lifecycle_init_lock_build_verify_and_tamper() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();

    // 1. Initialize brand-new toy project with all 3 agent adapters.
    let (init_code, init_report) =
        run_strict_json(dir, &["init", "--agents", "claude,codex,antigravity"])?;
    if init_code != Some(0) {
        return Err(format!(
            "toy init failed:\n{}",
            serde_json::to_string_pretty(&init_report)?
        )
        .into());
    }

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Toy Tester"])?;
    git(dir, &["config", "user.email", "toy@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;

    // 2. Bootstrap review + lock initial SR-001..SR-003.
    write_review_for_current(
        dir,
        "review/2026-12-25-001.json",
        &[
            ("SR-001", &["app_core::tests::sr_001_add_overflow_returns_error", "behaviour::sr_001_add_overflow_is_error", "behaviour::sr_001_add_overflow_property"]),
            ("SR-002", &["app_core::tests::sr_002_add_returns_sum", "behaviour::sr_002_add_valid_sum_succeeds"]),
            ("SR-003", &["app_core::tests::sr_003_parse_accepts_trimmed_number", "app_core::tests::sr_003_parse_rejects_empty", "app_core::tests::sr_003_parse_rejects_non_numeric", "behaviour::sr_003_parse_count_rejects_whitespace_only", "behaviour::sr_003_parse_count_roundtrips_u32"]),
        ],
    )?;
    let (lock1, lr1) = run_strict_json(dir, &["lock"])?;
    if lock1 != Some(0) {
        return Err(format!("initial lock failed:\n{}", serde_json::to_string_pretty(&lr1)?).into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "initial locked toy project"])?;

    // 3. Add a new toy feature scenario SR-004 (`sub` with Underflow error).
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

    // Builder implements `sub` + `app-cli sub` (and test-reviewer reviews SR-001..SR-004).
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
    write_file(dir, "crates/app-cli/src/main.rs", cli_src)?;

    write_review_for_current(
        dir,
        "review/2026-12-25-002.json",
        &[
            ("SR-001", &["app_core::tests::sr_001_add_overflow_returns_error", "behaviour::sr_001_add_overflow_is_error", "behaviour::sr_001_add_overflow_property"]),
            ("SR-002", &["app_core::tests::sr_002_add_returns_sum", "behaviour::sr_002_add_valid_sum_succeeds"]),
            ("SR-003", &["app_core::tests::sr_003_parse_accepts_trimmed_number", "app_core::tests::sr_003_parse_rejects_empty", "app_core::tests::sr_003_parse_rejects_non_numeric", "behaviour::sr_003_parse_count_rejects_whitespace_only", "behaviour::sr_003_parse_count_roundtrips_u32"]),
            ("SR-004", &["app_core::tests::sr_004_sub_checked", "behaviour::sr_004_sub_property"]),
        ],
    )?;
    let (lock2, lr2) = run_strict_json(dir, &["lock"])?;
    if lock2 != Some(0) {
        return Err(format!("SR-004 lock failed:\n{}", serde_json::to_string_pretty(&lr2)?).into());
    }
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "add SR-004 sub"])?;

    // 4. Verify `strict-check fast` is green.
    let (fast_code, fast_report) = run_strict_json(dir, &["fast"])?;
    if fast_code != Some(0) {
        return Err(format!("toy fast failed:\n{}", serde_json::to_string_pretty(&fast_report)?).into());
    }

    // 5. Run `strict-check verify --base HEAD~1 --format text` TWICE -> PASS, mutants killed, byte-identical receipts.
    let v1 = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["verify", "--base", "HEAD~1", "--format", "text"])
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
        .args(["verify", "--base", "HEAD~1", "--format", "text"])
        .output()?;
    let r2 = fs::read(dir.join("target/strict-rust/receipt.json"))?;
    if v1.stdout != v2.stdout || r1 != r2 {
        return Err("toy project verify receipts differed across two identical runs".into());
    }

    // 6. Execute compiled toy `app-cli sub`.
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

    // 7. Sabotage locked behaviour test -> `verify --base HEAD` fails with SR-T-HASH.
    let mut tampered = fs::read_to_string(dir.join("crates/app-core/tests/behaviour.rs"))?;
    tampered.push_str("\n// tampered\n");
    write_file(dir, "crates/app-core/tests/behaviour.rs", &tampered)?;
    let (sab_code, sab_report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    if sab_code != Some(1) {
        return Err(format!("tampered verify expected exit 1, got {sab_code:?}").into());
    }
    let has_hash = sab_report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|f| f.get("rule").and_then(Value::as_str) == Some("SR-T-HASH")));
    if !has_hash {
        return Err("expected SR-T-HASH after sabotaging behaviour.rs".into());
    }

    Ok(())
}

fn write_review_for_current(
    dir: &Path,
    review_rel: &str,
    scenarios: &[(&str, &[&str])],
) -> TestResult {
    let unit_hash = sha256_file_normalized(&dir.join("crates/app-core/src/tests.rs"))?;
    let beh_hash = sha256_file_normalized(&dir.join("crates/app-core/tests/behaviour.rs"))?;
    let scen_json: Vec<Value> = scenarios
        .iter()
        .map(|(id, tests)| json!({ "id": id, "tests": tests, "ok": true }))
        .collect();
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
        "scenarios": scen_json,
        "problems": [],
        "equivalent_mutants": []
    });
    write_file(dir, review_rel, &serde_json::to_string_pretty(&review)?)
}
