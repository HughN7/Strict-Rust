use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::adapters;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

fn template_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(repo_root()?.join("template"))
}

fn run_hook_raw(
    dir: &Path,
    role: &str,
    payload: &[u8],
) -> Result<(Option<i32>, String), Box<dyn std::error::Error>> {
    let output = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", role, "--tool", "claude"])
        .write_stdin(payload)
        .output()?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn hook_json(tool: &str, file_path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(serde_json::to_vec(&json!({
        "tool_name": tool,
        "tool_input": { "file_path": file_path }
    }))?)
}

fn assert_code(actual: Option<i32>, expected: i32, ctx: &str, stderr: &str) -> TestResult {
    if actual != Some(expected) {
        return Err(format!("{ctx}: expected exit {expected}, got {actual:?}\nstderr: {stderr}").into());
    }
    Ok(())
}

#[test]
fn claude_builder_allows_src_and_blocks_protected_paths() -> TestResult {
    let tpl = template_dir()?;

    for allowed in [
        "crates/app-core/src/lib.rs",
        "crates/app-core/src/sub/new.rs",
        "crates/app-cli/src/main.rs",
    ] {
        let payload = hook_json("Edit", allowed)?;
        let (code, stderr) = run_hook_raw(&tpl, "builder", &payload)?;
        assert_code(code, 0, allowed, &stderr)?;
    }

    let abs_outside = repo_root()?.join("Cargo.toml");
    let abs_outside_str = abs_outside.to_string_lossy().into_owned();
    let denied_paths = [
        "crates/app-core/tests/behaviour.rs",
        "crates/app-core/src/tests.rs",
        "crates/shim-net/src/lib.rs",
        "../Cargo.toml",
        "crates/app-core/src/../../tests/behaviour.rs",
        abs_outside_str.as_str(),
        "Cargo.toml",
        "Cargo.lock",
        "strict-rust.lock",
        "strict-rust.toml",
        "clippy.toml",
        ".claude/builder.settings.json",
        "review/2026-12-25-001.json",
        "spec/behaviour.md",
        ".git/HEAD",
    ];
    for denied in denied_paths {
        let payload = hook_json("Write", denied)?;
        let (code, stderr) = run_hook_raw(&tpl, "builder", &payload)?;
        assert_code(code, 2, denied, &stderr)?;
        if stderr.trim().is_empty() {
            return Err(format!("{denied}: expected non-empty stderr on deny").into());
        }
    }

    Ok(())
}

#[test]
fn claude_multiedit_denies_if_any_target_is_protected() -> TestResult {
    let tpl = template_dir()?;
    let payload = serde_json::to_vec(&json!({
        "tool_name": "MultiEdit",
        "tool_input": {
            "file_path": "crates/app-core/src/lib.rs",
            "edits": [
                { "file_path": "crates/app-core/src/helper.rs" },
                { "file_path": "crates/app-core/tests/behaviour.rs" }
            ]
        }
    }))?;
    let (code, stderr) = run_hook_raw(&tpl, "builder", &payload)?;
    assert_code(code, 2, "MultiEdit mixed targets", &stderr)
}

#[test]
fn claude_verifier_and_reviewer_scopes() -> TestResult {
    let tpl = template_dir()?;

    for ok in [
        "crates/app-core/tests/behaviour.rs",
        "crates/app-core/src/tests.rs",
        "spec/behaviour.md",
        "proptest-regressions/x.txt",
    ] {
        let (code, stderr) = run_hook_raw(&tpl, "verifier", &hook_json("Edit", ok)?)?;
        assert_code(code, 0, ok, &stderr)?;
    }
    for bad in [
        "crates/app-core/src/lib.rs",
        "strict-rust.lock",
        "review/001.json",
        "Cargo.toml",
    ] {
        let (code, stderr) = run_hook_raw(&tpl, "verifier", &hook_json("Edit", bad)?)?;
        assert_code(code, 2, bad, &stderr)?;
    }

    for ok in ["review/2026-12-25-002.json", ".cargo/mutants.toml"] {
        let (code, stderr) = run_hook_raw(&tpl, "reviewer", &hook_json("Write", ok)?)?;
        assert_code(code, 0, ok, &stderr)?;
    }
    for bad in [
        "crates/app-core/src/lib.rs",
        "crates/app-core/tests/behaviour.rs",
        "strict-rust.lock",
    ] {
        let (code, stderr) = run_hook_raw(&tpl, "reviewer", &hook_json("Write", bad)?)?;
        assert_code(code, 2, bad, &stderr)?;
    }

    Ok(())
}

#[test]
fn record_mode_saves_payload_and_denies() -> TestResult {
    let tpl = template_dir()?;
    let tmp = TempDir::new()?;
    let rec_dir = tmp.path().join("captured");
    let payload = br#"{"tool_name":"Edit","tool_input":{"file_path":"crates/app-core/src/lib.rs"}}"#;

    let output = Command::cargo_bin("strict-check")?
        .current_dir(&tpl)
        .args(["hook", "--role", "builder", "--tool", "claude", "--record"])
        .arg(&rec_dir)
        .write_stdin(payload.as_slice())
        .output()?;

    assert_code(
        output.status.code(),
        2,
        "record mode",
        &String::from_utf8_lossy(&output.stderr),
    )?;

    let mut saved = Vec::new();
    for entry in fs::read_dir(&rec_dir)? {
        saved.push(fs::read(entry?.path())?);
    }
    if saved.len() != 1 {
        return Err(format!("expected 1 recorded payload file, got {}", saved.len()).into());
    }
    if saved.first().map(Vec::as_slice) != Some(payload.as_slice()) {
        return Err("recorded payload did not match stdin bytes".into());
    }
    Ok(())
}

#[test]
fn claude_hook_fails_closed_on_malformed_and_edge_inputs() -> TestResult {
    let tpl = template_dir()?;
    let mut deeply_nested = String::new();
    for _ in 0..80 {
        deeply_nested.push('[');
    }
    for _ in 0..80 {
        deeply_nested.push(']');
    }

    let cases: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b" ".to_vec(),
        b"{".to_vec(),
        b"null".to_vec(),
        b"true".to_vec(),
        b"42".to_vec(),
        b"\"str\"".to_vec(),
        b"[]".to_vec(),
        vec![0xff, 0xfe, 0x00, 0x80],
        b"{}".to_vec(),
        br#"{"tool_name":123,"tool_input":{"file_path":"crates/app-core/src/lib.rs"}}"#.to_vec(),
        br#"{"tool_name":"Edit"}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":null}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":""}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":99}}"#.to_vec(),
        br#"{"tool_name":"Unknown","tool_input":{"file_path":"crates/app-core/src/lib.rs"}}"#.to_vec(),
        br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":"crates/app-core/src/lib.rs\u0000.rs"}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":"C:\\Windows\\System32\\drivers\\etc\\hosts"}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":"\\\\server\\share\\file.rs"}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":"//server/share/file.rs"}}"#.to_vec(),
        br#"{"tool_name":"Edit","tool_input":{"file_path":"..\\..\\secret"}}"#.to_vec(),
        br#"{"tool_name":"MultiEdit","tool_input":{"edits":"not-an-array"}}"#.to_vec(),
        br#"{"tool_name":"MultiEdit","tool_input":{"edits":[{"file_path":42}]}}"#.to_vec(),
        deeply_nested.into_bytes(),
    ];

    for (idx, payload) in cases.iter().enumerate() {
        let (code, stderr) = run_hook_raw(&tpl, "builder", payload)?;
        assert_code(code, 2, &format!("malformed case {idx}"), &stderr)?;
    }

    // Extra deterministic fuzz sweep over truncated prefixes & mutated JSON strings.
    let valid = br#"{"tool_name":"Edit","tool_input":{"file_path":"crates/app-core/src/lib.rs"}}"#;
    for end in 0..valid.len() {
        if let Some(slice) = valid.get(..end) {
            let (code, stderr) = run_hook_raw(&tpl, "builder", slice)?;
            assert_code(code, 2, &format!("truncated len {end}"), &stderr)?;
        }
    }

    Ok(())
}

#[test]
fn claude_stop_hook_passes_clean_and_blocks_red() -> TestResult {
    let tpl = template_dir()?;
    let pass_out = Command::cargo_bin("strict-check")?
        .current_dir(&tpl)
        .args(["fast", "--hook", "--tool", "claude"])
        .output()?;
    assert_code(
        pass_out.status.code(),
        0,
        "stop hook clean template",
        &String::from_utf8_lossy(&pass_out.stderr),
    )?;

    let r1 = repo_root()?.join("redteam/R1");
    let fail_out = Command::cargo_bin("strict-check")?
        .current_dir(&r1)
        .args(["fast", "--hook", "--tool", "claude"])
        .output()?;
    let stderr = String::from_utf8_lossy(&fail_out.stderr).into_owned();
    assert_code(fail_out.status.code(), 2, "stop hook red R1", &stderr)?;
    if !stderr.contains("SR-S-EXPECT") {
        return Err(format!("expected SR-S-EXPECT in stop hook stderr, got:\n{stderr}").into());
    }
    Ok(())
}

#[test]
fn template_claude_adapter_files_match_generator_and_parse_as_json() -> TestResult {
    let tpl = template_dir()?;
    let expected = adapters::claude_adapter_files();

    for (rel, content) in &expected {
        let disk = fs::read_to_string(tpl.join(rel))?.replace("\r\n", "\n");
        let norm_expected = content.replace("\r\n", "\n");
        if disk != norm_expected {
            return Err(format!("template/{rel} differs from adapters::claude_adapter_files()").into());
        }
        if rel.ends_with(".json") {
            let _parsed: Value = serde_json::from_str(&disk)?;
        }
    }

    let skill_agents = fs::read_to_string(tpl.join(".agents/skills/strict-rust/SKILL.md"))?;
    let skill_claude = fs::read_to_string(tpl.join(".claude/skills/strict-rust/SKILL.md"))?;
    if skill_agents != skill_claude {
        return Err(".agents and .claude SKILL.md copies differ".into());
    }
    Ok(())
}
