use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::Value;
use strict_check::spec_lint;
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

#[test]
fn spec_lint_format_rejects_invalid_headings_duplicates_and_empty() -> TestResult {
    for bad_spec in [
        "# Empty spec\nNo scenarios here\n",
        "## Login\nGiven a user\nWhen logging in\nThen authenticated\n",
        "## SR-abc: Bad ID\nGiven a user\nWhen logging in\nThen authenticated\n",
        "## SR-001:\nGiven a user\nWhen logging in\nThen authenticated\n",
        "## SR-001:   \nGiven a user\nWhen logging in\nThen authenticated\n",
        "## SR-001:NoSpace\nGiven a user\nWhen logging in\nThen authenticated\n",
        "## SR-001: First\nGiven a\nWhen b\nThen c\n\n## SR-001: Duplicate\nGiven x\nWhen y\nThen z\n",
    ] {
        let res = spec_lint::lint_spec_content(bad_spec);
        if !res.findings.iter().any(|finding| finding.rule == "SR-SPEC-FORMAT") {
            return Err(format!("expected SR-SPEC-FORMAT for:\n{bad_spec}").into());
        }
    }

    for rule in ["SR-SPEC-FORMAT", "SR-SPEC-GWT", "SR-SPEC-VAGUE"] {
        let out = Command::cargo_bin("strict-check")?
            .args(["explain", rule])
            .output()?;
        if out.status.code() != Some(0) {
            return Err(format!("explain {rule} failed with {:?}", out.status.code()).into());
        }
    }
    Ok(())
}

#[test]
fn spec_lint_gwt_enforces_strict_state_machine() -> TestResult {
    for bad_spec in [
        "## SR-001: Missing when and then\nGiven an input\n",
        "## SR-001: Missing then\nGiven an input\nWhen processed\n",
        "## SR-001: Empty given\nGiven\nWhen processed\nThen returns Ok\n",
        "## SR-001: Empty list item when\nGiven an input\n- When   \nThen returns Ok\n",
        "## SR-001: Leading And\nAnd extra\nGiven an input\nWhen processed\nThen returns Ok\n",
        "## SR-001: Givenchy false prefix\nGivenchy shoes are listed\nWhen queried\nThen returns 1\n",
        "## SR-001: Given after When\nGiven a\nWhen b\nGiven c\nThen d\n",
        "## SR-001: When after Then\nGiven a\nWhen b\nThen c\nWhen d\n",
        "## SR-001: Duplicate Then\nGiven a\nWhen b\nThen c\nThen d\n",
    ] {
        let res = spec_lint::lint_spec_content(bad_spec);
        if !res.findings.iter().any(|finding| finding.rule == "SR-SPEC-GWT") {
            return Err(format!("expected SR-SPEC-GWT for:\n{bad_spec}\nfindings: {:?}", res.findings).into());
        }
    }

    let valid_with_and = "## SR-001: Valid GWT with And\n- Given count a\n- And count b\n- When add is called\n- Then sum is returned\n- And no overflow occurs\n";
    let ok_res = spec_lint::lint_spec_content(valid_with_and);
    if !ok_res.findings.is_empty() {
        return Err(format!("expected clean GWT, got {:?}", ok_res.findings).into());
    }
    Ok(())
}

#[test]
fn spec_lint_vague_rejects_weasel_terms_and_accepts_steadfast() -> TestResult {
    let tpl_spec = fs::read_to_string(template_dir()?.join("spec/behaviour.md"))?;
    let tpl_res = spec_lint::lint_spec_content(&tpl_spec);
    if !tpl_res.findings.is_empty() {
        return Err(format!("template spec must be clean, got {:?}", tpl_res.findings).into());
    }

    let clean_sub = "## SR-001: Steadfast parser\nGiven a steadfast buffer\nWhen parsed\nThen returns Ok\n";
    let sub_res = spec_lint::lint_spec_content(clean_sub);
    if !sub_res.findings.is_empty() {
        return Err(format!("steadfast should not trigger vague, got {:?}", sub_res.findings).into());
    }

    for bad_spec in [
        "## SR-001: Handles errors gracefully\nGiven bad input\nWhen parsed\nThen returns Err\n",
        "## SR-001: Parses input\nGiven input\nWhen parsed\nThen works properly\n",
        "## SR-001: Output format\nGiven input\nWhen formatted\nThen behaves as expected\n",
        "## SR-001: Extra cases\nGiven a, b, etc.\nWhen summed\nThen returns total\n",
        "## SR-001: Future work\nGiven input\nWhen called\nThen returns Ok\nNote: TBD\n",
    ] {
        let res = spec_lint::lint_spec_content(bad_spec);
        if !res.findings.iter().any(|finding| finding.rule == "SR-SPEC-VAGUE") {
            return Err(format!("expected SR-SPEC-VAGUE for:\n{bad_spec}").into());
        }
    }
    Ok(())
}

#[test]
fn spec_lint_ignores_headings_inside_fenced_code_blocks() -> TestResult {
    let spec_with_fence = concat!(
        "## SR-001: Markdown parser ignores fenced headings\n",
        "Given a document containing fenced examples:\n",
        "```markdown\n",
        "## Not a heading\n",
        "## SR-999: Sample heading inside backtick fence\n",
        "```\n",
        "And a tilde fence:\n",
        "~~~\n",
        "## Also not a heading\n",
        "~~~\n",
        "When parsed\n",
        "Then only SR-001 is extracted\n",
    );
    let res = spec_lint::lint_spec_content(spec_with_fence);
    if !res.findings.is_empty() || res.scenario_ids != vec![String::from("SR-001")] {
        return Err(format!(
            "fenced code blocks must not emit SR-SPEC-* or phantom scenario IDs; ids={:?}, findings={:?}",
            res.scenario_ids, res.findings
        )
        .into());
    }
    Ok(())
}

#[test]
fn spec_lint_runs_in_fast_and_verify_and_skips_when_absent() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    setup_workspace(dir)?;

    let (ok_fast_code, ok_fast_rep) = run_strict_json(dir, &["fast"])?;
    if ok_fast_code != Some(0) {
        return Err(format!("expected clean spec fast pass, got:\n{ok_fast_rep}").into());
    }

    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Valid\nGiven a\nWhen b\nThen works properly\n",
    )?;
    let (vague_code, vague_rep) = run_strict_json(dir, &["fast"])?;
    if vague_code != Some(1) || !has_finding(&vague_rep, "SR-SPEC-VAGUE", "error") {
        return Err(format!("expected SR-SPEC-VAGUE in fast, got:\n{vague_rep}").into());
    }

    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Checked addition\nGiven u32::MAX and 1\nWhen added\nThen returns None\n",
    )?;
    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Spec Tester"])?;
    git(dir, &["config", "user.email", "spec@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "clean spec"])?;

    let (ver_code, ver_rep) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    if ver_code != Some(0) {
        return Err(format!("expected verify pass with clean spec:\n{ver_rep}").into());
    }

    let no_spec_dir = TempDir::new()?;
    setup_workspace(no_spec_dir.path())?;
    fs::remove_file(no_spec_dir.path().join("spec/behaviour.md"))?;
    let (no_spec_code, no_spec_rep) = run_strict_json(no_spec_dir.path(), &["fast"])?;
    let has_any_spec = no_spec_rep
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("rule")
                    .and_then(Value::as_str)
                    .is_some_and(|rule| rule.starts_with("SR-SPEC-"))
            })
        });
    if no_spec_code != Some(0) || has_any_spec {
        return Err(format!("fast must skip spec checks when spec absent:\n{no_spec_rep}").into());
    }
    Ok(())
}

fn setup_workspace(dir: &Path) -> TestResult {
    let strict_toml = "schema = 1\nassurance = \"standard\"\nmin_publish_age_days = 7\n\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.80\n\n[paths]\nprotected = [\"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/Cargo.toml\", \"Cargo.toml\", \"clippy.toml\", \"rust-toolchain.toml\", \"strict-rust.*\", \"spec/**\"]\n\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n";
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
    write_file(dir, "strict-rust.toml", strict_toml)?;
    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Checked addition\nGiven u32::MAX and 1\nWhen added\nThen returns None\n",
    )?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(left: u32, right: u32) -> Option<u32> {\n    left.checked_add(right)\n}\n\n#[cfg(test)]\nmod tests;\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/tests.rs",
        "#[test]\nfn sr_001_add_overflow() {\n    assert_eq!(crate::add_opt(u32::MAX, 1), None);\n}\n",
    )
}

fn has_finding(report: &Value, rule: &str, severity: &str) -> bool {
    report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("rule").and_then(Value::as_str) == Some(rule)
                    && item.get("severity").and_then(Value::as_str) == Some(severity)
            })
        })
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

fn template_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root")?;
    Ok(root.join("template"))
}
