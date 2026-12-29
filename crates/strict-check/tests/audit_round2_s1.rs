use std::fs;
use std::path::Path;

use serde_json::json;
use strict_check::adapters;
use strict_check::cli::{ContainerEngine, Role};
use strict_check::config::{load_config, sha256_file_normalized};
use strict_check::container::build_container_invocation;
use strict_check::hook::{evaluate_antigravity_hook, evaluate_claude_hook, evaluate_codex_hook};
use strict_check::hook_policy::{evaluate_path_for_role, evaluate_shell_command};
use strict_check::policy::check_policy;
use strict_check::review::{find_latest_review, load_review};
use strict_check::spec_lint::lint_spec_content;
use strict_check::spec_review::{find_latest_spec_review, validate_spec_review};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MIN_STRICT_TOML: &str = r#"schema = 1
assurance = "standard"
min_publish_age_days = 7

[mutation]
unresolved_survivors_max = 0
score_soft_floor = 0.8

[paths]
builder_writable = ["crates/*/src/**"]
builder_never = ["crates/*/src/**/tests.rs", "crates/*/src/**/tests/**", "crates/shim-*/**", ".gitignore", "**/.gitignore"]
protected = ["crates/*/tests/**", "strict-rust.*", "spec/**", "review/**", ".gitignore", "**/.gitignore"]

[catalog]
runtime = []
dev = []
proc_macro = []

[agents]
enabled = ["claude"]
"#;

#[test]
fn s1_01_shell_allowlist_and_hook_multi_key_and_cwd() -> TestResult {
    for bad in [
        "cargo check\nrm -rf spec",
        "sh -c 'echo ok'",
        "bash -c 'echo ok'",
        "python3 -Ic 'print(1)'",
        "perl -e 'print 1'",
        "rm -rf spec",
        "dd if=/dev/zero of=spec/a",
        "ln -s /tmp/a spec/a",
        "cargo\\ check",
        "cargo check # tests",
        "git diff --output=spec/behaviour.md",
    ] {
        if evaluate_shell_command(Role::Builder, bad).is_ok() {
            return Err(format!("expected Builder shell denial for `{bad}`").into());
        }
    }

    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let other = tempfile::tempdir()?;
    write_file(root, "strict-rust.toml", MIN_STRICT_TOML)?;

    let mixed_codex = serde_json::to_vec(&json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "crates/app/src/lib.rs",
            "path": "strict-rust.toml"
        }
    }))?;
    if evaluate_codex_hook(root, Role::Builder, &mixed_codex).exit_code != 2 {
        return Err("codex Write must inspect all path keys".into());
    }

    let bad_cwd_agy = serde_json::to_vec(&json!({
        "toolCall": {
            "id": "1",
            "name": "run_command",
            "args": {
                "CommandLine": "strict-check fast",
                "Cwd": other.path().to_string_lossy()
            }
        }
    }))?;
    let agy_out = evaluate_antigravity_hook(root, Role::Builder, &bad_cwd_agy);
    if !agy_out.stdout.contains("\"deny\"") {
        return Err(format!("agy must deny mismatched Cwd: {agy_out:?}").into());
    }

    let claude_bash = serde_json::to_vec(&json!({
        "tool_name": "Bash",
        "tool_input": { "command": "git diff --output=review/spec-001.json" }
    }))?;
    if evaluate_claude_hook(root, Role::SpecAuthor, &claude_bash).exit_code != 2 {
        return Err("claude SpecAuthor Bash hook must block git diff --output".into());
    }
    Ok(())
}

#[test]
fn s1_02_container_root_ro_and_review_overlays() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n")?;
    write_file(root, "crates/app/Cargo.toml", "[package]\nname = \"app\"\n")?;
    write_file(root, "crates/app/src/lib.rs", "")?;
    write_file(root, "review/spec-001.json", "{}")?;
    write_file(root, "review/2026-12-25-001.json", "{}")?;
    let cmd = vec![String::from("echo"), String::from("ok")];

    for role in [
        Role::Builder,
        Role::Verifier,
        Role::Reviewer,
        Role::SpecAuthor,
        Role::SpecReviewer,
    ] {
        let inv = build_container_invocation(root, role, ContainerEngine::Bwrap, &cmd)?;
        let root_mount = inv
            .mounts
            .iter()
            .find(|mount| mount.host_rel == ".")
            .ok_or("missing root mount")?;
        if !root_mount.read_only {
            return Err(format!("root mount `.` must be RO for {role:?}").into());
        }
    }

    let rev = build_container_invocation(root, Role::Reviewer, ContainerEngine::Docker, &cmd)?;
    if !rev.mounts.iter().any(|mount| mount.host_rel == "review/spec-001.json" && mount.read_only) {
        return Err("Reviewer must have review/spec-001.json mounted RO".into());
    }
    let spec_rev = build_container_invocation(root, Role::SpecReviewer, ContainerEngine::Docker, &cmd)?;
    if !spec_rev.mounts.iter().any(|mount| mount.host_rel == "review/2026-12-25-001.json" && mount.read_only) {
        return Err("SpecReviewer must have non-spec review files mounted RO".into());
    }
    Ok(())
}

#[test]
fn s1_03_and_s1_04_deny_unknown_fields_and_case_insensitive_checks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", MIN_STRICT_TOML)?;
    write_file(
        root,
        "review/2026-12-25-001.json",
        r#"{"schema":1,"kind":"spec","verdict":"pass","reviewer":{"tool":"c","model":"m","fresh_session":true},"files":{},"scenarios":[],"problems":[],"equivalent_mutants":[]}"#,
    )?;
    if load_review(root, "review/2026-12-25-001.json").is_ok() {
        return Err("ReviewFile must reject unknown field `kind`".into());
    }
    if load_review(root, "review/SPEC-001.JSON").is_ok() {
        return Err("load_review must reject case-variant SPEC-001.JSON".into());
    }
    let cfg = load_config(root)?;
    if evaluate_path_for_role(root, &cfg, Role::Reviewer, "REVIEW/SPEC-001.JSON").is_ok() {
        return Err("Reviewer must be denied REVIEW/SPEC-001.JSON".into());
    }
    if evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app/src/.gitignore").is_ok() {
        return Err("Builder must be denied .gitignore".into());
    }
    Ok(())
}

#[test]
fn s1_05_and_s1_06_unclosed_fence_html_comment_numeric_collision_and_vague() -> TestResult {
    let unclosed = "## SR-001: Test\nGiven input\n```rust\nfn x() {}\nWhen called\nThen returns 1\n";
    if !lint_spec_content(unclosed).findings.iter().any(|finding| finding.rule == "SR-SPEC-FORMAT") {
        return Err("unclosed fence must emit SR-SPEC-FORMAT".into());
    }
    let unclosed_comment = "## SR-001: Test\nGiven input\nWhen called\nThen ok\n<!-- dangling\n";
    if !lint_spec_content(unclosed_comment).findings.iter().any(|finding| finding.rule == "SR-SPEC-FORMAT") {
        return Err("unclosed HTML comment must emit SR-SPEC-FORMAT".into());
    }
    let colliding = "## SR-001: First\nGiven input\nWhen a\nThen ok\n\n## SR-1: Second\nGiven x\nWhen b\nThen ok\n";
    if !lint_spec_content(colliding).findings.iter().any(|finding| finding.rule == "SR-SPEC-FORMAT") {
        return Err("SR-001 vs SR-1 must emit SR-SPEC-FORMAT collision".into());
    }
    let obfuscated = "Note: TBD\n## SR-001: Obfuscated\nGiven pr\u{200B}oper input\nWhen called **graceful**\nThen works as\nexpected\n";
    let vague_hits = lint_spec_content(obfuscated)
        .findings
        .iter()
        .filter(|finding| finding.rule == "SR-SPEC-VAGUE")
        .count();
    if vague_hits < 4 {
        return Err(format!("expected >= 4 SR-SPEC-VAGUE hits, got {vague_hits}").into());
    }
    let trivial = "## SR-001: Trivial\nGiven .\nWhen x\nThen ok\n";
    if !lint_spec_content(trivial).findings.iter().any(|finding| finding.rule == "SR-SPEC-GWT") {
        return Err("trivial `Given .` must emit SR-SPEC-GWT".into());
    }
    Ok(())
}

#[test]
fn s1_07_and_s1_08_hardened_require_review_and_numeric_ordering() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = MIN_STRICT_TOML
        .replace("assurance = \"standard\"", "assurance = \"hardened\"")
        .replace("[agents]", "[spec]\nrequire_review = false\n\n[agents]");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    let findings = check_policy(root, None);
    if !findings.iter().any(|finding| finding.rule == "SR-P-ASSURANCE") {
        return Err("hardened + require_review=false must emit SR-P-ASSURANCE".into());
    }

    let rev_dir = tempfile::tempdir()?;
    let spec_path = rev_dir.path().join("spec/behaviour.md");
    write_file(rev_dir.path(), "spec/behaviour.md", "## SR-001: Ok\nGiven aa\nWhen bb\nThen cc\n")?;
    let hash = sha256_file_normalized(&spec_path)?;
    let make_spec = |tool: &str, model: &str, verdict: &str| {
        json!({
            "schema": 1,
            "kind": "spec",
            "verdict": verdict,
            "reviewer": { "tool": tool, "model": model, "fresh_session": true },
            "spec_file": "spec/behaviour.md",
            "spec_hash": hash,
            "scenarios": [{ "id": "SR-001", "ok": true }],
            "problems": []
        })
        .to_string()
    };
    write_file(rev_dir.path(), "review/spec-9.json", &make_spec("c", "m", "fail"))?;
    write_file(rev_dir.path(), "review/spec-10.json", &make_spec("", "", "pass"))?;
    let (latest_rel, latest_doc) = find_latest_spec_review(rev_dir.path())?.ok_or("missing latest")?;
    if latest_rel != "review/spec-10.json" {
        return Err(format!("expected spec-10.json > spec-9.json, got {latest_rel}").into());
    }
    let errs = validate_spec_review(rev_dir.path(), &latest_doc, &[String::from("SR-001")]);
    if errs.len() < 2 {
        return Err(format!("expected empty tool & model errors, got {errs:?}").into());
    }
    write_file(rev_dir.path(), "review/spec-010.json", &make_spec("c", "m", "pass"))?;
    if find_latest_spec_review(rev_dir.path()).is_ok() {
        return Err("ambiguous spec-10.json vs spec-010.json must fail".into());
    }
    let _ = find_latest_review(rev_dir.path())?;
    Ok(())
}

#[test]
fn s1_09_and_s1_10_adapter_hardening_present() -> TestResult {
    for (name, body) in [
        ("builder", adapters::claude_builder_settings_json()),
        ("verifier", adapters::claude_verifier_settings_json()),
        ("reviewer", adapters::claude_reviewer_settings_json()),
        ("spec-author", adapters::claude_spec_author_settings_json()),
        ("spec-reviewer", adapters::claude_spec_reviewer_settings_json()),
    ] {
        if !body.contains("Edit(/.git/**)") || !body.contains("Edit(/**/.gitignore)") {
            return Err(format!("claude {name} settings missing .git or .gitignore deny").into());
        }
    }
    if !adapters::claude_spec_author_settings_json().contains("NotebookEdit|Bash") {
        return Err("claude spec-author must hook Bash".into());
    }
    Ok(())
}

#[test]
fn r2_s1_quote_desync_bash_matchers_passthrough_and_review_isolation() -> TestResult {
    // R2-S1-01: backslash inside double quotes must be rejected
    if evaluate_shell_command(Role::Builder, "echo \"a\\\"\" > spec/behaviour.md # \"").is_ok() {
        return Err("R2-S1-01 quote desync bypass must be blocked".into());
    }
    // R2-S1-02: all 5 Claude role settings must hook Bash
    for (name, body) in [
        ("builder", adapters::claude_builder_settings_json()),
        ("verifier", adapters::claude_verifier_settings_json()),
        ("reviewer", adapters::claude_reviewer_settings_json()),
        ("spec-author", adapters::claude_spec_author_settings_json()),
        ("spec-reviewer", adapters::claude_spec_reviewer_settings_json()),
    ] {
        if !body.contains("NotebookEdit|Bash") {
            return Err(format!("R2-S1-02 claude {name} settings must hook Bash").into());
        }
    }
    // R2-S1-03: rustc/clippy passthrough output flags and --target-dir rejected
    for bad in [
        "cargo clippy -- -o crates/app/tests/behaviour.rs",
        "cargo check --target-dir crates/app/tests",
        "cargo clippy -- @crates/app/src/args.txt",
    ] {
        if evaluate_shell_command(Role::Builder, bad).is_ok() {
            return Err(format!("R2-S1-03 `{bad}` must be blocked").into());
        }
    }
    if evaluate_shell_command(Role::Builder, "cargo clippy -- -D warnings").is_err() {
        return Err("safe `cargo clippy -- -D warnings` should stay allowed".into());
    }
    // R2-S1-04: sibling review file creation caught and removed
    let tmp = tempfile::tempdir()?;
    write_file(tmp.path(), "review/001.json", "{}")?;
    let before = strict_check::container::snapshot_review_entries(tmp.path());
    write_file(tmp.path(), "review/spec-999.json", "{}")?;
    if strict_check::container::enforce_review_isolation(tmp.path(), Role::Reviewer, &before).is_none() {
        return Err("R2-S1-04 Reviewer creating review/spec-999.json must fail".into());
    }
    if tmp.path().join("review/spec-999.json").exists() {
        return Err("R2-S1-04 forbidden review/spec-999.json must be removed".into());
    }
    Ok(())
}

#[test]
fn r3_s1_fix_flag_dir_and_symlink_review_isolation() -> TestResult {
    // R3-S1-01: cargo clippy --fix and dirty flags must be blocked in hook mode
    for fix_cmd in [
        "cargo clippy --fix --all-targets --allow-dirty --allow-staged",
        "cargo check --fix --allow-no-vcs",
        "cargo nextest run --config-file crates/app-core/src/evil.toml",
        "cargo nextest run --user-config-file crates/app-core/src/evil.toml",
        "cargo nextest run -P evil",
        "cargo nextest run -vP evil",
        "cargo nextest run -qP evil",
        "cargo check -qZ build-plan",
        "cargo check -m some_path",
        "cargo check -qm some_path",
    ] {
        if evaluate_shell_command(Role::Builder, fix_cmd).is_ok() {
            return Err(format!("R3/R4/R5-S1 `{fix_cmd}` must be blocked").into());
        }
    }
    for ok_cmd in [
        "cargo nextest run -p app-core",
        "cargo nextest run -pMyPkg",
        "cargo nextest list --all-features --message-format json",
    ] {
        if evaluate_shell_command(Role::Builder, ok_cmd).is_err() {
            return Err(format!("safe `{ok_cmd}` must remain allowed").into());
        }
    }
    // R3-S1-02/03: directory and symlink removal + OsString snapshot API
    let tmp = tempfile::tempdir()?;
    let before2 = strict_check::container::snapshot_review_entries(tmp.path());
    write_file(tmp.path(), "review/spec-dir/nested.json", "{}")?;
    if strict_check::container::enforce_review_isolation(tmp.path(), Role::Reviewer, &before2)
        .is_none()
    {
        return Err("R3-S1-02 Reviewer creating review/spec-dir must fail".into());
    }
    if tmp.path().join("review/spec-dir").exists() {
        return Err("R3-S1-02 forbidden review/spec-dir must be removed".into());
    }
    #[cfg(unix)]
    {
        let before3 = strict_check::container::snapshot_review_entries(tmp.path());
        let link_target = tmp.path().join("review/001.json");
        if link_target.exists() {
            fs::remove_file(&link_target)?;
        }
        std::os::unix::fs::symlink("/tmp", &link_target)?;
        if strict_check::container::enforce_review_isolation(tmp.path(), Role::SpecReviewer, &before3).is_none() {
            return Err("R3-S1-02 symlink dir in review/ must fail".into());
        }
        if fs::symlink_metadata(&link_target).is_ok() {
            return Err("R3-S1-02 symlink dir in review/ must be deleted".into());
        }
    }
    Ok(())
}

fn write_file(root: &Path, rel: &str, content: &str) -> TestResult {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}
