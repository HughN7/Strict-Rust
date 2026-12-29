use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::adapters;
use strict_check::cli::{ContainerEngine, Role};
use strict_check::config::sha256_file_normalized;
use strict_check::container::build_container_invocation;
use strict_check::review;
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

struct SpecReviewOpts<'a> {
    fresh_session: bool,
    verdict: &'a str,
    scenario_ids: &'a [&'a str],
    stale_hash: bool,
}

#[test]
fn spec_author_and_spec_reviewer_hooks_across_all_tools() -> TestResult {
    let tpl = template_dir()?;
    verify_spec_author_hooks(&tpl)?;
    verify_spec_reviewer_hooks(&tpl)?;
    verify_reviewer_cannot_touch_spec_reviews(&tpl)
}

#[test]
fn container_mounts_for_spec_author_and_spec_reviewer() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    write_file(
        root,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
    )?;
    fs::create_dir_all(root.join("spec"))?;
    fs::create_dir_all(root.join("review"))?;
    fs::create_dir_all(root.join(".cargo"))?;
    write_file(root, ".cargo/mutants.toml", "")?;
    write_file(root, "crates/app-core/Cargo.toml", "[package]\nname = \"app-core\"\n")?;
    write_file(root, "crates/app-core/src/lib.rs", "")?;

    let cmd = vec![String::from("echo"), String::from("ok")];
    let author_inv = build_container_invocation(root, Role::SpecAuthor, ContainerEngine::Docker, &cmd)?;
    assert_mount_state(&author_inv.mounts, "spec", false, "spec-author spec RW")?;
    assert_mount_state(&author_inv.mounts, "review", true, "spec-author review RO")?;
    assert_mount_state(&author_inv.mounts, "crates", true, "spec-author crates RO")?;
    assert_mount_state(&author_inv.mounts, "crates/app-core", true, "spec-author member RO")?;

    let rev_inv = build_container_invocation(root, Role::SpecReviewer, ContainerEngine::Bwrap, &cmd)?;
    assert_mount_state(&rev_inv.mounts, "review", false, "spec-reviewer review RW")?;
    assert_mount_state(&rev_inv.mounts, "spec", true, "spec-reviewer spec RO")?;
    assert_mount_state(&rev_inv.mounts, "crates", true, "spec-reviewer crates RO")?;
    if rev_inv
        .mounts
        .iter()
        .any(|mount| mount.host_rel == ".cargo/mutants.toml" && !mount.read_only)
    {
        return Err(".cargo/mutants.toml must remain read-only for spec-reviewer".into());
    }
    Ok(())
}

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

    for rule in ["SR-SPEC-FORMAT", "SR-SPEC-GWT", "SR-SPEC-VAGUE", "SR-SPEC-REVIEW"] {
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

    let tmp = TempDir::new()?;
    write_file(tmp.path(), "spec/behaviour.md", spec_with_fence)?;
    let parsed_ids = review::parse_spec_scenarios(tmp.path())?;
    if parsed_ids != vec![String::from("SR-001")] {
        return Err(format!(
            "review::parse_spec_scenarios must ignore fenced headings, got {parsed_ids:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn spec_review_isolation_validation_and_require_review() -> TestResult {
    verify_review_isolation_and_symlink()?;
    verify_spec_review_fast_cases()?;
    verify_spec_review_lock_and_verify_cases()?;
    verify_fast_skips_absent_spec()
}

#[test]
fn template_new_spec_adapters_match_generator() -> TestResult {
    let tpl = template_dir()?;
    let mut expected = adapters::claude_adapter_files();
    for (rel_path, content) in adapters::codex_adapter_files() {
        expected.insert(rel_path, content);
    }
    for (rel_path, content) in adapters::antigravity_adapter_files() {
        expected.insert(rel_path, content);
    }
    expected.insert(
        String::from("AGENTS.md"),
        String::from(adapters::template_agents_md()),
    );

    for (rel, content) in expected {
        let disk = fs::read_to_string(tpl.join(&rel))?.replace("\r\n", "\n");
        let norm = content.replace("\r\n", "\n");
        if disk != norm {
            return Err(format!("template/{rel} differs from adapters generator").into());
        }
    }
    if tpl.join("review/spec-001.json").exists() {
        return Err("template/ must not ship a review/spec-*.json file".into());
    }
    Ok(())
}

fn verify_spec_author_hooks(tpl: &Path) -> TestResult {
    assert_claude_hook(tpl, "spec-author", "spec/behaviour.md", 0)?;
    for denied in [
        "crates/app-core/src/lib.rs",
        "review/spec-001.json",
        "review/2026-12-25-001.json",
        "strict-rust.toml",
        "Cargo.toml",
    ] {
        assert_claude_hook(tpl, "spec-author", denied, 2)?;
    }

    assert_codex_patch_hook(tpl, "spec-author", "spec/behaviour.md", 0)?;
    assert_codex_patch_hook(tpl, "spec-author", "crates/app-core/src/lib.rs", 2)?;
    assert_codex_patch_hook(tpl, "spec-author", "review/spec-001.json", 2)?;

    assert_codex_bash_hook(tpl, "spec-author", "strict-check fast", 0)?;
    assert_codex_bash_hook(tpl, "spec-author", "cargo check 2>&1", 0)?;
    for bad_cmd in [
        "echo 'x' > spec/behaviour.md",
        "git status && ls",
        "cat spec/behaviour.md | cat",
        "cp spec/behaviour.md spec/copy.md",
        "mv spec/behaviour.md spec/moved.md",
    ] {
        assert_codex_bash_hook(tpl, "spec-author", bad_cmd, 2)?;
    }

    assert_agy_file_hook(tpl, "spec-author", "spec/behaviour.md", "allow")?;
    assert_agy_file_hook(tpl, "spec-author", "review/spec-001.json", "deny")?;
    assert_agy_cmd_hook(tpl, "spec-author", "echo x > spec/behaviour.md", "deny")
}

fn verify_spec_reviewer_hooks(tpl: &Path) -> TestResult {
    assert_claude_hook(tpl, "spec-reviewer", "review/spec-001.json", 0)?;
    for denied in [
        "review/spec-a/foo.json",
        "review/2026-12-25-001.json",
        "spec/behaviour.md",
        ".cargo/mutants.toml",
        "crates/app-core/src/lib.rs",
    ] {
        assert_claude_hook(tpl, "spec-reviewer", denied, 2)?;
    }

    assert_codex_patch_hook(tpl, "spec-reviewer", "review/spec-001.json", 0)?;
    assert_codex_patch_hook(tpl, "spec-reviewer", "review/spec-a/foo.json", 2)?;
    assert_codex_patch_hook(tpl, "spec-reviewer", "review/2026-12-25-001.json", 2)?;
    assert_codex_patch_hook(tpl, "spec-reviewer", "spec/behaviour.md", 2)?;
    assert_codex_patch_hook(tpl, "spec-reviewer", ".cargo/mutants.toml", 2)?;

    assert_codex_bash_hook(tpl, "spec-reviewer", "strict-check fast", 0)?;
    for bad_cmd in [
        "echo '{}' > review/spec-001.json",
        "git status && ls",
        "ls review | cat",
        "cp review/a.json review/spec-001.json",
        "mv review/a.json review/spec-001.json",
        "cat .cargo/mutants.toml",
    ] {
        assert_codex_bash_hook(tpl, "spec-reviewer", bad_cmd, 2)?;
    }

    assert_agy_file_hook(tpl, "spec-reviewer", "review/spec-001.json", "allow")?;
    assert_agy_file_hook(tpl, "spec-reviewer", "review/spec-a/foo.json", "deny")?;
    assert_agy_cmd_hook(tpl, "spec-reviewer", "echo '{}' > review/spec-001.json", "deny")
}

fn verify_reviewer_cannot_touch_spec_reviews(tpl: &Path) -> TestResult {
    assert_claude_hook(tpl, "reviewer", "review/2026-12-25-002.json", 0)?;
    assert_claude_hook(tpl, "reviewer", ".cargo/mutants.toml", 0)?;
    assert_claude_hook(tpl, "reviewer", "review/spec-001.json", 2)?;

    assert_codex_patch_hook(tpl, "reviewer", "review/2026-12-25-002.json", 0)?;
    assert_codex_patch_hook(tpl, "reviewer", "review/spec-001.json", 2)?;
    assert_codex_bash_hook(tpl, "reviewer", "echo '{}' > review/2026-12-25-002.json", 0)?;
    assert_codex_bash_hook(tpl, "reviewer", "echo '{}' > review/spec-001.json", 2)?;

    assert_agy_file_hook(tpl, "reviewer", "review/spec-001.json", "deny")?;
    assert_agy_cmd_hook(tpl, "reviewer", "echo '{}' > review/spec-001.json", "deny")
}

fn verify_review_isolation_and_symlink() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    fs::create_dir_all(dir.join("review"))?;
    write_file(dir, "spec/behaviour.md", "## SR-001: Sum\nGiven a\nWhen b\nThen c\n")?;
    let opts = SpecReviewOpts {
        fresh_session: true,
        verdict: "pass",
        scenario_ids: &["SR-001"],
        stale_hash: false,
    };
    write_spec_review_json(dir, "review/spec-999.json", &opts)?;

    if review::find_latest_review(dir)?.is_some() {
        return Err("find_latest_review must ignore review/spec-*.json".into());
    }
    if review::load_review(dir, "review/spec-999.json").is_ok() {
        return Err("load_review must reject review/spec-*.json".into());
    }

    let symlink_path = dir.join("review/spec-link.json");
    let target_path = dir.join("review/spec-999.json");
    if create_file_symlink(&target_path, &symlink_path)?
        && strict_check::spec_review::find_latest_spec_review(dir).is_ok()
    {
        return Err("find_latest_spec_review must reject symlinked review/spec-*.json".into());
    }
    Ok(())
}

fn create_file_symlink(target: &Path, link: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)?;
        Ok(true)
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
            Err(err) if err.raw_os_error() == Some(1314) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
}

fn verify_spec_review_fast_cases() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    setup_workspace(dir, false)?;

    let (warn_code, warn_rep) = run_strict_json(dir, &["fast"])?;
    if warn_code != Some(0) || !has_finding(&warn_rep, "SR-SPEC-REVIEW", "warn") {
        return Err(format!("expected SR-SPEC-REVIEW warn in fast, got:\n{warn_rep}").into());
    }

    setup_workspace(dir, true)?;
    let (req_code, req_rep) = run_strict_json(dir, &["fast"])?;
    if req_code != Some(1) || !has_finding(&req_rep, "SR-SPEC-REVIEW", "error") {
        return Err(format!("expected SR-SPEC-REVIEW error when required, got:\n{req_rep}").into());
    }

    let invalid_cases = [
        ("stale hash", SpecReviewOpts { fresh_session: true, verdict: "pass", scenario_ids: &["SR-001"], stale_hash: true }),
        ("fresh_session=false", SpecReviewOpts { fresh_session: false, verdict: "pass", scenario_ids: &["SR-001"], stale_hash: false }),
        ("verdict=fail", SpecReviewOpts { fresh_session: true, verdict: "fail", scenario_ids: &["SR-001"], stale_hash: false }),
        ("missing scenario", SpecReviewOpts { fresh_session: true, verdict: "pass", scenario_ids: &[], stale_hash: false }),
    ];
    for (label, opts) in invalid_cases {
        write_spec_review_json(dir, "review/spec-001.json", &opts)?;
        let (code, rep) = run_strict_json(dir, &["fast"])?;
        if code != Some(1) || !has_finding(&rep, "SR-SPEC-REVIEW", "error") {
            return Err(format!("{label}: expected SR-SPEC-REVIEW error, got:\n{rep}").into());
        }
    }
    Ok(())
}

fn verify_spec_review_lock_and_verify_cases() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    setup_workspace(dir, true)?;
    let pass_opts = SpecReviewOpts {
        fresh_session: true,
        verdict: "pass",
        scenario_ids: &["SR-001"],
        stale_hash: false,
    };
    write_spec_review_json(dir, "review/spec-001.json", &pass_opts)?;
    write_test_review(dir, "review/2026-12-25-001.json")?;

    let (ok_fast_code, ok_fast_rep) = run_strict_json(dir, &["fast"])?;
    if ok_fast_code != Some(0) || has_finding(&ok_fast_rep, "SR-SPEC-REVIEW", "error") {
        return Err(format!("expected valid spec review fast pass, got:\n{ok_fast_rep}").into());
    }
    let (ok_lock_code, ok_lock_rep) = run_strict_json(dir, &["lock"])?;
    if ok_lock_code != Some(0) {
        return Err(format!("expected valid spec review lock pass, got:\n{ok_lock_rep}").into());
    }

    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: Valid\nGiven a\nWhen b\nThen works properly\n\n## SR-099: Uncovered\nGiven x\nWhen y\nThen z\n",
    )?;
    let (multi_code, multi_rep) = run_strict_json(dir, &["lock"])?;
    if multi_code != Some(1)
        || !has_finding(&multi_rep, "SR-SPEC-VAGUE", "error")
        || !has_finding(&multi_rep, "SR-T-SCENARIOS", "error")
    {
        return Err(format!("expected non-short-circuiting lock findings, got:\n{multi_rep}").into());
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
    git(dir, &["commit", "-m", "locked with spec review"])?;

    let (ver_ok_code, ver_ok_rep) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    if ver_ok_code != Some(0) || has_finding(&ver_ok_rep, "SR-SPEC-REVIEW", "error") {
        return Err(format!("verify should pass with valid spec review:\n{ver_ok_rep}").into());
    }
    Ok(())
}

fn verify_fast_skips_absent_spec() -> TestResult {
    let no_spec_dir = TempDir::new()?;
    setup_workspace(no_spec_dir.path(), false)?;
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
        return Err(format!("fast must skip spec checks when spec absent & optional:\n{no_spec_rep}").into());
    }
    Ok(())
}

fn setup_workspace(dir: &Path, require_review: bool) -> TestResult {
    let strict_toml = format!(
        "schema = 1\nassurance = \"standard\"\nmin_publish_age_days = 7\n\n[spec]\nrequire_review = {require_review}\n\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.80\n\n[paths]\nbuilder_writable = [\"crates/*/src/**\"]\nbuilder_never = [\"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\", \"crates/shim-*/**\"]\nprotected = [\"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/Cargo.toml\", \"Cargo.toml\", \"clippy.toml\", \"rust-toolchain.toml\", \"strict-rust.*\", \"spec/**\", \"review/**\"]\n\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n\n[agents]\nenabled = [\"claude\"]\n"
    );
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
    write_file(dir, "strict-rust.toml", &strict_toml)?;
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

fn write_spec_review_json(dir: &Path, rel: &str, opts: &SpecReviewOpts<'_>) -> TestResult {
    let spec_hash = if opts.stale_hash {
        String::from("sha256:0000000000000000000000000000000000000000000000000000000000000000")
    } else {
        sha256_file_normalized(&dir.join("spec/behaviour.md"))?
    };
    let scenarios: Vec<Value> = opts
        .scenario_ids
        .iter()
        .map(|id| json!({ "id": id, "ok": true, "notes": "concrete postcondition" }))
        .collect();
    let doc = json!({
        "schema": 1,
        "kind": "spec",
        "verdict": opts.verdict,
        "reviewer": {
            "tool": "claude",
            "model": "same-as-author",
            "fresh_session": opts.fresh_session
        },
        "spec_file": "spec/behaviour.md",
        "spec_hash": spec_hash,
        "scenarios": scenarios,
        "problems": []
    });
    write_file(dir, rel, &serde_json::to_string_pretty(&doc)?)
}

fn write_test_review(dir: &Path, rel: &str) -> TestResult {
    let tests_hash = sha256_file_normalized(&dir.join("crates/app-core/src/tests.rs"))?;
    let doc = json!({
        "schema": 1,
        "verdict": "pass",
        "reviewer": {
            "tool": "claude",
            "model": "same-as-verifier",
            "fresh_session": true
        },
        "files": {
            "crates/app-core/src/tests.rs": tests_hash
        },
        "scenarios": [
            { "id": "SR-001", "tests": ["app_core::tests::sr_001_add_overflow"], "ok": true }
        ],
        "problems": [],
        "equivalent_mutants": []
    });
    write_file(dir, rel, &serde_json::to_string_pretty(&doc)?)
}

fn assert_mount_state(
    mounts: &[strict_check::container::MountSpec],
    rel: &str,
    read_only: bool,
    ctx: &str,
) -> TestResult {
    let found = mounts.iter().rev().find(|mount| mount.host_rel == rel);
    match found {
        Some(mount) if mount.read_only == read_only => Ok(()),
        other => Err(format!("{ctx}: expected ({rel}, ro={read_only}), got {other:?}").into()),
    }
}

fn assert_claude_hook(dir: &Path, role: &str, file_path: &str, expected_code: i32) -> TestResult {
    let payload = serde_json::to_vec(&json!({
        "tool_name": "Write",
        "tool_input": { "file_path": file_path }
    }))?;
    let out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", role, "--tool", "claude"])
        .write_stdin(payload)
        .output()?;
    if out.status.code() != Some(expected_code) {
        return Err(format!(
            "claude {role} {file_path}: expected {expected_code}, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn assert_codex_patch_hook(
    dir: &Path,
    role: &str,
    file_path: &str,
    expected_code: i32,
) -> TestResult {
    let expected_decision = if expected_code == 0 { "allow" } else { "deny" };
    let payload = serde_json::to_vec(&json!({
        "tool_name": "apply_patch",
        "tool_input": {
            "patch": format!("*** Begin Patch\n*** Update File: {file_path}\n@@\n*** End Patch\n")
        }
    }))?;
    let out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", role, "--tool", "codex"])
        .write_stdin(payload)
        .output()?;
    let val: Value = serde_json::from_slice(&out.stdout)?;
    if out.status.code() != Some(expected_code)
        || val.get("permissionDecision").and_then(Value::as_str) != Some(expected_decision)
    {
        return Err(format!("codex patch {role} {file_path}: got code {:?} {val}", out.status.code()).into());
    }
    Ok(())
}

fn assert_codex_bash_hook(dir: &Path, role: &str, command: &str, expected_code: i32) -> TestResult {
    let expected_decision = if expected_code == 0 { "allow" } else { "deny" };
    let payload = serde_json::to_vec(&json!({
        "tool_name": "Bash",
        "tool_input": { "command": command }
    }))?;
    let out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", role, "--tool", "codex"])
        .write_stdin(payload)
        .output()?;
    let val: Value = serde_json::from_slice(&out.stdout)?;
    if out.status.code() != Some(expected_code)
        || val.get("permissionDecision").and_then(Value::as_str) != Some(expected_decision)
    {
        return Err(format!("codex bash {role} `{command}`: got code {:?} {val}", out.status.code()).into());
    }
    Ok(())
}

fn assert_agy_file_hook(dir: &Path, role: &str, file_path: &str, expected_decision: &str) -> TestResult {
    let payload = serde_json::to_vec(&json!({
        "toolCall": { "id": "1", "name": "write_file", "args": { "Path": file_path } }
    }))?;
    assert_agy_payload(dir, role, &payload, expected_decision, file_path)
}

fn assert_agy_cmd_hook(dir: &Path, role: &str, command: &str, expected_decision: &str) -> TestResult {
    let payload = serde_json::to_vec(&json!({
        "toolCall": { "id": "1", "name": "run_command", "args": { "CommandLine": command } }
    }))?;
    assert_agy_payload(dir, role, &payload, expected_decision, command)
}

fn assert_agy_payload(
    dir: &Path,
    role: &str,
    payload: &[u8],
    expected_decision: &str,
    ctx: &str,
) -> TestResult {
    let out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", role, "--tool", "antigravity"])
        .write_stdin(payload)
        .output()?;
    let val: Value = serde_json::from_slice(&out.stdout)?;
    if out.status.code() != Some(0)
        || val.get("decision").and_then(Value::as_str) != Some(expected_decision)
    {
        return Err(format!("agy {role} {ctx}: got code {:?} {val}", out.status.code()).into());
    }
    Ok(())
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
