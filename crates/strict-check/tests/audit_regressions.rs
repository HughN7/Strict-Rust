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
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/**", "crates/*/benches/**",
  "crates/*/examples/**", "crates/*/build.rs", "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock",
  "clippy.toml", ".clippy.toml", "**/clippy.toml", "**/.clippy.toml", "deny.toml", "rust-toolchain.toml",
  "strict-rust.*", "spec/**", "proptest-regressions/**", ".cargo/**", "**/.cargo/**",
  ".config/**", ".github/**",
]

[catalog]
runtime = []
dev = ["proptest"]
proc_macro = []
"#;

#[test]
fn audit_s1_warn_downgrade_blocked() -> TestResult {
    let tmp = setup_minimal_workspace(
        "#![warn(clippy::unwrap_used)]\n#[warn(clippy::expect_used)]\npub fn safe_num() -> u32 { 1 }\n",
    )?;
    let (code, report) = run_strict_json(tmp.path(), &["fast"])?;
    assert_exit_code(code, 1, "audit S1 warn downgrade", &report)?;
    assert_error_count_at_least(&report, "SR-S-WARN", 2, "audit S1")
}

#[test]
fn audit_s2_macro_rules_expect_and_mutants_skip_blocked() -> TestResult {
    let lib_src = r#"
macro_rules! sneaky {
    () => {
        #[expect(clippy::unwrap_used, reason = "bypass")]
        #[cfg_attr(all(), mutants::skip)]
        pub fn hidden() -> u32 { 1 }
    };
}
sneaky!();
"#;
    let tmp = setup_minimal_workspace(lib_src)?;
    let (code, report) = run_strict_json(tmp.path(), &["fast"])?;
    assert_exit_code(code, 1, "audit S2 macro_rules", &report)?;
    assert_error_rule(&report, "SR-S-EXPECT", "audit S2 expect in macro")?;
    assert_error_rule(&report, "SR-S-MUTANTS-SKIP", "audit S2 mutants::skip in macro")
}

#[test]
fn audit_s3_include_and_mod_path_escapes_caught() -> TestResult {
    let outer = TempDir::new()?;
    write_file(outer.path(), "outside_inc.rs", "pub fn outside_fn() -> u32 { 1 }\n")?;
    write_file(outer.path(), "outside_mod.rs", "pub fn mod_fn() -> u32 { 2 }\n")?;

    let ws = outer.path().join("workspace");
    write_base_workspace_files(&ws)?;
    write_file(&ws, "crates/app-core/src/payload.txt", "pub fn raw_txt() { unsafe {} }\n")?;
    write_file(
        &ws,
        "crates/app-core/src/lib.rs",
        concat!(
            "include!(\"../../../outside_inc.rs\");\n",
            "include!(concat!(\"a\", \".rs\"));\n",
            "include!(\"payload.txt\");\n",
            "#[path = \"../../../outside_mod.rs\"]\nmod outside_mod;\n",
        ),
    )?;

    let (code, report) = run_strict_json(&ws, &["fast"])?;
    assert_exit_code(code, 1, "audit S3 include/path escapes", &report)?;
    assert_error_count_at_least(&report, "SR-S-PARSE", 3, "audit S3 outside/concat/path")?;
    assert_error_rule(&report, "SR-S-UNSAFE", "audit S3 non-.rs include scanned")
}

#[test]
fn audit_s4_indented_doctest_concat_and_include_str_caught() -> TestResult {
    let tmp = setup_minimal_workspace(concat!(
        "/// Summary line.\n///\n///     unsafe {}\npub fn indented() -> u32 { 1 }\n",
        "#[doc = concat!(\"```rust\\n\", \"unsafe {}\\n\", \"```\")]\npub fn doc_concat() -> u32 { 2 }\n",
        "#[doc = include_str!(\"notes.md\")]\npub fn doc_include() -> u32 { 3 }\n",
    ))?;
    write_file(tmp.path(), "crates/app-core/src/notes.md", "```rust\nunsafe {}\n```\n")?;

    let (code, report) = run_strict_json(tmp.path(), &["fast"])?;
    assert_exit_code(code, 1, "audit S4 doctest bypasses", &report)?;
    assert_error_count_at_least(&report, "SR-S-DOCTEST", 3, "audit S4")
}

#[test]
fn audit_p1_ancestor_cargo_config_env_clippy_conf_dir_caught() -> TestResult {
    let outer = TempDir::new()?;
    write_file(
        outer.path(),
        ".cargo/config.toml",
        "[env]\nCLIPPY_CONF_DIR = \"/tmp/evil-clippy\"\n",
    )?;
    let project = outer.path().join("project");
    write_base_workspace_files(&project)?;
    write_file(&project, "crates/app-core/src/lib.rs", "pub fn ok() -> u32 { 1 }\n")?;

    let (code, report) = run_strict_json(&project, &["fast"])?;
    assert_exit_code(code, 1, "audit P1 ancestor cargo config [env]", &report)?;
    assert_error_rule(&report, "SR-P-CARGO-CONFIG", "audit P1")
}

#[test]
fn audit_p2_workspace_lints_tampering_caught_by_fast() -> TestResult {
    let tmp = setup_minimal_workspace("pub fn ok() -> u32 { 1 }\n")?;
    let tampered_root = ROOT_CARGO_TOML
        .replace("unsafe_code = \"forbid\"", "unsafe_code = \"deny\"")
        .replace("unwrap_used = \"deny\"", "unwrap_used = \"warn\"");
    write_file(tmp.path(), "Cargo.toml", &tampered_root)?;

    let (code, report) = run_strict_json(tmp.path(), &["fast"])?;
    assert_exit_code(code, 1, "audit P2 workspace.lints tampering", &report)?;
    assert_error_count_at_least(&report, "SR-P-LINTS-LOCAL", 2, "audit P2")
}

#[test]
fn audit_d1_d3_non_member_path_and_patch_crates_io_caught() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    write_file(
        dir,
        "vendor/evil/Cargo.toml",
        "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(dir, "vendor/evil/src/lib.rs", "pub fn evil() -> u32 { 1 }\n")?;

    let patched_root = format!(
        "{ROOT_CARGO_TOML}\n[workspace.dependencies]\n\n[patch.crates-io]\nserde = {{ path = \"vendor/evil\" }}\n"
    )
    .replace("members = [\"crates/*\"]", "members = [\"crates/*\"]\nexclude = [\"vendor/*\"]");
    write_file(dir, "Cargo.toml", &patched_root)?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nevil = { path = \"../../vendor/evil\" }\n",
    )?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(code, 1, "audit D1/D3 non-member path & patch", &report)?;
    assert_error_rule(&report, "SR-D-GIT", "audit D1 non-member path")?;
    assert_error_rule(&report, "SR-D-CATALOG", "audit D3 patch.crates-io")
}

#[test]
fn audit_d2_workspace_deps_dev_catalog_in_runtime_caught() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    let root_with_ws_dep = format!(
        "{ROOT_CARGO_TOML}\n[workspace.dependencies]\nproptest = \"1.12.0\"\n"
    );
    write_file(dir, "Cargo.toml", &root_with_ws_dep)?;
    write_file(
        dir,
        "crates/app-core/Cargo.toml",
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\nproptest = { workspace = true }\n",
    )?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(code, 1, "audit D2 dev-catalog in runtime deps", &report)?;
    assert_error_rule(&report, "SR-D-CATALOG", "audit D2")
}

#[test]
fn audit_v2_r12_inline_stub_with_tests_rs_on_disk_caught() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    // Replace external `mod tests;` with an inline stub keeping the same test name
    // while leaving `src/tests.rs` on disk.
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(left: u32, right: u32) -> Option<u32> {\n    left.checked_add(right)\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sr_001_add_overflow() {}\n}\n",
    )?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(code, 1, "audit V2 R12 inline stub", &report)?;
    assert_error_rule(&report, "SR-T-NAMES", "audit V2 R12 inline stub")
}

#[test]
fn audit_v4_tests_mod_rs_verify_protected() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();

    write_file(dir, "crates/app-core/src/sub.rs", "#[cfg(test)]\nmod tests;\n")?;
    write_file(
        dir,
        "crates/app-core/src/sub/tests/mod.rs",
        "#[test]\nfn sr_001_sub_mod() {\n    assert_eq!(crate::add_opt(1, 2), Some(3));\n}\n",
    )?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub mod sub;\n\npub fn add_opt(left: u32, right: u32) -> Option<u32> {\n    left.checked_add(right)\n}\n\n#[cfg(test)]\nmod tests;\n",
    )?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "add sub/tests/mod.rs"])?;

    write_file(
        dir,
        "crates/app-core/src/sub/tests/mod.rs",
        "#[test]\nfn sr_001_sub_mod() {}\n",
    )?;
    let (ver_code, ver_report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(ver_code, 1, "audit V4 modified tests/mod.rs", &ver_report)?;
    assert_error_rule(&ver_report, "SR-T-PROTECTED", "audit V4")
}

#[test]
fn audit_v5_scenario_substring_collision_and_duplicate_ids_rejected() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_base_workspace_files(dir)?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n")?;
    write_file(dir, "crates/app-core/src/tests.rs", "#[test]\nfn sr_0010_add() {}\n")?;
    write_file(dir, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_0010_beh() {}\n")?;
    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Audit Tester"])?;
    git(dir, &["config", "user.email", "audit@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "collision baseline"])?;

    let (coll_code, coll_report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(coll_code, 1, "audit V5 sr_0010 vs SR-001", &coll_report)?;
    assert_error_rule(&coll_report, "SR-T-SCENARIOS", "audit V5 substring collision")?;

    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: First\nGiven a\n## SR-001: Duplicate\nGiven b\n",
    )?;
    let (dup_code, dup_report) = run_strict_json(dir, &["verify", "--base", "HEAD", "--allow-protected-changes"])?;
    assert_exit_code(dup_code, 1, "audit V5 duplicate scenario IDs", &dup_report)?;
    assert_error_rule(&dup_report, "SR-SPEC-FORMAT", "audit V5 duplicate IDs")
}

#[test]
fn audit_v6_invalid_base_ref_fails_closed() -> TestResult {
    let tmp = setup_git_repo()?;
    for bad_arg in ["--base=nonexistent-ref-xyz", "--base=--evil-flag"] {
        let (code, report) = run_strict_json(tmp.path(), &["verify", bad_arg])?;
        assert_exit_code(code, 1, &format!("audit V6 bad arg {bad_arg}"), &report)?;
        assert_error_rule(&report, "SR-T-PROTECTED", "audit V6 invalid --base")?;
    }
    Ok(())
}

#[test]
fn audit_v7_mutants_toml_exclude_globs_empty_and_unreviewed_caught() -> TestResult {
    let tmp = setup_git_repo()?;
    let dir = tmp.path();
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(left: u32, right: u32) -> Option<u32> {\n    left.checked_add(right)\n}\n\npub fn unreviewed_mut(val: u32) -> bool {\n    val > 5\n}\n\n#[cfg(test)]\nmod tests;\n",
    )?;
    write_file(
        dir,
        ".cargo/mutants.toml",
        "exclude_globs = [\"crates/**\"]\nexclude_re = [\"\", \"true\"]\n",
    )?;
    git(dir, &["add", "crates/app-core/src/lib.rs", ".cargo/mutants.toml"])?;
    git(dir, &["commit", "-m", "add untested fn and bad mutants.toml"])?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD~1"])?;
    assert_exit_code(code, 1, "audit V7 mutants.toml bypasses", &report)?;
    assert_error_rule(&report, "SR-M-SURVIVOR", "audit V7")
}

fn setup_minimal_workspace(lib_src: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    write_base_workspace_files(tmp.path())?;
    write_file(tmp.path(), "crates/app-core/src/lib.rs", lib_src)?;
    Ok(tmp)
}

fn setup_git_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_base_workspace_files(dir)?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "pub fn add_opt(left: u32, right: u32) -> Option<u32> {\n    left.checked_add(right)\n}\n\n#[cfg(test)]\nmod tests;\n",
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

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Audit Tester"])?;
    git(dir, &["config", "user.email", "audit@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "clean baseline"])?;
    Ok(tmp)
}

fn write_base_workspace_files(dir: &Path) -> TestResult {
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
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
    )
}

fn assert_exit_code(actual: Option<i32>, expected: i32, ctx: &str, report: &Value) -> TestResult {
    if actual != Some(expected) {
        return Err(format!(
            "{ctx}: expected exit {expected}, got {actual:?}\n{}",
            serde_json::to_string_pretty(report)?
        )
        .into());
    }
    Ok(())
}

fn assert_error_rule(report: &Value, rule: &str, ctx: &str) -> TestResult {
    assert_error_count_at_least(report, rule, 1, ctx)
}

fn assert_error_count_at_least(
    report: &Value,
    rule: &str,
    min_count: usize,
    ctx: &str,
) -> TestResult {
    let count = report
        .get("findings")
        .and_then(Value::as_array)
        .map_or(0, |arr| {
            arr.iter()
                .filter(|finding| {
                    finding.get("rule").and_then(Value::as_str) == Some(rule)
                        && finding.get("severity").and_then(Value::as_str) == Some("error")
                })
                .count()
        });
    if count < min_count {
        return Err(format!(
            "{ctx}: expected >= {min_count} `{rule}` error(s), found {count}\n{}",
            serde_json::to_string_pretty(report)?
        )
        .into());
    }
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
