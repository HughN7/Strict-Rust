use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::cli::{ContainerEngine, Role};
use strict_check::config::sha256_file_normalized;
use strict_check::container::build_container_invocation;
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
builder_never = ["crates/*/src/**/tests.rs", "crates/*/src/**/tests/**", "crates/shim-*/**"]
protected = [
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/**", "crates/*/benches/**",
  "crates/*/examples/**", "crates/*/build.rs", "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock",
  "clippy.toml", ".clippy.toml", "**/clippy.toml", "**/.clippy.toml", "deny.toml", "rust-toolchain.toml",
  "strict-rust.*", "spec/**", "review/**", "proptest-regressions/**", ".cargo/**", "**/.cargo/**",
  ".config/**", ".github/**", ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md",
]

[catalog]
runtime = []
dev = ["proptest"]
proc_macro = []

[agents]
enabled = ["claude"]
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
    let tmp = setup_locked_repo()?;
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
    let tmp = setup_locked_repo()?;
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
fn audit_v1_non_test_lock_tampering_reusing_old_review_caught() -> TestResult {
    let tmp = setup_locked_repo()?;
    let dir = tmp.path();
    let old_cargo_hash = sha256_file_normalized(&dir.join("Cargo.toml"))?;
    let mut updated_cargo = fs::read_to_string(dir.join("Cargo.toml"))?;
    updated_cargo.push_str("# tampered non-test protected file\n");
    write_file(dir, "Cargo.toml", &updated_cargo)?;
    let new_cargo_hash = sha256_file_normalized(&dir.join("Cargo.toml"))?;

    let lock_text = fs::read_to_string(dir.join("strict-rust.lock"))?;
    let updated_lock = lock_text.replace(&old_cargo_hash, &new_cargo_hash);
    write_file(dir, "strict-rust.lock", &updated_lock)?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(code, 1, "audit V1 non-test lock tamper", &report)?;
    assert_error_rule(&report, "SR-T-LOCK-CHANGED", "audit V1")
}

#[test]
fn audit_v3_omitted_protected_file_in_lock_caught() -> TestResult {
    let tmp = setup_locked_repo()?;
    let dir = tmp.path();
    let lock_text = fs::read_to_string(dir.join("strict-rust.lock"))?;
    let pruned: Vec<&str> = lock_text
        .lines()
        .filter(|line| !line.starts_with("\"clippy.toml\" ="))
        .collect();
    write_file(dir, "strict-rust.lock", &format!("{}\n", pruned.join("\n")))?;
    git(dir, &["add", "strict-rust.lock"])?;
    git(dir, &["commit", "-m", "omit clippy.toml from lock"])?;

    let (code, report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(code, 1, "audit V3 omitted protected file", &report)?;
    assert_error_rule(&report, "SR-T-NEW-PROTECTED", "audit V3")
}

#[test]
fn audit_v2_r12_inline_stub_with_tests_rs_on_disk_caught() -> TestResult {
    let tmp = setup_locked_repo()?;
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
fn audit_v4_tests_mod_rs_hook_and_verify_protected() -> TestResult {
    let tmp = setup_locked_repo()?;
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
    write_review_with_sub_tests(dir)?;
    let (lock_code, lock_report) = run_strict_json(dir, &["lock"])?;
    assert_exit_code(lock_code, 0, "audit V4 lock with tests/mod.rs", &lock_report)?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "lock sub/tests/mod.rs"])?;

    let builder_payload = serde_json::to_vec(&json!({
        "tool_name": "Edit",
        "tool_input": { "file_path": "crates/app-core/src/sub/tests/mod.rs" }
    }))?;
    let builder_hook = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", "builder", "--tool", "claude"])
        .write_stdin(builder_payload.as_slice())
        .output()?;
    if builder_hook.status.code() != Some(2) {
        return Err(format!("builder hook must deny tests/mod.rs, got {:?}", builder_hook.status.code()).into());
    }
    let verifier_hook = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["hook", "--role", "verifier", "--tool", "claude"])
        .write_stdin(builder_payload)
        .output()?;
    if verifier_hook.status.code() != Some(0) {
        return Err(format!("verifier hook must allow tests/mod.rs, got {:?}", verifier_hook.status.code()).into());
    }

    write_file(
        dir,
        "crates/app-core/src/sub/tests/mod.rs",
        "#[test]\nfn sr_001_sub_mod() {}\n",
    )?;
    let (ver_code, ver_report) = run_strict_json(dir, &["verify", "--base", "HEAD"])?;
    assert_exit_code(ver_code, 1, "audit V4 modified tests/mod.rs", &ver_report)?;
    assert_error_rule(&ver_report, "SR-T-HASH", "audit V4")
}

#[test]
fn audit_v5_scenario_substring_collision_and_duplicate_ids_rejected() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_base_workspace_files(dir)?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n")?;
    write_file(dir, "crates/app-core/src/tests.rs", "#[test]\nfn sr_0010_add() {}\n")?;
    write_file(dir, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_0010_beh() {}\n")?;
    write_review_for_tests(dir, &["app_core::tests::sr_0010_add", "behaviour::sr_0010_beh"])?;

    let (coll_code, coll_report) = run_strict_json(dir, &["lock"])?;
    assert_exit_code(coll_code, 1, "audit V5 sr_0010 vs SR-001", &coll_report)?;
    assert_error_rule(&coll_report, "SR-T-SCENARIOS", "audit V5 substring collision")?;

    write_file(
        dir,
        "spec/behaviour.md",
        "## SR-001: First\nGiven a\n## SR-001: Duplicate\nGiven b\n",
    )?;
    let (dup_code, dup_report) = run_strict_json(dir, &["lock"])?;
    assert_exit_code(dup_code, 1, "audit V5 duplicate scenario IDs", &dup_report)?;
    assert_error_rule(&dup_report, "SR-T-SCENARIOS", "audit V5 duplicate IDs")
}

#[test]
fn audit_v6_invalid_base_ref_fails_closed() -> TestResult {
    let tmp = setup_locked_repo()?;
    for bad_arg in ["--base=nonexistent-ref-xyz", "--base=--evil-flag"] {
        let (code, report) = run_strict_json(tmp.path(), &["verify", bad_arg])?;
        assert_exit_code(code, 1, &format!("audit V6 bad arg {bad_arg}"), &report)?;
        assert_error_rule(&report, "SR-T-NEW-PROTECTED", "audit V6 invalid --base")?;
    }
    Ok(())
}

#[test]
fn audit_v7_mutants_toml_exclude_globs_empty_and_unreviewed_caught() -> TestResult {
    let tmp = setup_locked_repo()?;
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

#[test]
fn audit_h1_h4_hooks_init_and_container_mounts() -> TestResult {
    let tpl = repo_root()?.join("template");
    verify_windows_and_nested_claude_hook_denies(&tpl)?;
    verify_antigravity_and_codex_hook_fixes(&tpl)?;
    verify_init_agents_claude_and_container_mounts()
}

fn verify_windows_and_nested_claude_hook_denies(tpl: &Path) -> TestResult {
    for bad_path in [
        "crates/app-core/src/tests.rs.",
        "crates/app-core/src/tests.rs ",
        "crates/app-core/src/tests.rs:stream",
        "C:foo.rs",
        "crates/app-core/src/.clippy.toml",
    ] {
        let payload = serde_json::to_vec(&json!({
            "tool_name": "Edit",
            "tool_input": { "file_path": bad_path }
        }))?;
        let out = Command::cargo_bin("strict-check")?
            .current_dir(tpl)
            .args(["hook", "--role", "builder", "--tool", "claude"])
            .write_stdin(payload)
            .output()?;
        if out.status.code() != Some(2) {
            return Err(format!("expected Claude hook exit 2 for `{bad_path}`, got {:?}", out.status.code()).into());
        }
    }
    Ok(())
}

fn verify_antigravity_and_codex_hook_fixes(tpl: &Path) -> TestResult {
    let agy_payloads = [
        json!({"toolCall":{"id":"a1","name":"replace_file_content","args":{"TargetFile":"crates/app-core/tests/behaviour.rs"}}}),
        json!({"toolCall":{"id":"a2","name":"run_command","args":{"CommandLine":"ls .cargo && touch crates/app-core/build.rs"}}}),
    ];
    for payload in agy_payloads {
        let out = Command::cargo_bin("strict-check")?
            .current_dir(tpl)
            .args(["hook", "--role", "builder", "--tool", "antigravity"])
            .write_stdin(serde_json::to_vec(&payload)?)
            .output()?;
        let val: Value = serde_json::from_slice(&out.stdout)?;
        if out.status.code() != Some(0) || val.get("decision").and_then(Value::as_str) != Some("deny") {
            return Err(format!("expected antigravity deny for {payload}, got {val}").into());
        }
    }

    let codex_cases = [
        ("builder", "cat .cargo/config.toml"),
        ("builder", "touch crates/app-core/build.rs"),
        ("verifier", "echo '// x' > crates/app-core/src/lib.rs"),
    ];
    for (role, cmd) in codex_cases {
        let payload = serde_json::to_vec(&json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        }))?;
        let out = Command::cargo_bin("strict-check")?
            .current_dir(tpl)
            .args(["hook", "--role", role, "--tool", "codex"])
            .write_stdin(payload)
            .output()?;
        let val: Value = serde_json::from_slice(&out.stdout)?;
        if out.status.code() != Some(2) || val.get("permissionDecision").and_then(Value::as_str) != Some("deny") {
            return Err(format!("expected codex ({role}) deny for `{cmd}`, got {val}").into());
        }
    }
    Ok(())
}

fn verify_init_agents_claude_and_container_mounts() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let (init_code, init_report) = run_strict_json(dir, &["init", "--agents", "claude"])?;
    assert_exit_code(init_code, 0, "init --agents claude", &init_report)?;
    let cfg_text = fs::read_to_string(dir.join("strict-rust.toml"))?;
    if !cfg_text.contains("enabled = [\"claude\"]") {
        return Err(format!("expected enabled = [\"claude\"] only, got:\n{cfg_text}").into());
    }

    let cmd = vec![String::from("echo"), String::from("ok")];
    let inv = build_container_invocation(dir, Role::Builder, ContainerEngine::Bwrap, &cmd)?;
    let crates_ro = inv
        .mounts
        .iter()
        .position(|mount| mount.host_rel == "crates" && mount.read_only);
    let core_ro = inv
        .mounts
        .iter()
        .position(|mount| mount.host_rel == "crates/app-core" && mount.read_only);
    let src_rw = inv
        .mounts
        .iter()
        .position(|mount| mount.host_rel == "crates/app-core/src" && !mount.read_only);
    if crates_ro.is_none() || crates_ro >= core_ro || core_ro >= src_rw {
        return Err(format!("invalid container mount order: {:?}", inv.mounts).into());
    }
    if !inv.args.windows(2).any(|pair| pair == ["--tmpfs", "/tmp"]) {
        return Err("bwrap invocation must include --tmpfs /tmp".into());
    }
    Ok(())
}

fn setup_minimal_workspace(lib_src: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    write_base_workspace_files(tmp.path())?;
    write_file(tmp.path(), "crates/app-core/src/lib.rs", lib_src)?;
    Ok(tmp)
}

fn setup_locked_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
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
    write_review_for_tests(dir, &["app_core::tests::sr_001_add_overflow", "behaviour::sr_001_behaviour_overflow"])?;

    git(dir, &["init"])?;
    git(dir, &["config", "user.name", "Audit Tester"])?;
    git(dir, &["config", "user.email", "audit@example.invalid"])?;
    git(dir, &["config", "core.autocrlf", "false"])?;
    let (lock_code, lock_report) = run_strict_json(dir, &["lock"])?;
    assert_exit_code(lock_code, 0, "setup_locked_repo lock", &lock_report)?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "locked baseline"])?;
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

fn write_review_for_tests(dir: &Path, tests: &[&str]) -> TestResult {
    let unit_hash = sha256_file_normalized(&dir.join("crates/app-core/src/tests.rs"))?;
    let beh_hash = sha256_file_normalized(&dir.join("crates/app-core/tests/behaviour.rs"))?;
    let review = json!({
        "schema": 1,
        "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-verifier", "fresh_session": true },
        "files": {
            "crates/app-core/src/tests.rs": unit_hash,
            "crates/app-core/tests/behaviour.rs": beh_hash
        },
        "scenarios": [{ "id": "SR-001", "tests": tests, "ok": true }],
        "problems": [],
        "equivalent_mutants": []
    });
    write_file(dir, "review/2026-12-25-001.json", &serde_json::to_string_pretty(&review)?)
}

fn write_review_with_sub_tests(dir: &Path) -> TestResult {
    let unit_hash = sha256_file_normalized(&dir.join("crates/app-core/src/tests.rs"))?;
    let sub_hash = sha256_file_normalized(&dir.join("crates/app-core/src/sub/tests/mod.rs"))?;
    let beh_hash = sha256_file_normalized(&dir.join("crates/app-core/tests/behaviour.rs"))?;
    let review = json!({
        "schema": 1,
        "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-verifier", "fresh_session": true },
        "files": {
            "crates/app-core/src/tests.rs": unit_hash,
            "crates/app-core/src/sub/tests/mod.rs": sub_hash,
            "crates/app-core/tests/behaviour.rs": beh_hash
        },
        "scenarios": [{
            "id": "SR-001",
            "tests": [
                "app_core::tests::sr_001_add_overflow",
                "app_core::sub::tests::sr_001_sub_mod",
                "behaviour::sr_001_behaviour_overflow"
            ],
            "ok": true
        }],
        "problems": [],
        "equivalent_mutants": []
    });
    write_file(dir, "review/2026-12-25-002.json", &serde_json::to_string_pretty(&review)?)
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

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("could not locate workspace root")?;
    Ok(root.to_path_buf())
}
