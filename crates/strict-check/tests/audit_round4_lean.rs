use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::Value;
use strict_check::config::discover_workspace_members;
use strict_check::env_scrub::scrub_current_env;
use strict_check::hardened::run_hardened_gates;
use strict_check::policy::check_policy;
use strict_check::proof::{anti_cheat, pure_core};
use strict_check::scanner::scan_workspace;
use strict_check::spec_lint::{lint_spec_content, lint_spec_file};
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
fn target_module_and_target_member_are_not_pruned() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_std_ws(dir, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub mod target;\n")?;
    write_file(
        dir,
        "crates/app-core/src/target/mod.rs",
        "#[expect(clippy::unwrap_used, reason = \"bypass\")]\npub fn f() -> u32 { 1 }\n",
    )?;
    write_file(
        dir,
        "crates/target/Cargo.toml",
        "[package]\nname = \"target-pkg\"\nversion = \"0.1.0\"\nedition.workspace = true\n[lints]\nworkspace = true\n",
    )?;
    write_file(dir, "crates/target/src/lib.rs", "pub fn g() -> u32 { 2 }\n")?;

    check_eq(discover_workspace_members(dir)?.len(), 2, "member count incl crates/target")?;
    let findings = scan_workspace(dir, &[], "2026-12-25");
    require_rule(&findings, "SR-S-EXPECT")?;
    Ok(())
}

#[test]
fn legacy_rust_toolchain_and_nextest_wrapper_scripts_blocked() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_std_ws(dir, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    write_file(dir, "rust-toolchain", "nightly\n")?;
    write_file(
        dir,
        ".config/nextest.toml",
        "experimental = [\"wrapper-scripts\"]\n[scripts.wrapper.fake]\ncommand = \"true\"\n[profile.default]\nrun-wrapper = \"fake\"\n",
    )?;
    let findings = check_policy(dir);
    require_rule(&findings, "SR-P-TOOLCHAIN")?;
    require_rule(&findings, "SR-P-CARGO-CONFIG")?;

    let outer = TempDir::new()?;
    write_file(
        outer.path(),
        ".cargo/config.toml",
        "[env]\nPATH = \"/tmp/fake\"\nLD_PRELOAD = \"/tmp/hook.so\"\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTDOCFLAGS = \"-A all\"\nNEXTEST_PROFILE = \"skip\"\n[target.x86_64-unknown-linux-gnu]\nrustdocflags = [\"--cap-lints=allow\"]\n",
    )?;
    let ws = outer.path().join("ws");
    write_std_ws(&ws, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    let ext_findings = check_policy(&ws);
    let ext_count = ext_findings
        .iter()
        .filter(|item| item.rule == "SR-P-CARGO-CONFIG")
        .count();
    if ext_count < 5 {
        return Err(format!("expected >= 5 external SR-P-CARGO-CONFIG findings, got {ext_count}: {ext_findings:?}").into());
    }
    Ok(())
}

#[test]
fn scanner_macro_metavar_dot_semi_doc_repeat_and_mutants_aliases_caught() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_std_ws(dir, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        concat!(
            "macro_rules! m { (. $a:meta ; $i:item) => { #[$a] $i }; }\n",
            "m!(. expect(clippy::unwrap_used, reason = \"x\"); pub fn a() {} );\n",
            "macro_rules! p { (; $a:meta ; $i:item) => { #[$a] $i }; }\n",
            "p!(; path = \"evil.rs\"; mod evil;);\n",
            "macro_rules! d { ($s:literal) => { #[doc = $s] pub fn b() {} }; }\n",
            "macro_rules! call { ($($p:ident)::+, $f:literal) => { $($p)::+!($f); }; }\n",
            "macro_rules! inc_alias { () => { use core::include as inc; inc!(\"x.inc\"); }; }\n",
            "macro_rules! inner_dyn { ($m:meta) => { #![$m] }; }\n",
            "extern crate mutants as mt;\n",
            "use mutants::{self as m2};\n",
            "use mutants::*;\n",
            "mod r { pub use mutants; }\n",
            "use r::mutants::skip as s;\n",
            "use core::prelude::v1::test as my_test;\n",
            "#[cfg(not(not(test)))]\npub fn c() {}\n",
            "#[cfg_attr(all(), cfg(test))]\npub fn d() {}\n",
            "#[cfg_attr(not(test), cfg(any()))]\npub fn e() {}\n",
            "#[doc = \"Summary\\r```rust\\runsafe {}\\r```\"]\npub fn f() {}\n",
        ),
    )?;
    let findings = scan_workspace(dir, &[], "2026-12-25");
    for rule in [
        "SR-S-EXPECT",
        "SR-S-PARSE",
        "SR-S-DOCTEST",
        "SR-S-MUTANTS-SKIP",
        "SR-T-NAMES",
    ] {
        require_rule(&findings, rule)?;
    }
    Ok(())
}

#[test]
fn outer_expect_on_external_mod_and_crates_tests_member_name() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_std_ws(dir, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    let waiver = strict_check::config::Waiver {
        id: String::from("SR-W-001"),
        lint: String::from("clippy::indexing_slicing"),
        file: String::from("crates/app-core/src/lib.rs"),
        reason: String::from("test waiver"),
        expires: String::from("2099-01-01"),
    };
    write_file(
        dir,
        "crates/app-core/src/lib.rs",
        "#[expect(clippy::indexing_slicing, reason = \"SR-W-001\")]\nmod child;\n",
    )?;
    write_file(dir, "crates/app-core/src/child.rs", "pub fn ok() -> u32 { 1 }\n")?;
    let findings = scan_workspace(dir, &[waiver], "2026-12-25");
    require_rule(&findings, "SR-S-EXPECT")?;

    let tmp2 = TempDir::new()?;
    let dir2 = tmp2.path();
    write_std_ws(dir2, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    write_file(
        dir2,
        "crates/tests/Cargo.toml",
        "[package]\nname = \"tests-pkg\"\nversion = \"0.1.0\"\nedition.workspace = true\n[lints]\nworkspace = true\n",
    )?;
    write_file(
        dir2,
        "crates/tests/src/lib.rs",
        "#[cfg(test)]\nmod inline { #[test] fn sr_001() {} }\n",
    )?;
    let findings2 = scan_workspace(dir2, &[], "2026-12-25");
    require_rule(&findings2, "SR-T-NAMES")
}

#[test]
fn deleted_member_ignored_dir_and_subdir_mutants_diff_relative() -> TestResult {
    let repo = TempDir::new()?;
    let sub = repo.path().join("services/app");
    let root_toml = ROOT_CARGO_TOML.replace("members = [\"crates/*\"]", "members = [\"crates/*\", \"pkgs/*\"]");
    write_std_ws(&sub, &root_toml, STRICT_RUST_TOML)?;
    write_file(&sub, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\n#[cfg(test)]\nmod tests;\n")?;
    write_file(&sub, "crates/app-core/src/tests.rs", "#[test]\nfn sr_001_u() { assert_eq!(crate::add_opt(u32::MAX, 1), None); }\n")?;
    write_file(&sub, "crates/app-core/tests/behaviour.rs", "#[test]\nfn sr_001_b() { assert_eq!(app_core::add_opt(u32::MAX, 1), None); }\n")?;
    write_file(&sub, "pkgs/billing/Cargo.toml", "[package]\nname = \"billing\"\nversion = \"0.1.0\"\nedition.workspace = true\n[lints]\nworkspace = true\n")?;
    write_file(&sub, "pkgs/billing/src/lib.rs", "pub fn bill() -> u32 { 1 }\n")?;
    write_file(&sub, "pkgs/billing/tests/bill.rs", "#[test]\nfn sr_001_bill() {}\n")?;
    write_file(&sub, "pkgs/keep/Cargo.toml", "[package]\nname = \"keep\"\nversion = \"0.1.0\"\nedition.workspace = true\n[lints]\nworkspace = true\n")?;
    write_file(&sub, "pkgs/keep/src/lib.rs", "pub fn keep() -> u32 { 1 }\n")?;
    write_file(&sub, ".gitignore", "secret_dir/\n")?;
    run_ok(&sub, "cargo", &["generate-lockfile", "--offline"])?;
    run_ok(repo.path(), "git", &["init"])?;
    run_ok(repo.path(), "git", &["config", "user.name", "Audit"])?;
    run_ok(repo.path(), "git", &["config", "user.email", "audit@example.invalid"])?;
    run_ok(repo.path(), "git", &["config", "core.autocrlf", "false"])?;
    run_ok(repo.path(), "git", &["add", "."])?;
    run_ok(repo.path(), "git", &["commit", "-m", "base"])?;

    fs::remove_dir_all(sub.join("pkgs/billing"))?;
    write_file(&sub, "secret_dir/clippy.toml", "disallowed-methods = []\n")?;
    write_file(&sub, "crates/app-core/src/lib.rs", "pub fn add_opt(a: u32, b: u32) -> Option<u32> { a.checked_add(b) }\npub fn inc(x: u32) -> u32 { x.saturating_add(1) }\n#[cfg(test)]\nmod tests;\n")?;

    let (code, report) = run_strict(&sub, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "deleted member and ignored dir verify exit")?;
    let diff_path = sub.join("target/strict-rust/sr.diff");
    let diff = fs::read_to_string(&diff_path)
        .map_err(|err| format!("missing sr.diff ({err}); report:\n{report}"))?;
    if !diff.contains("+++ b/crates/app-core/src/lib.rs") {
        return Err(format!("expected workspace-relative diff path, got:\n{diff}").into());
    }
    require_json_error_file(&report, "SR-T-PROTECTED", "pkgs/billing/tests/bill.rs")?;
    require_json_error_file(&report, "SR-T-PROTECTED", "secret_dir/clippy.toml")
}

#[test]
fn main_rs_cannot_detach_lib_tests_and_test_file_inner_cfg_caught() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_std_ws(dir, ROOT_CARGO_TOML, STRICT_RUST_TOML)?;
    write_file(dir, "crates/app-core/src/lib.rs", "pub fn real() -> u32 { 0 }\n")?;
    write_file(dir, "crates/app-core/src/main.rs", "fn main() {}\n#[cfg(test)]\nmod tests;\n")?;
    write_file(
        dir,
        "crates/app-core/src/tests.rs",
        "#![cfg(not(test))]\n#[test]\nfn sr_001() {}\n",
    )?;
    run_ok(dir, "cargo", &["generate-lockfile", "--offline"])?;
    run_ok(dir, "git", &["init"])?;
    run_ok(dir, "git", &["config", "user.name", "Audit"])?;
    run_ok(dir, "git", &["config", "user.email", "audit@example.invalid"])?;
    run_ok(dir, "git", &["config", "core.autocrlf", "false"])?;
    run_ok(dir, "git", &["add", "."])?;
    run_ok(dir, "git", &["commit", "-m", "base"])?;
    let (code, report) = run_strict(dir, &["verify", "--base", "HEAD"])?;
    check_eq(code, Some(1), "main.rs detach verify exit")?;
    let count = report
        .get("findings")
        .and_then(Value::as_array)
        .map_or(0, |arr| {
            arr.iter()
                .filter(|item| item.get("rule").and_then(Value::as_str) == Some("SR-T-NAMES"))
                .count()
        });
    if count < 2 {
        return Err(format!("expected >= 2 SR-T-NAMES findings, got {count}:\n{report}").into());
    }
    Ok(())
}

#[test]
fn spec_html_comment_code_span_and_commonmark_escapes_handled() -> TestResult {
    let fence_in_comment = "## SR-001: Valid\nGiven input\nWhen run\nThen ok\n\n<!--\n```\n-->\n## SR-002: Bad\nIt is fast and TBD.\n<!--\n```\n-->\n";
    let res1 = lint_spec_content(fence_in_comment);
    if !res1.findings.iter().any(|item| item.rule == "SR-SPEC-VAGUE") {
        return Err(format!("expected fence-in-comment vague finding: {:?}", res1.findings).into());
    }
    let code_span_comment = "## SR-001: Valid\nGiven token `<!--`\nAnd it is user\\-friendly and fa<span></span>st\nAnd token `-->`\nWhen run\nThen ok\n";
    let res2 = lint_spec_content(code_span_comment);
    if res2.findings.iter().any(|item| item.rule == "SR-SPEC-FORMAT") {
        return Err(format!("unexpected format error on code-span comment: {:?}", res2.findings).into());
    }
    let vague_count = res2
        .findings
        .iter()
        .filter(|item| item.rule == "SR-SPEC-VAGUE")
        .count();
    if vague_count < 2 {
        return Err(format!("expected escaped & html-split vague terms caught: {:?}", res2.findings).into());
    }
    let tmp = TempDir::new()?;
    write_file(
        tmp.path(),
        "spec/behaviour.md",
        "## SR-001: Ok\nGiven input\nWhen run\nThen returns 0\n",
    )?;
    write_file(tmp.path(), "spec/EXTRA.MD", "Works properly.\n")?;
    let extra_res = lint_spec_file(tmp.path());
    require_rule(&extra_res.findings, "SR-SPEC-VAGUE")
}

#[test]
fn hardened_bolero_raw_ident_dead_closure_and_no_panic_macro_caught() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_file(
        dir,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n[workspace.package]\nedition = \"2024\"\nrust-version = \"1.97\"\nlicense = \"MIT\"\n",
    )?;
    write_file(
        dir,
        "strict-rust.toml",
        "schema = 1\nassurance = \"hardened\"\nmin_publish_age_days = 0\n[hardened]\nrequire_bolero = false\nrequire_no_panic = false\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.8\n[paths]\nprotected = []\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n",
    )?;
    write_file(
        dir,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition.workspace = true\n[dependencies]\nno-panic = \"0.1\"\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        dir,
        "crates/app/src/lib.rs",
        "macro_rules! dbg_cfg { () => { #[cfg(debug_assertions)] {} }; }\nmod hidden { #[no_panic::no_panic] pub fn r#_priv() -> u32 { 1 } }\n#[no_panic::no_panic] pub fn pub_fn() -> u32 { dbg_cfg!(); 1 }\n",
    )?;
    write_file(
        dir,
        "crates/app/tests/bolero_bad.rs",
        "mod r#bolero { pub struct F; impl F { pub fn for_each<T>(self, _: T) {} } }\n#[test] fn sr_001_dead() { let _ = || { bolero::check!().r#with_iterations(0).for_each(|_: &u8| {}); }; }\n",
    )?;
    write_file(
        dir,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"bolero\", \"no-panic\"]\n\n[[package]]\nname = \"no-panic\"\nversion = \"0.1.38\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    let cfg: strict_check::config::StrictRustConfig =
        toml::from_str(&fs::read_to_string(dir.join("strict-rust.toml"))?)?;
    let env = scrub_current_env(None);
    let summary = run_hardened_gates(dir, &cfg, &env, false);
    require_rule(&summary.findings, "SR-H-BOLERO")?;
    require_rule(&summary.findings, "SR-H-NO-PANIC")
}

#[test]
fn critical_pure_core_pub_std_and_anti_cheat_cross_file_kani_caught() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    write_file(
        dir,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n[workspace.package]\nedition = \"2024\"\nrust-version = \"1.97\"\nlicense = \"MIT\"\n",
    )?;
    write_file(
        dir,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
    )?;
    write_file(
        dir,
        "crates/core/src/lib.rs",
        concat!(
            "macro_rules! alias_std { (pub $c:ident) => { extern crate $c as my_s; }; }\n",
            "alias_std!(pub std);\n",
            "macro_rules! skip_in_prover { ($cond:meta, $item:item) => { #[cfg($cond)] $item }; }\n",
            "skip_in_prover!(not(kani), pub fn real_fn() -> u32 { 1 });\n",
            "macro_rules! apply_attr { ($m:meta, $item:item) => { #[$m] $item }; }\n",
            "apply_attr!(verifier::exec_allows_no_decreases_clause, fn spin() {});\n",
            "#[cfg(kani)]\ntrait Helper { fn constrain(x: u32) { kani::assume(x > 10); } }\n",
            "#[cfg(kani)]\nmod proofs;\n",
        ),
    )?;
    write_file(
        dir,
        "crates/core/src/proofs.rs",
        concat!(
            "use super::Helper;\n",
            "struct S;\n",
            "impl Helper for S {}\n",
            "mod kani { pub use ::kani::*; pub fn any<T: Default>() -> T { T::default() } }\n",
            "macro_rules! inv { ($f:ident, $v:expr) => { $f($v) }; }\n",
            "#[kani::proof]\n",
            "fn prove_split_and_cycle() {\n",
            "    let x: u32 = kani::any();\n",
            "    kani::assume(x > 10);\n",
            "    kani::assume(x < 5);\n",
            "    let a: u32 = kani::any();\n",
            "    let b: u32 = kani::any();\n",
            "    let c: u32 = kani::any();\n",
            "    kani::assume(a < b && b < c && c < a);\n",
            "    S::constrain(3u32);\n",
            "    inv!(constrain, 3u32);\n",
            "}\n",
        ),
    )?;
    write_file(dir, "Cargo.lock", "version = 4\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n")?;

    let proof_cfg: strict_check::config::StrictRustConfig = toml::from_str(
        "schema = 1\nassurance = \"critical\"\nmin_publish_age_days = 0\n[proof]\nbackend = \"none\"\ncore_crates = [\"core\"]\nallow_missing_tool = true\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.8\n[paths]\nprotected = []\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n",
    )?;
    let core_findings = pure_core::check_pure_core(dir, &proof_cfg);
    require_rule(&core_findings, "SR-C-PURE-CORE")?;

    let cheat_findings = anti_cheat::scan_anti_cheat(dir);
    for needle in [
        "not(kani)",
        "exec_allows_no_decreases_clause",
        "mod kani",
        "contradictory",
        "constrain",
    ] {
        let hit = cheat_findings
            .iter()
            .any(|item| item.rule == "SR-C-PROOF-CHEAT" && item.message.contains(needle));
        if !hit {
            return Err(format!("expected cheat containing `{needle}` in:\n{cheat_findings:?}").into());
        }
    }
    Ok(())
}

fn write_std_ws(dir: &Path, root_toml: &str, strict_toml: &str) -> TestResult {
    write_file(dir, "Cargo.toml", root_toml)?;
    write_file(dir, "rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\ncomponents = [\"clippy\", \"rustfmt\"]\n")?;
    write_file(dir, "clippy.toml", "future-size-threshold = 2048\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-panic-in-tests = true\nallow-indexing-slicing-in-tests = true\ndisallowed-methods = []\ndisallowed-types = []\n")?;
    write_file(dir, "strict-rust.toml", strict_toml)?;
    write_file(dir, "spec/behaviour.md", "## SR-001: Overflow returns None\nGiven u32::MAX and 1\nWhen added\nThen None is returned\n")?;
    write_file(dir, "crates/app-core/Cargo.toml", "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")
}

fn require_rule(findings: &[strict_check::output::Finding], rule: &str) -> TestResult {
    if !findings.iter().any(|item| item.rule == rule) {
        return Err(format!("expected rule `{rule}` in findings:\n{findings:?}").into());
    }
    Ok(())
}

fn require_json_error_file(report: &Value, rule: &str, file: &str) -> TestResult {
    let ok = report.get("findings").and_then(Value::as_array).is_some_and(|arr| {
        arr.iter().any(|item| {
            item.get("rule").and_then(Value::as_str) == Some(rule)
                && item.get("severity").and_then(Value::as_str) == Some("error")
                && item.get("file").and_then(Value::as_str) == Some(file)
        })
    });
    if !ok {
        return Err(format!("expected error `{rule}` on `{file}` in:\n{report}").into());
    }
    Ok(())
}

fn run_strict(dir: &Path, args: &[&str]) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
    let output = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(args)
        .args(["--format", "json"])
        .output()?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    Ok((output.status.code(), report))
}

fn write_file(root: &Path, rel: &str, content: &str) -> TestResult {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn run_ok(dir: &Path, program: &str, args: &[&str]) -> TestResult {
    let out = StdCommand::new(program).current_dir(dir).args(args).output()?;
    if !out.status.success() {
        return Err(format!("{program} {args:?} failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(())
}

fn check_eq<T: PartialEq + std::fmt::Debug>(actual: T, expected: T, label: &str) -> TestResult {
    if actual != expected {
        return Err(format!("{label}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}
