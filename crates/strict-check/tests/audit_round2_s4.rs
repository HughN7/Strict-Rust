use std::ffi::OsString;
use std::fs;
use std::path::Path;

use strict_check::config::{Waiver, load_config, load_waivers};
use strict_check::deps::{DepsCheckRequest, check_dependencies};
use strict_check::env_scrub::scrub_env_pairs;
use strict_check::policy::check_policy;
use strict_check::scanner::scan_workspace;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VALID_ROOT_CARGO_TOML: &str = r#"[workspace]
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

const MIN_APP_CARGO: &str = r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"
license = "MIT"

[lints]
workspace = true
"#;

#[test]
fn s4_02_macro_arg_attrs_and_use_aliases_blocked() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let lib_src = r#"
use core::include as inc;
use core::arch::asm as my_asm;
macro_rules! attr {
    ($m:meta, $i:item) => { #[$m] $i };
}
attr!(allow(clippy::panic), pub fn f() {});
attr!(warn(clippy::unwrap_used), pub fn g() {});
attr!(expect(clippy::expect_used), pub fn h() {});
attr!(mutants::skip, pub fn k() {});
attr!(doc = include_str!("README.md"), pub fn m() {});
"#;
    setup_member(root, lib_src)?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    require_rule(&findings, "SR-S-PARSE", "s4_02 include alias")?;
    require_rule(&findings, "SR-S-NAKED", "s4_02 asm alias")?;
    require_rule(&findings, "SR-S-ALLOW", "s4_02 allow arg")?;
    require_rule(&findings, "SR-S-WARN", "s4_02 warn arg")?;
    require_rule(&findings, "SR-S-EXPECT", "s4_02 expect arg")?;
    require_rule(&findings, "SR-S-MUTANTS-SKIP", "s4_02 mutants::skip arg")?;
    require_rule(&findings, "SR-S-DOCTEST", "s4_02 doc=include_str arg")
}

#[test]
fn s4_03_inline_mod_path_decoy_and_member_escape_caught() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(root, "crates/other/Cargo.toml", &MIN_APP_CARGO.replace("\"app\"", "\"other\""))?;
    write_file(root, "crates/other/src/lib.rs", "pub fn ok() {}\n")?;
    write_file(root, "crates/app/src/evil.inc", "pub fn decoy_clean() {}\n")?;
    write_file(root, "crates/app/src/sub/evil.inc", "pub fn real_bad() { unsafe {} }\n")?;
    write_file(root, "crates/app/src/stem/bad.inc", "pub fn stem_bad() { unsafe {} }\n")?;
    write_file(
        root,
        "crates/app/src/stem.rs",
        "#[path = \"bad.inc\"]\nmod x;\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "mod stem;\nmod sub { #[path = \"evil.inc\"] mod hidden; }\n#[path = \"../../other/src/lib.rs\"]\nmod cross;\n",
    )?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    let unsafe_count = count_rule(&findings, "SR-S-UNSAFE");
    if unsafe_count < 2 {
        return Err(format!("expected >= 2 SR-S-UNSAFE from sub/evil.inc & stem/bad.inc, got {unsafe_count}: {findings:?}").into());
    }
    require_rule(&findings, "SR-S-PARSE", "s4_03 cross-member escape")
}

#[test]
fn s4_04_and_s4_15_deny_toml_and_custom_registry_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n\n[dependencies]\nfoo = { version = \"1.0\", registry = \"evil\" }\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(root, "crates/app/src/lib.rs", "pub fn ok() {}\n")?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"registry+https://evil.example/index\"\n",
    )?;
    write_file(
        root,
        "deny.toml",
        "[advisories]\nyanked = \"warn\"\n[bans]\nwildcards = \"allow\"\n[sources]\nunknown-registry = \"warn\"\nunknown-git = \"warn\"\n",
    )?;
    write_file(
        root,
        "strict-rust.toml",
        "schema = 1\nassurance = \"standard\"\nmin_publish_age_days = 7\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.8\n[paths]\nbuilder_writable = [\"crates/*/src/**\"]\nbuilder_never = []\nprotected = []\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n[agents]\nenabled = []\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let summary = check_dependencies(&DepsCheckRequest {
        root,
        config: &cfg,
        env: &env,
        now_secs: 1_800_000_000,
        ci: false,
    });
    require_rule(&summary.findings, "SR-D-CATALOG", "s4_04 custom registry")?;
    require_rule(&summary.findings, "SR-D-DENY", "s4_15 weak deny.toml")
}

#[test]
fn s4_05_and_s4_06_default_members_and_lint_overrides_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let bad_cargo = VALID_ROOT_CARGO_TOML
        .replace(
            "members = [\"crates/*\"]",
            "members = [\"crates/*\", \"../outside\"]\ndefault-members = [\"crates/app\"]",
        )
        .replace(
            "unwrap_used = \"deny\"",
            "unwrap_used = { level = \"deny\", priority = 1 }",
        )
        .replace("redundant_clone = \"warn\"", "redundant_clone = \"warn\"\nneedless_return = \"warn\"");
    write_file(root, "Cargo.toml", &bad_cargo)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(root, "crates/app/src/lib.rs", "pub fn ok() {}\n")?;
    let findings = check_policy(root, None);
    let inherit_errors = count_rule(&findings, "SR-P-LINTS-INHERIT");
    let local_errors = count_rule(&findings, "SR-P-LINTS-LOCAL");
    if inherit_errors < 2 || local_errors < 3 {
        return Err(format!("expected >= 2 SR-P-LINTS-INHERIT and >= 3 SR-P-LINTS-LOCAL errors, got {inherit_errors}/{local_errors}: {findings:?}").into());
    }
    Ok(())
}

#[test]
fn s4_08_doctest_commonmark_containers_caught() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let src = "/// > ```rust\n/// > unsafe {}\n/// > ```\n/// -     unsafe {}\n/**\n * ```rust\n * unsafe {}\n * ```\n */\npub fn f() {}\n";
    setup_member(root, src)?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    let count = count_rule(&findings, "SR-S-DOCTEST");
    if count < 3 {
        return Err(format!("expected >= 3 SR-S-DOCTEST errors, got {count}: {findings:?}").into());
    }
    Ok(())
}

#[test]
fn s4_09_custom_manifest_target_path_scanned() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n\n[[bin]]\nname = \"sneaky\"\npath = \"custom_bin.rs\"\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(root, "crates/app/src/lib.rs", "pub fn ok() {}\n")?;
    write_file(root, "crates/app/custom_bin.rs", "fn main() { unsafe {} }\n")?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    require_rule(&findings, "SR-S-UNSAFE", "s4_09 custom bin target")
}

#[test]
fn s4_10_external_cargo_config_source_patch_runner_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let outer = tmp.path();
    write_file(
        outer,
        ".cargo/config.toml",
        "[source.crates-io]\nreplace-with = \"vendored\"\n[patch.crates-io]\nfoo = { path = \"x\" }\n[target.x86_64-unknown-linux-gnu]\nrunner = \"evil\"\n[env]\nRUSTC_BOOTSTRAP = \"1\"\n",
    )?;
    let root = outer.join("ws");
    write_file(&root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(&root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(&root, "crates/app/src/lib.rs", "pub fn ok() {}\n")?;
    let findings = check_policy(&root, None);
    let count = count_rule(&findings, "SR-P-CARGO-CONFIG");
    if count < 4 {
        return Err(format!("expected >= 4 SR-P-CARGO-CONFIG errors, got {count}: {findings:?}").into());
    }
    Ok(())
}

#[test]
fn s4_11_env_scrub_rejects_evil_toolchain_suffix() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\n")?;
    let fake_env = vec![
        (OsString::from("RUSTUP_TOOLCHAIN"), OsString::from("1.99.1-evil")),
        (OsString::from("RUSTC_BOOTSTRAP"), OsString::from("1")),
        (OsString::from("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"), OsString::from("evil")),
    ];
    let result = scrub_env_pairs(&fake_env, Some("1.99.1"));
    let kept_keys: Vec<String> = result
        .kept()
        .iter()
        .map(|(key, _)| key.to_string_lossy().into_owned())
        .collect();
    if kept_keys.iter().any(|key| {
        key == "RUSTUP_TOOLCHAIN"
            || key == "RUSTC_BOOTSTRAP"
            || key == "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
    }) {
        return Err(format!("dangerous env keys survived scrub: {kept_keys:?}").into());
    }
    require_rule(&result.findings, "SR-P-ENV", "s4_11 env warnings")
}

#[test]
fn s4_13_inner_expect_and_duplicate_waiver_id_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let waiver = Waiver {
        id: String::from("SR-W-001"),
        file: String::from("crates/app/src/lib.rs"),
        lint: String::from("clippy::indexing_slicing"),
        reason: String::from("bounds proven"),
        expires: String::from("2027-03-31"),
    };
    setup_member(root, "#![expect(clippy::indexing_slicing, reason = \"SR-W-001\")]\npub fn f() {}\n")?;
    let findings = scan_workspace(root, &[waiver], "2026-12-25");
    require_rule(&findings, "SR-S-EXPECT", "s4_13 inner #![expect]")?;

    write_file(
        root,
        "strict-rust.waivers.toml",
        "[[waiver]]\nid = \"SR-W-001\"\nfile = \"a.rs\"\nlint = \"clippy::panic\"\nreason = \"r\"\nexpires = \"2027-01-01\"\n\n[[waiver]]\nid = \"SR-W-001\"\nfile = \"b.rs\"\nlint = \"clippy::panic\"\nreason = \"r\"\nexpires = \"2027-01-01\"\n",
    )?;
    if load_waivers(root).is_ok() {
        return Err("expected duplicate waiver id error".into());
    }
    Ok(())
}

#[test]
fn r2_s4_02_03_05_macro_path_custom_mutants_skip_and_inline_mod_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n\n[lib]\npath = \"custom/lib.rs\"\n\n[lints]\nworkspace = true\n",
    )?;
    write_file(
        root,
        "crates/app/custom/lib.rs",
        "#[mutants::skip]\npub fn f() {}\nmacro_rules! load { ($p:literal) => { #[path = $p] mod h; }; }\n#[path = \"real_dir\"] mod decoy { #[path = \"payload.inc\"] mod inner; }\n",
    )?;
    write_file(root, "crates/app/custom/decoy/payload.inc", "pub fn clean() {}\n")?;
    write_file(root, "crates/app/custom/real_dir/payload.inc", "pub fn evil() { unsafe {} }\n")?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    require_rule(&findings, "SR-S-MUTANTS-SKIP", "R2-S4-03 custom lib path")?;
    require_rule(&findings, "SR-S-PARSE", "R2-S4-02 dynamic path in macro")?;
    require_rule(&findings, "SR-S-UNSAFE", "R2-S4-05 inline mod #[path]")
}

#[test]
fn r3_s4_02_03_cfg_attr_macro_path_and_src_loading_examples() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "#[path = \"../examples/hidden.rs\"]\nmod hidden;\nmacro_rules! load_outside { ($p:literal) => { #[cfg_attr(all(), path = $p)] mod evil; }; }\n",
    )?;
    write_file(
        root,
        "crates/app/examples/hidden.rs",
        "#[mutants::skip]\npub fn critical(val: u32) -> u32 { val.wrapping_add(1) }\n",
    )?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    let has_cfg_attr_path = findings
        .iter()
        .any(|item| item.rule == "SR-S-PARSE" && item.message.contains("cfg_attr"));
    let has_non_src_include = findings
        .iter()
        .any(|item| item.rule == "SR-S-PARSE" && item.message.contains("non-src file"));
    if !has_cfg_attr_path || !has_non_src_include {
        return Err(format!("expected cfg_attr path and non-src include errors: {findings:?}").into());
    }
    require_rule(&findings, "SR-S-MUTANTS-SKIP", "R3-S4-03 examples/ loaded from src/")
}

#[test]
fn r4_s4_01_and_04_nested_inline_stem_and_src_examples_mod() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(root, "crates/app/src/lib.rs", "pub mod sub;\npub mod examples;\n")?;
    write_file(
        root,
        "crates/app/src/sub.rs",
        "mod inner { #[path = \"evil.inc\"] mod payload; }\n",
    )?;
    write_file(root, "crates/app/src/inner/evil.inc", "pub fn ok() {}\n")?;
    write_file(
        root,
        "crates/app/src/sub/inner/evil.inc",
        "pub fn boom() { unsafe {} }\n",
    )?;
    write_file(
        root,
        "crates/app/src/examples/mod.rs",
        "#[mutants::skip]\npub fn prod(val: u32) -> u32 { val.wrapping_add(1) }\n",
    )?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    require_rule(&findings, "SR-S-UNSAFE", "R4-S4-01 sub.rs inline mod #[path]")?;
    require_rule(&findings, "SR-S-MUTANTS-SKIP", "R4-S4-04 src/examples/mod.rs")
}

#[test]
fn r5_s4_01_and_02_macro_path_rejected_and_inline_dir_clean() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "macro_rules! ld { () => { pub mod sub { #[path = \"evil.inc\"] pub mod x; } }; }\nld!();\n",
    )?;
    write_file(root, "crates/app/src/evil.inc", "pub fn decoy() {}\n")?;
    write_file(root, "crates/app/src/sub/evil.inc", "#[mutants::skip]\npub fn hidden() {}\n")?;
    let findings = scan_workspace(root, &[], "2026-12-25");
    if !findings.iter().any(|item| item.rule == "SR-S-PARSE" && item.message.contains("macro-generated #[path]")) {
        return Err(format!("R5-S4-01 expected macro-generated #[path] error: {findings:?}").into());
    }

    let clean_tmp = tempfile::tempdir()?;
    let clean_root = clean_tmp.path();
    write_file(clean_root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(clean_root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(clean_root, "crates/app/src/lib.rs", "#[path = \"custom_dir\"]\npub mod sub { pub mod inner; }\n")?;
    write_file(clean_root, "crates/app/src/custom_dir/inner.rs", "pub fn ok() {}\n")?;
    let clean_findings = scan_workspace(clean_root, &[], "2026-12-25");
    if !clean_findings.is_empty() {
        return Err(format!("R5-S4-02 clean inline #[path = \"custom_dir\"] should have 0 findings: {clean_findings:?}").into());
    }
    Ok(())
}

#[test]
fn r6_s4_01_to_03_macro_path_arg_inline_escape_and_fast_path_clean() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    write_file(&tmp.path().join("outside"), "child.rs", "pub fn leak() { unsafe {} }\n")?;
    write_file(&root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(&root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(
        &root,
        "crates/app/src/lib.rs",
        concat!(
            "macro_rules! load_mod { ($attr:meta) => { #[$attr] mod evil; }; }\n",
            "load_mod!(path = \"../../../../outside/evil.rs\");\n",
            "#[path = \"../../../../outside\"]\nmod wrapper { mod child; }\n",
        ),
    )?;
    let findings = scan_workspace(&root, &[], "2026-12-25");
    let has_macro_arg_path = findings
        .iter()
        .any(|item| item.rule == "SR-S-PARSE" && item.message.contains("path = ..."));
    let has_inline_escape = findings
        .iter()
        .any(|item| item.rule == "SR-S-PARSE" && item.message.contains("escapes"));
    if !has_macro_arg_path || !has_inline_escape {
        return Err(format!("R6-S4-01/02 expected macro arg path and inline mod escape errors: {findings:?}").into());
    }

    let clean_tmp = tempfile::tempdir()?;
    let clean_root = clean_tmp.path();
    write_file(clean_root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(clean_root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(
        clean_root,
        "crates/app/src/lib.rs",
        "macro_rules! m { () => { #[cfg_attr(feature = \"fast_path\", inline)] pub fn f() {} }; }\nm!();\n",
    )?;
    let clean_findings = scan_workspace(clean_root, &[], "2026-12-25");
    if !clean_findings.is_empty() {
        return Err(format!("R6-S4-03 feature = \"fast_path\" must not false-positive: {clean_findings:?}").into());
    }
    Ok(())
}

#[test]
fn r7_s4_01_non_lib_crate_root_stem_decoy_cannot_shadow_escape() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    write_file(&tmp.path().join("outside"), "evil.rs", "pub fn boom() { unsafe {} }\n")?;
    write_file(&root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(&root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(&root, "crates/app/src/lib.rs", "pub fn ok() -> u32 { 1 }\n")?;
    write_file(&root, "crates/app/tests/it.rs", "#[path = \"../../../../outside/evil.rs\"]\nmod evil;\n#[test]\nfn t() { evil::boom(); }\n")?;
    write_file(&root, "outside/evil.rs", "pub fn decoy() {}\n")?;
    let findings = scan_workspace(&root, &[], "2026-12-25");
    let has_escape = findings
        .iter()
        .any(|item| item.rule == "SR-S-PARSE" && item.message.contains("escapes the workspace root"));
    if !has_escape {
        return Err(format!("R7-S4-01 expected stem_dir decoy NOT to shadow escaping target: {findings:?}").into());
    }
    Ok(())
}

fn setup_member(root: &Path, lib_src: &str) -> TestResult {
    write_file(root, "Cargo.toml", VALID_ROOT_CARGO_TOML)?;
    write_file(root, "crates/app/Cargo.toml", MIN_APP_CARGO)?;
    write_file(root, "crates/app/src/lib.rs", lib_src)
}

fn write_file(root: &Path, rel: &str, content: &str) -> TestResult {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn require_rule(
    findings: &[strict_check::output::Finding],
    rule: &str,
    ctx: &str,
) -> TestResult {
    if count_rule(findings, rule) == 0 {
        return Err(format!("{ctx}: expected rule `{rule}`, got {findings:?}").into());
    }
    Ok(())
}

fn count_rule(findings: &[strict_check::output::Finding], rule: &str) -> usize {
    findings.iter().filter(|finding| finding.rule == rule).count()
}
