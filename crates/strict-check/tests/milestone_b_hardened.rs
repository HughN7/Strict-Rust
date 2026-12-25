use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use serde_json::{Value, json};
use strict_check::config::sha256_file_normalized;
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

const BOLERO_STUB_LIB: &str = r#"pub struct CheckBuilder;

impl CheckBuilder {
    pub fn for_each<F>(&self, mut func: F)
    where
        F: FnMut(&u8),
    {
        func(&0);
    }
}

#[macro_export]
macro_rules! check {
    () => {
        $crate::CheckBuilder
    };
}
"#;

const NO_PANIC_STUB_CARGO: &str = r#"[package]
name = "no-panic"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[lib]
proc-macro = true

[lints]
workspace = true
"#;

const NO_PANIC_STUB_LIB: &str = r##"extern crate proc_macro;

use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn no_panic(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let text = item.to_string();
    if text.contains("_trigger_no_panic_fail") {
        let mut out = String::from(
            "#[cfg(not(debug_assertions))] compile_error!(\"no-panic: panic path detected\");\n",
        );
        out.push_str(&text);
        return out.parse().unwrap_or(item);
    }
    item
}
"##;

const BOLERO_BEHAVIOUR_RS: &str = concat!(
    "#[test]\n",
    "fn sr_001_bolero_add() {\n",
    "    bolero::check!().for_each(|val| { assert_eq!(app_core::add_opt(*val, 1), Some(val.saturating_add(1))); });\n",
    "}\n",
);

#[derive(Clone, Copy)]
struct FixtureOpts<'a> {
    assurance: &'a str,
    require_bolero: bool,
    require_no_panic: bool,
    no_panic_crates: &'a [&'a str],
    include_bolero_stub: bool,
    include_no_panic_stub: bool,
    app_core_uses_no_panic_dep: bool,
    app_core_lib: &'a str,
    app_core_behaviour_rs: &'a str,
    app_core_test_name: &'a str,
    app_cli_bin: Option<(&'a str, bool)>,
}

#[test]
fn assurance_tier_validation_and_standard_skips_hardened() -> TestResult {
    for rule in ["SR-P-ASSURANCE", "SR-H-BOLERO", "SR-H-NO-PANIC"] {
        let out = Command::cargo_bin("strict-check")?
            .args(["explain", rule])
            .output()?;
        if out.status.code() != Some(0) {
            return Err(format!("explain {rule} failed").into());
        }
    }

    let ultra_dir = setup_hardened_fixture(&FixtureOpts {
        assurance: "ultra",
        ..default_opts()
    })?;
    let (fast_code, fast_rep) = run_strict_json(ultra_dir.path(), &["fast"], None)?;
    if fast_code != Some(1) || !has_finding(&fast_rep, "SR-P-ASSURANCE", "error") {
        return Err(format!("expected SR-P-ASSURANCE in fast:\n{fast_rep}").into());
    }
    let (ver_code, ver_rep) =
        run_strict_json(ultra_dir.path(), &["verify", "--base", "HEAD"], None)?;
    if ver_code != Some(1) || !has_finding(&ver_rep, "SR-P-ASSURANCE", "error") {
        return Err(format!("expected SR-P-ASSURANCE in verify:\n{ver_rep}").into());
    }

    let std_dir = setup_hardened_fixture(&FixtureOpts {
        assurance: "standard",
        ..default_opts()
    })?;
    let (std_code, std_rep) =
        run_strict_json(std_dir.path(), &["verify", "--base", "HEAD"], None)?;
    if std_code != Some(0)
        || has_any_rule(&std_rep, "SR-H-BOLERO")
        || has_any_rule(&std_rep, "SR-H-NO-PANIC")
    {
        return Err(format!("standard tier must skip hardened gates:\n{std_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_missing_bolero_harness_fails() -> TestResult {
    let dir = setup_hardened_fixture(&default_opts())?;
    let (code, rep) = run_strict_json(dir.path(), &["verify", "--base", "HEAD"], None)?;
    if code != Some(1) || !has_finding(&rep, "SR-H-BOLERO", "error") {
        return Err(format!("expected SR-H-BOLERO error when missing:\n{rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_bolero_discovery_and_mock_execution() -> TestResult {
    let warn_dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (warn_code, warn_rep) =
        run_strict_json(warn_dir.path(), &["verify", "--base", "HEAD"], None)?;
    if warn_code != Some(0)
        || !has_finding(&warn_rep, "SR-H-BOLERO", "warn")
        || !has_finding(&warn_rep, "SR-H-NO-PANIC", "warn")
    {
        return Err(format!("expected absent cargo-bolero warn & pass:\n{warn_rep}").into());
    }

    let ok_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_bolero_add")?;
    let ok_path = prepend_path(ok_mock.path());
    let (mock_ok_code, mock_ok_rep) =
        run_strict_json(warn_dir.path(), &["verify", "--base", "HEAD"], Some(&ok_path))?;
    if mock_ok_code != Some(0) || has_any_rule(&mock_ok_rep, "SR-H-BOLERO") {
        return Err(format!("mock cargo-bolero exit 0 failed:\n{mock_ok_rep}").into());
    }

    let fail_mock = build_mock_cargo_bolero(1, "app-core", "sr_001_bolero_add")?;
    let fail_path = prepend_path(fail_mock.path());
    let (mock_fail_code, mock_fail_rep) = run_strict_json(
        warn_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&fail_path),
    )?;
    if mock_fail_code != Some(1) || !has_finding(&mock_fail_rep, "SR-H-BOLERO", "error") {
        return Err(format!("mock cargo-bolero exit 1 should fail:\n{mock_fail_rep}").into());
    }

    let req_dir = setup_hardened_fixture(&FixtureOpts {
        require_bolero: true,
        include_bolero_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (req_code, req_rep) = run_strict_json(req_dir.path(), &["verify", "--base", "HEAD"], None)?;
    if req_code != Some(1) || !has_finding(&req_rep, "SR-H-BOLERO", "error") {
        return Err(format!("require_bolero=true must fail when absent:\n{req_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_bolero_import_and_negative_ast_cases() -> TestResult {
    let imported_behaviour = concat!(
        "use bolero::check;\n\n",
        "#[test]\n",
        "fn sr_001_imported_check() {\n",
        "    check!().for_each(|val| { assert_eq!(app_core::add_opt(*val, 1), Some(val.saturating_add(1))); });\n",
        "}\n",
    );
    let imp_dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        app_core_behaviour_rs: imported_behaviour,
        app_core_test_name: "behaviour::sr_001_imported_check",
        ..default_opts()
    })?;
    let imp_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_imported_check")?;
    let imp_path = prepend_path(imp_mock.path());
    let (imp_code, imp_rep) =
        run_strict_json(imp_dir.path(), &["verify", "--base", "HEAD"], Some(&imp_path))?;
    if imp_code != Some(0) || has_any_rule(&imp_rep, "SR-H-BOLERO") {
        return Err(format!("imported `use bolero::check` should pass:\n{imp_rep}").into());
    }

    let unrelated_behaviour = concat!(
        "macro_rules! check { () => {}; }\n\n",
        "#[test]\n",
        "fn sr_001_unrelated_check() {\n",
        "    check!();\n",
        "    assert_eq!(app_core::add_opt(1, 2), Some(3));\n",
        "}\n",
    );
    let unrel_dir = setup_hardened_fixture(&FixtureOpts {
        app_core_behaviour_rs: unrelated_behaviour,
        app_core_test_name: "behaviour::sr_001_unrelated_check",
        ..default_opts()
    })?;
    let (unrel_code, unrel_rep) = run_strict_json(
        unrel_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&imp_path),
    )?;
    if unrel_code != Some(1) || !has_finding(&unrel_rep, "SR-H-BOLERO", "error") {
        return Err(format!("unrelated check! must not count as Bolero:\n{unrel_rep}").into());
    }

    let outside_behaviour = concat!(
        "fn helper_outside_test() {\n",
        "    bolero::check!().for_each(|_val| {});\n",
        "}\n\n",
        "#[test]\n",
        "fn sr_001_plain() {\n",
        "    helper_outside_test();\n",
        "    assert_eq!(app_core::add_opt(1, 2), Some(3));\n",
        "}\n",
    );
    let out_dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        app_core_behaviour_rs: outside_behaviour,
        app_core_test_name: "behaviour::sr_001_plain",
        ..default_opts()
    })?;
    let (out_code, out_rep) =
        run_strict_json(out_dir.path(), &["verify", "--base", "HEAD"], Some(&imp_path))?;
    if out_code != Some(1) || !has_finding(&out_rep, "SR-H-BOLERO", "error") {
        return Err(format!("bolero::check! outside #[test] must fail:\n{out_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_no_panic_config_errors() -> TestResult {
    let ok_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_bolero_add")?;
    let ok_path = prepend_path(ok_mock.path());

    let req_np_dir = setup_hardened_fixture(&FixtureOpts {
        require_no_panic: true,
        include_bolero_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (req_code, req_rep) = run_strict_json(
        req_np_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if req_code != Some(1) || !has_finding(&req_rep, "SR-H-NO-PANIC", "error") {
        return Err(format!("require_no_panic=true must fail when unconfigured:\n{req_rep}").into());
    }

    let no_attr_dir = setup_hardened_fixture(&FixtureOpts {
        no_panic_crates: &["app-core"],
        include_bolero_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (no_attr_code, no_attr_rep) = run_strict_json(
        no_attr_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if no_attr_code != Some(1) || !has_finding(&no_attr_rep, "SR-H-NO-PANIC", "error") {
        return Err(format!("no_panic_crates without #[no_panic] must fail:\n{no_attr_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_no_panic_lib_gate() -> TestResult {
    let ok_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_bolero_add")?;
    let ok_path = prepend_path(ok_mock.path());

    let lib_pass_src = concat!(
        "use no_panic::no_panic;\n\n",
        "#[no_panic]\n",
        "pub fn add_opt(left: u8, right: u8) -> Option<u8> {\n",
        "    left.checked_add(right)\n",
        "}\n",
    );
    let pass_dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        include_no_panic_stub: true,
        app_core_uses_no_panic_dep: true,
        app_core_lib: lib_pass_src,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (pass_code, pass_rep) = run_strict_json(
        pass_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if pass_code != Some(0) || has_any_rule(&pass_rep, "SR-H-NO-PANIC") {
        return Err(format!("no-panic lib pass fixture failed:\n{pass_rep}").into());
    }

    let lib_fail_src = concat!(
        "use no_panic::no_panic;\n\n",
        "#[no_panic]\n",
        "pub fn add_opt(left: u8, right: u8) -> Option<u8> {\n",
        "    let _trigger_no_panic_fail = true;\n",
        "    left.checked_add(right)\n",
        "}\n",
    );
    let fail_dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        include_no_panic_stub: true,
        app_core_uses_no_panic_dep: true,
        app_core_lib: lib_fail_src,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let (fail_code, fail_rep) = run_strict_json(
        fail_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if fail_code != Some(1) || !has_finding(&fail_rep, "SR-H-NO-PANIC", "error") {
        return Err(format!("no-panic lib failure fixture must fail:\n{fail_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_no_panic_bin_only_gate() -> TestResult {
    let ok_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_bolero_add")?;
    let ok_path = prepend_path(ok_mock.path());

    let bin_pass = concat!(
        "use no_panic::no_panic;\n\n",
        "#[no_panic]\n",
        "fn compute(val: u8) -> u8 { val.saturating_add(1) }\n\n",
        "fn main() { let _res = compute(1); }\n",
    );
    let bin_pass_dir = setup_hardened_fixture(&FixtureOpts {
        no_panic_crates: &["app-cli"],
        include_bolero_stub: true,
        include_no_panic_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        app_cli_bin: Some((bin_pass, true)),
        ..default_opts()
    })?;
    let (bin_ok_code, bin_ok_rep) = run_strict_json(
        bin_pass_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if bin_ok_code != Some(0) || has_any_rule(&bin_ok_rep, "SR-H-NO-PANIC") {
        return Err(format!("no-panic bin-only pass fixture failed:\n{bin_ok_rep}").into());
    }

    let bin_fail = concat!(
        "use no_panic::no_panic;\n\n",
        "#[no_panic]\n",
        "fn compute(val: u8) -> u8 { let _trigger_no_panic_fail = true; val.saturating_add(1) }\n\n",
        "fn main() { let _res = compute(1); }\n",
    );
    let bin_fail_dir = setup_hardened_fixture(&FixtureOpts {
        no_panic_crates: &["app-cli"],
        include_bolero_stub: true,
        include_no_panic_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        app_cli_bin: Some((bin_fail, true)),
        ..default_opts()
    })?;
    let (bin_fail_code, bin_fail_rep) = run_strict_json(
        bin_fail_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&ok_path),
    )?;
    if bin_fail_code != Some(1) || !has_finding(&bin_fail_rep, "SR-H-NO-PANIC", "error") {
        return Err(format!("no-panic bin-only failure fixture must fail:\n{bin_fail_rep}").into());
    }
    Ok(())
}

#[test]
fn hardened_nonexistent_bolero_harnesses_must_fail() -> TestResult {
    let dir = setup_hardened_fixture(&default_opts())?;
    let toml_path = dir.path().join("strict-rust.toml");
    let updated = fs::read_to_string(&toml_path)?.replace(
        "require_bolero = false",
        "bolero_harnesses = [\"nonexistent_fn\"]\nrequire_bolero = false",
    );
    fs::write(&toml_path, updated)?;
    run_ok_cmd(dir.path(), "cargo", &["generate-lockfile", "--offline"])?;
    let lock_out = Command::cargo_bin("strict-check")?
        .current_dir(dir.path())
        .args(["lock", "--format", "json"])
        .output()?;
    if !lock_out.status.success() {
        return Err("strict-check lock failed after setting bolero_harnesses".into());
    }
    run_ok_cmd(dir.path(), "git", &["add", "strict-rust.toml", "strict-rust.lock"])?;
    run_ok_cmd(dir.path(), "git", &["commit", "-m", "add nonexistent bolero_harnesses"])?;

    let (code, rep) = run_strict_json(dir.path(), &["verify", "--base", "HEAD"], None)?;
    if code != Some(1) || !has_finding(&rep, "SR-H-BOLERO", "error") {
        return Err(format!(
            "nonexistent bolero_harnesses must fail SR-H-BOLERO even when cargo-bolero is absent:\n{rep}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn hardened_no_panic_renamed_dep_path_attr() -> TestResult {
    let ok_mock = build_mock_cargo_bolero(0, "app-core", "sr_001_bolero_add")?;
    let ok_path = prepend_path(ok_mock.path());
    let dir = setup_hardened_fixture(&FixtureOpts {
        include_bolero_stub: true,
        include_no_panic_stub: true,
        app_core_behaviour_rs: BOLERO_BEHAVIOUR_RS,
        app_core_test_name: "behaviour::sr_001_bolero_add",
        ..default_opts()
    })?;
    let manifest_path = dir.path().join("crates/app-core/Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)?.replace(
        "[dependencies]\n",
        "[dependencies]\nnp = { package = \"no-panic\", path = \"../no-panic\" }\n",
    );
    fs::write(&manifest_path, manifest)?;
    let renamed_lib = concat!(
        "#[np::no_panic]\n",
        "pub fn add_opt(left: u8, right: u8) -> Option<u8> {\n",
        "    left.checked_add(right)\n",
        "}\n",
    );
    write_file(dir.path(), "crates/app-core/src/lib.rs", renamed_lib)?;
    run_ok_cmd(dir.path(), "cargo", &["generate-lockfile", "--offline"])?;
    let lock_out = Command::cargo_bin("strict-check")?
        .current_dir(dir.path())
        .args(["lock", "--format", "json"])
        .output()?;
    if !lock_out.status.success() {
        return Err(format!(
            "strict-check lock failed for renamed no-panic dep:\n{}",
            String::from_utf8_lossy(&lock_out.stdout)
        )
        .into());
    }
    run_ok_cmd(
        dir.path(),
        "git",
        &[
            "add",
            "crates/app-core/Cargo.toml",
            "crates/app-core/src/lib.rs",
            "Cargo.lock",
            "strict-rust.lock",
        ],
    )?;
    run_ok_cmd(dir.path(), "git", &["commit", "-m", "rename no-panic dep to np"])?;

    let (code, rep) = run_strict_json(dir.path(), &["verify", "--base", "HEAD"], Some(&ok_path))?;
    if code != Some(0) || has_any_rule(&rep, "SR-H-NO-PANIC") {
        return Err(format!(
            "renamed `np = {{ package = \"no-panic\" }}` with `#[np::no_panic]` should pass:\n{rep}"
        )
        .into());
    }
    Ok(())
}

fn default_opts() -> FixtureOpts<'static> {
    FixtureOpts {
        assurance: "hardened",
        require_bolero: false,
        require_no_panic: false,
        no_panic_crates: &[],
        include_bolero_stub: false,
        include_no_panic_stub: false,
        app_core_uses_no_panic_dep: false,
        app_core_lib: "pub fn add_opt(left: u8, right: u8) -> Option<u8> {\n    left.checked_add(right)\n}\n",
        app_core_behaviour_rs: "#[test]\nfn sr_001_plain() {\n    assert_eq!(app_core::add_opt(1, 2), Some(3));\n}\n",
        app_core_test_name: "behaviour::sr_001_plain",
        app_cli_bin: None,
    }
}

fn setup_hardened_fixture(opts: &FixtureOpts<'_>) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let dir = tmp.path();
    let quoted_crates: Vec<String> = opts
        .no_panic_crates
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect();
    let np_crates = format!("[{}]", quoted_crates.join(", "));
    let strict_toml = format!(
        "schema = 1\nassurance = \"{}\"\nmin_publish_age_days = 7\n\n[hardened]\nrequire_bolero = {}\nrequire_no_panic = {}\nno_panic_crates = {np_crates}\n\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.80\n\n[paths]\nbuilder_writable = [\"crates/*/src/**\"]\nbuilder_never = [\"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\", \"crates/shim-*/**\"]\nprotected = [\"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/Cargo.toml\", \"Cargo.toml\", \"Cargo.lock\", \"clippy.toml\", \"rust-toolchain.toml\", \"strict-rust.*\", \"spec/**\", \"review/**\"]\n\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n\n[agents]\nenabled = [\"claude\"]\n",
        opts.assurance, opts.require_bolero, opts.require_no_panic
    );
    write_file(dir, "Cargo.toml", ROOT_CARGO_TOML)?;
    write_file(dir, "rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\ncomponents = [\"clippy\", \"rustfmt\"]\n")?;
    write_file(dir, "clippy.toml", "future-size-threshold = 2048\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-panic-in-tests = true\nallow-indexing-slicing-in-tests = true\ndisallowed-methods = []\ndisallowed-types = []\n")?;
    write_file(dir, "strict-rust.toml", &strict_toml)?;
    write_file(dir, "spec/behaviour.md", "## SR-001: Checked addition\nGiven u8::MAX and 1\nWhen added\nThen returns None\n")?;

    if opts.include_bolero_stub {
        write_file(dir, "crates/bolero/Cargo.toml", "[package]\nname = \"bolero\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")?;
        write_file(dir, "crates/bolero/src/lib.rs", BOLERO_STUB_LIB)?;
    }
    if opts.include_no_panic_stub {
        write_file(dir, "crates/no-panic/Cargo.toml", NO_PANIC_STUB_CARGO)?;
        write_file(dir, "crates/no-panic/src/lib.rs", NO_PANIC_STUB_LIB)?;
    }

    let mut core_manifest = String::from("[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n");
    if opts.app_core_uses_no_panic_dep {
        core_manifest.push_str("no-panic = { path = \"../no-panic\" }\n");
    }
    if opts.include_bolero_stub {
        core_manifest.push_str("\n[dev-dependencies]\nbolero = { path = \"../bolero\" }\n");
    }
    write_file(dir, "crates/app-core/Cargo.toml", &core_manifest)?;
    write_file(dir, "crates/app-core/src/lib.rs", opts.app_core_lib)?;
    write_file(dir, "crates/app-core/tests/behaviour.rs", opts.app_core_behaviour_rs)?;

    if let Some((main_rs, uses_no_panic)) = opts.app_cli_bin {
        let mut cli_manifest = String::from("[package]\nname = \"app-cli\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n");
        if uses_no_panic {
            cli_manifest.push_str("no-panic = { path = \"../no-panic\" }\n");
        }
        write_file(dir, "crates/app-cli/Cargo.toml", &cli_manifest)?;
        write_file(dir, "crates/app-cli/src/main.rs", main_rs)?;
    }

    let spec_hash = sha256_file_normalized(&dir.join("spec/behaviour.md"))?;
    let spec_rev = json!({
        "schema": 1, "kind": "spec", "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-author", "fresh_session": true },
        "spec_file": "spec/behaviour.md", "spec_hash": spec_hash,
        "scenarios": [{ "id": "SR-001", "ok": true, "notes": "concrete postcondition" }], "problems": []
    });
    write_file(dir, "review/spec-001.json", &serde_json::to_string_pretty(&spec_rev)?)?;

    let beh_hash = sha256_file_normalized(&dir.join("crates/app-core/tests/behaviour.rs"))?;
    let test_rev = json!({
        "schema": 1, "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-verifier", "fresh_session": true },
        "files": { "crates/app-core/tests/behaviour.rs": beh_hash },
        "scenarios": [{ "id": "SR-001", "tests": [opts.app_core_test_name], "ok": true }],
        "problems": [], "equivalent_mutants": []
    });
    write_file(dir, "review/2026-12-25-001.json", &serde_json::to_string_pretty(&test_rev)?)?;

    run_ok_cmd(dir, "cargo", &["generate-lockfile", "--offline"])?;
    let lock_out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["lock", "--format", "json"])
        .output()?;
    if !lock_out.status.success() {
        return Err(format!("strict-check lock failed:\n{}", String::from_utf8_lossy(&lock_out.stdout)).into());
    }
    run_ok_cmd(dir, "git", &["init"])?;
    run_ok_cmd(dir, "git", &["config", "user.name", "Hardened Tester"])?;
    run_ok_cmd(dir, "git", &["config", "user.email", "hardened@example.invalid"])?;
    run_ok_cmd(dir, "git", &["config", "core.autocrlf", "false"])?;
    run_ok_cmd(dir, "git", &["add", "."])?;
    run_ok_cmd(dir, "git", &["commit", "-m", "locked hardened fixture"])?;
    Ok(tmp)
}

fn build_mock_cargo_bolero(
    exit_code: i32,
    expected_pkg: &str,
    expected_fn: &str,
) -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let src_path = dir.path().join("mock_bolero.rs");
    let exe_name = if cfg!(windows) {
        "cargo-bolero.exe"
    } else {
        "cargo-bolero"
    };
    let bin_path = dir.path().join(exe_name);
    let template = r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("cargo-bolero 0.13.0-mock");
        std::process::exit(0);
    }
    let has_pkg = args.windows(2).any(|pair| pair[0] == "-p" && pair[1] == "__PKG__");
    let has_fn = args.iter().any(|arg| arg == "__FN__");
    if !has_pkg || !has_fn {
        eprintln!("unexpected args: {args:?}");
        std::process::exit(2);
    }
    if __EXIT__ == 0 {
        println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
    }
    std::process::exit(__EXIT__);
}
"#;
    let src = template
        .replace("__PKG__", expected_pkg)
        .replace("__FN__", expected_fn)
        .replace("__EXIT__", &exit_code.to_string());
    fs::write(&src_path, src)?;
    let out = StdCommand::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile mock cargo-bolero: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(dir)
}

fn prepend_path(dir: &Path) -> OsString {
    let mut joined = OsString::from(dir.as_os_str());
    if let Some(existing) = env::var_os("PATH") {
        joined.push(if cfg!(windows) { ";" } else { ":" });
        joined.push(existing);
    }
    joined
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

fn has_any_rule(report: &Value, rule: &str) -> bool {
    report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("rule").and_then(Value::as_str) == Some(rule))
        })
}

fn run_strict_json(
    dir: &Path,
    args: &[&str],
    override_path: Option<&OsString>,
) -> Result<(Option<i32>, Value), Box<dyn std::error::Error>> {
    let mut cmd = Command::cargo_bin("strict-check")?;
    cmd.current_dir(dir).args(args).args(["--format", "json"]);
    if let Some(path_val) = override_path {
        cmd.env("PATH", path_val);
    }
    let output = cmd.output()?;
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

fn run_ok_cmd(dir: &Path, bin: &str, args: &[&str]) -> TestResult {
    let output = StdCommand::new(bin).current_dir(dir).args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "{bin} {:?} failed:\n{}\n{}",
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
