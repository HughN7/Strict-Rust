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
type RawRunOutput = (Option<i32>, Vec<u8>, Vec<u8>);
type PureCoreCase<'a> = (&'a str, &'a str, Option<(&'a str, &'a str)>);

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

const KANI_STUB_LIB: &str = r#"pub fn any<T: Default>() -> T {
    T::default()
}

pub fn assume(_cond: bool) {}
"#;

const CLEAN_CORE_LIB: &str = concat!(
    "pub fn add_checked(left: u8, right: u8) -> Option<u8> {\n",
    "    left.checked_add(right)\n",
    "}\n\n",
    "#[cfg(kani)]\n",
    "mod kani_proofs {\n",
    "    fn helper_check(val: u8) {\n",
    "        kani::assume(val <= 100);\n",
    "    }\n\n",
    "    #[kani::proof]\n",
    "    fn verify_add_bounds() {\n",
    "        let (left, right): (u8, u8) = (kani::any(), kani::any());\n",
    "        kani::assume(left <= 100 && right <= 100);\n",
    "        helper_check(left);\n",
    "        let _sum = super::add_checked(left, right);\n",
    "    }\n",
    "}\n",
);

const CLEAN_BEHAVIOUR_RS: &str = concat!(
    "#[test]\n",
    "fn sr_001_bolero_add() {\n",
    "    bolero::check!().for_each(|val| {\n",
    "        assert_eq!(val.checked_add(1), Some(val.saturating_add(1)));\n",
    "    });\n",
    "}\n",
);

#[derive(Clone, Copy)]
struct CriticalOpts<'a> {
    assurance: &'a str,
    backend: &'a str,
    core_crates: &'a [&'a str],
    allow_missing_tool: bool,
    core_lib_rs: &'a str,
    extra_core_deps: &'a str,
    extra_ws_deps: &'a str,
    extra_core_file: Option<(&'a str, &'a str)>,
    shell_lib_rs: Option<&'a str>,
    include_shell_crate: bool,
    include_cap_std_stub: bool,
    core_dir_name: &'a str,
}

#[test]
fn critical_explain_and_config_validation() -> TestResult {
    for rule in [
        "SR-C-PURE-CORE",
        "SR-C-PROOF-CHEAT",
        "SR-C-TOOL-MISSING",
        "SR-C-PROOF-FAIL",
    ] {
        let out = Command::cargo_bin("strict-check")?
            .args(["explain", rule])
            .output()?;
        if out.status.code() != Some(0) {
            return Err(format!("explain {rule} failed").into());
        }
    }

    let bad_backend = setup_fast_fixture(&CriticalOpts {
        backend: "cbmc",
        ..default_opts()
    })?;
    let (fast_code, fast_rep) = run_strict_json(bad_backend.path(), &["fast"], None)?;
    if fast_code != Some(1) || !has_finding(&fast_rep, "SR-P-ASSURANCE", "error") {
        return Err(format!("expected SR-P-ASSURANCE on unknown backend:\n{fast_rep}").into());
    }

    let empty_core = setup_fast_fixture(&CriticalOpts {
        core_crates: &[],
        ..default_opts()
    })?;
    let (empty_code, empty_rep) = run_strict_json(empty_core.path(), &["fast"], None)?;
    if empty_code != Some(1) || !has_finding(&empty_rep, "SR-C-PURE-CORE", "error") {
        return Err(format!("expected SR-C-PURE-CORE when core_crates empty:\n{empty_rep}").into());
    }

    let unknown_core = setup_critical_fixture(&CriticalOpts {
        core_crates: &["ghost-crate"],
        ..default_opts()
    })?;
    let (unk_code, unk_rep) =
        run_strict_json(unknown_core.path(), &["verify", "--base", "HEAD"], None)?;
    if unk_code != Some(1) || !has_finding(&unk_rep, "SR-C-PURE-CORE", "error") {
        return Err(format!("expected SR-C-PURE-CORE on unknown core crate:\n{unk_rep}").into());
    }
    Ok(())
}

#[test]
fn pure_core_catches_io_paths_and_macros() -> TestResult {
    let io_cases: &[(&str, &str)] = &[
        ("std_fs", "pub fn f() { let _ = std::fs::read(\"a\"); }\n"),
        (
            "leading_colon_fs",
            "pub fn f() { let _ = ::std::fs::read(\"a\"); }\n",
        ),
        (
            "std_net",
            "pub fn f(_s: std::net::TcpStream) {}\n",
        ),
        (
            "std_process",
            "pub fn f() { let _ = std::process::Command::new(\"ls\"); }\n",
        ),
        (
            "std_env",
            "pub fn f() { let _ = std::env::var(\"HOME\"); }\n",
        ),
        (
            "std_io",
            "pub fn f() { let _ = std::io::stdin(); }\n",
        ),
        (
            "unix_net",
            "use std::os::unix::net::UnixStream;\npub fn f(_u: Option<UnixStream>) {}\n",
        ),
        (
            "grouped_use",
            "use std::{fs as _sfs, io as _sio};\npub fn f() {}\n",
        ),
        (
            "macro_spaced",
            "macro_rules! sneaky { () => { let _ = std :: fs :: read(\"a\"); }; }\npub fn f() {}\n",
        ),
        (
            "cfg_any_test_kani",
            "#[cfg(any(test, kani))]\npub fn k() { let _ = std::fs::read(\"a\"); }\n",
        ),
    ];

    for (label, src) in io_cases {
        let dir = setup_fast_fixture(&CriticalOpts {
            core_lib_rs: src,
            ..default_opts()
        })?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(1) || !has_finding(&rep, "SR-C-PURE-CORE", "error") {
            return Err(format!("pure-core `{label}` expected SR-C-PURE-CORE:\n{rep}").into());
        }
    }
    Ok(())
}

#[test]
fn pure_core_include_and_path_attr() -> TestResult {
    let inc_dir = setup_fast_fixture(&CriticalOpts {
        core_lib_rs: "include!(\"helper_io.rs\");\n",
        extra_core_file: Some(("src/helper_io.rs", "pub fn h() { let _ = std::fs::read(\"x\"); }\n")),
        ..default_opts()
    })?;
    let (inc_code, inc_rep) = run_strict_json(inc_dir.path(), &["fast"], None)?;
    if inc_code != Some(1) || !has_finding(&inc_rep, "SR-C-PURE-CORE", "error") {
        return Err(format!("include!() I/O expected SR-C-PURE-CORE:\n{inc_rep}").into());
    }

    let mod_dir = setup_fast_fixture(&CriticalOpts {
        core_lib_rs: "#[path = \"mod_io.rs\"]\nmod mod_io;\n",
        extra_core_file: Some(("src/mod_io.rs", "pub fn m() { let _ = std::os::fd::RawFd::from(0); }\n")),
        ..default_opts()
    })?;
    let (mod_code, mod_rep) = run_strict_json(mod_dir.path(), &["fast"], None)?;
    if mod_code != Some(1) || !has_finding(&mod_rep, "SR-C-PURE-CORE", "error") {
        return Err(format!("#[path] I/O expected SR-C-PURE-CORE:\n{mod_rep}").into());
    }
    Ok(())
}

#[test]
fn pure_core_clean_with_outer_io() -> TestResult {
    let dir = setup_fast_fixture(&CriticalOpts {
        include_shell_crate: true,
        shell_lib_rs: Some("pub fn read_cfg() -> std::io::Result<Vec<u8>> { std::fs::read(\"cfg\") }\n"),
        core_lib_rs: concat!(
            "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn unit_allows_cfg_test_io() { let _ok = std::env::var(\"PATH\").is_ok(); }\n",
            "}\n",
        ),
        ..default_opts()
    })?;
    let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
    if code != Some(0) || has_any_rule(&rep, "SR-C-PURE-CORE") {
        return Err(format!("clean pure-core + outer shell I/O failed:\n{rep}").into());
    }
    Ok(())
}

#[test]
fn pure_core_catches_manifest_dependencies_and_non_core_paths() -> TestResult {
    let manifest_cases: &[(&str, &str, &str)] = &[
        (
            "renamed_cap_std",
            "mycap = { package = \"cap-std\", path = \"../cap-std\" }\n",
            "",
        ),
        (
            "ws_cap_std",
            "cap_alias = { workspace = true }\n",
            "cap_alias = { package = \"cap-std\", path = \"crates/cap-std\" }\n",
        ),
        (
            "target_build_dep",
            "[target.'cfg(unix)'.build-dependencies]\ncap-std = { path = \"../cap-std\" }\n",
            "",
        ),
        (
            "non_core_ws_crate",
            "app-shell = { path = \"../app-shell\" }\n",
            "",
        ),
    ];

    for (label, extra_deps, extra_ws) in manifest_cases {
        let mut opts = default_opts();
        opts.extra_core_deps = extra_deps;
        opts.extra_ws_deps = extra_ws;
        opts.include_shell_crate = true;
        opts.include_cap_std_stub = true;
        let dir = setup_fast_fixture(&opts)?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(1) || !has_finding(&rep, "SR-C-PURE-CORE", "error") {
            return Err(
                format!("manifest case `{label}` expected SR-C-PURE-CORE:\n{rep}").into(),
            );
        }
    }
    Ok(())
}

#[test]
fn anti_cheat_rejects_all_cheat_patterns_and_allows_valid_proofs() -> TestResult {
    let cheat_cases: &[(&str, &str)] = &[
        ("admit", "fn admit() {}\npub fn f() { admit(); }\n"),
        (
            "bare_assume",
            "use kani::assume;\n#[kani::proof]\nfn p() { let a: u8 = kani::any(); assume(a > 0); }\n",
        ),
        (
            "external_body",
            "#[cfg_attr(all(), verifier::external_body)]\npub fn f() {}\n",
        ),
        (
            "assume_false",
            "#[kani::proof]\nfn p() { kani::assume(false); }\n",
        ),
        (
            "assume_true",
            "#[kani::proof]\nfn p() { kani::assume(true); }\n",
        ),
        (
            "assume_or_true",
            "#[kani::proof]\nfn p() { let a: u8 = kani::any(); kani::assume(true || a > 0); }\n",
        ),
        (
            "assume_self_cmp",
            "#[kani::proof]\nfn p() { let a: u8 = kani::any(); kani::assume(a == a); }\n",
        ),
        (
            "assume_lit_cmp",
            "#[kani::proof]\nfn p() { kani::assume(1 < 2); }\n",
        ),
        (
            "assume_direct_call",
            "fn sut(x: u8) -> bool { x > 0 }\n#[kani::proof]\nfn p() { let a: u8 = kani::any(); kani::assume(sut(a)); }\n",
        ),
        (
            "assume_indirect_call",
            "fn sut(x: u8) -> Result<u8, ()> { Ok(x) }\n#[kani::proof]\nfn p() { let a: u8 = kani::any(); let r = sut(a); kani::assume(r.is_ok()); }\n",
        ),
        (
            "assume_shadowed",
            "#[kani::proof]\nfn p() { let a: u8 = kani::any(); let a = 1_u8; kani::assume(a > 0); }\n",
        ),
        (
            "assume_reassigned",
            "#[kani::proof]\nfn p() { let mut a: u8 = kani::any(); a = 1; kani::assume(a > 0); }\n",
        ),
        (
            "assume_outside_kani",
            "pub fn prod() { let a: u8 = kani::any(); kani::assume(a > 0); }\n",
        ),
        (
            "assume_in_macro",
            "macro_rules! sneaky { () => { kani::assume(false); }; }\n#[kani::proof]\nfn p() { sneaky!(); }\n",
        ),
    ];

    for (label, src) in cheat_cases {
        let dir = setup_fast_fixture(&CriticalOpts {
            core_lib_rs: src,
            ..default_opts()
        })?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(1) || !has_finding(&rep, "SR-C-PROOF-CHEAT", "error") {
            return Err(format!("anti-cheat `{label}` expected SR-C-PROOF-CHEAT:\n{rep}").into());
        }
    }

    let valid_dir = setup_fast_fixture(&default_opts())?;
    let (valid_code, valid_rep) = run_strict_json(valid_dir.path(), &["fast"], None)?;
    if valid_code != Some(0) || has_any_rule(&valid_rep, "SR-C-PROOF-CHEAT") {
        return Err(format!("valid Kani proof fixture must pass without cheats:\n{valid_rep}").into());
    }
    Ok(())
}

#[test]
fn anti_cheat_runs_on_standard_when_backend_configured() -> TestResult {
    let std_cheat_dir = setup_critical_fixture(&CriticalOpts {
        assurance: "standard",
        backend: "kani",
        core_lib_rs: "fn admit() {}\npub fn f() { admit(); }\n",
        ..default_opts()
    })?;
    let (std_code, std_rep) =
        run_strict_json(std_cheat_dir.path(), &["verify", "--base", "HEAD"], None)?;
    if std_code != Some(1) || !has_finding(&std_rep, "SR-C-PROOF-CHEAT", "error") {
        return Err(format!("standard + backend=kani must catch cheat:\n{std_rep}").into());
    }
    let rec = std_rep.get("receipt").ok_or("missing receipt")?;
    assert_receipt_fields(
        rec,
        &ExpectedReceipt {
            assurance: "standard",
            backend: "kani",
            status: "fail",
            checked: 0,
            cheats: 1,
        },
    )
}

#[test]
fn kani_runner_pass_and_determinism() -> TestResult {
    let ok_bolero = build_mock_cargo_bolero(0)?;
    let ok_kani = build_mock_cargo_kani(
        0,
        "VERIFICATION:- SUCCESSFUL\nVERIFICATION:- SUCCESSFUL\n",
    )?;
    let path_pass = prepend_paths(&[ok_bolero.path(), ok_kani.path()]);

    let dir = setup_critical_fixture(&default_opts())?;
    let (code1, rep1) = run_strict_json(
        dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&path_pass),
    )?;
    if code1 != Some(0) {
        return Err(format!("mock Kani pass failed:\n{rep1}").into());
    }
    let rec = rep1.get("receipt").ok_or("missing receipt")?;
    assert_receipt_fields(
        rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "kani",
            status: "pass",
            checked: 2,
            cheats: 0,
        },
    )?;

    let text1 = run_strict_text(
        dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&path_pass),
    )?;
    let json1 = fs::read(dir.path().join("target/strict-rust/receipt.json"))?;
    let text2 = run_strict_text(
        dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&path_pass),
    )?;
    let json2 = fs::read(dir.path().join("target/strict-rust/receipt.json"))?;
    if text1 != text2 || json1 != json2 {
        return Err("critical verify receipts are not byte-identical across runs".into());
    }
    if !text1.contains("Assurance tier:                        critical")
        || !text1.contains("Proof verification:                    kani (pass, 2 checked, 0 cheats)")
    {
        return Err(format!("missing proof lines in text receipt:\n{text1}").into());
    }
    Ok(())
}

#[test]
fn kani_runner_fail_and_cheat_forces_fail_status() -> TestResult {
    let ok_bolero = build_mock_cargo_bolero(0)?;
    let ok_kani = build_mock_cargo_kani(
        0,
        "VERIFICATION:- SUCCESSFUL\nVERIFICATION:- SUCCESSFUL\n",
    )?;
    let path_pass = prepend_paths(&[ok_bolero.path(), ok_kani.path()]);
    let dir = setup_critical_fixture(&default_opts())?;

    let fail_kani = build_mock_cargo_kani(1, "VERIFICATION:- FAILED\n")?;
    let path_fail = prepend_paths(&[ok_bolero.path(), fail_kani.path()]);
    let (fail_code, fail_rep) = run_strict_json(
        dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&path_fail),
    )?;
    if fail_code != Some(1) || !has_finding(&fail_rep, "SR-C-PROOF-FAIL", "error") {
        return Err(format!("mock Kani fail expected SR-C-PROOF-FAIL:\n{fail_rep}").into());
    }
    let fail_rec = fail_rep.get("receipt").ok_or("missing fail receipt")?;
    assert_receipt_fields(
        fail_rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "kani",
            status: "fail",
            checked: 0,
            cheats: 0,
        },
    )?;

    let cheat_dir = setup_critical_fixture(&CriticalOpts {
        core_lib_rs: "fn admit() {}\npub fn f() { admit(); }\n",
        ..default_opts()
    })?;
    let (cheat_code, cheat_rep) = run_strict_json(
        cheat_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&path_pass),
    )?;
    if cheat_code != Some(1) || !has_finding(&cheat_rep, "SR-C-PROOF-CHEAT", "error") {
        return Err(format!("Kani pass + cheat must fail:\n{cheat_rep}").into());
    }
    let cheat_rec = cheat_rep.get("receipt").ok_or("missing cheat receipt")?;
    assert_receipt_fields(
        cheat_rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "kani",
            status: "fail",
            checked: 2,
            cheats: 1,
        },
    )
}

#[test]
fn verus_runner_pass_and_fail() -> TestResult {
    let ok_bolero = build_mock_cargo_bolero(0)?;
    let ok_verus = build_mock_verus(0, "verification results:: 3 verified, 0 errors\n")?;
    let verus_pass_path = prepend_paths(&[ok_bolero.path(), ok_verus.path()]);

    let verus_dir = setup_critical_fixture(&CriticalOpts {
        backend: "verus",
        core_lib_rs: "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n",
        ..default_opts()
    })?;
    let (v_code, v_rep) = run_strict_json(
        verus_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&verus_pass_path),
    )?;
    if v_code != Some(0) {
        return Err(format!("mock Verus pass failed:\n{v_rep}").into());
    }
    let v_rec = v_rep.get("receipt").ok_or("missing verus receipt")?;
    assert_receipt_fields(
        v_rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "verus",
            status: "pass",
            checked: 3,
            cheats: 0,
        },
    )?;

    let fail_verus = build_mock_verus(1, "verification results:: 1 verified, 1 errors\n")?;
    let verus_fail_path = prepend_paths(&[ok_bolero.path(), fail_verus.path()]);
    let (vf_code, vf_rep) = run_strict_json(
        verus_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&verus_fail_path),
    )?;
    if vf_code != Some(1) || !has_finding(&vf_rep, "SR-C-PROOF-FAIL", "error") {
        return Err(format!("mock Verus fail expected SR-C-PROOF-FAIL:\n{vf_rep}").into());
    }
    Ok(())
}

#[test]
fn critical_missing_tool_and_none_backend_policies() -> TestResult {
    let ok_bolero = build_mock_cargo_bolero(0)?;
    let bolero_only = prepend_paths(&[ok_bolero.path()]);

    let verus_dir = setup_critical_fixture(&CriticalOpts {
        backend: "verus",
        core_lib_rs: "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n",
        ..default_opts()
    })?;
    let (miss_code, miss_rep) = run_strict_json(
        verus_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&bolero_only),
    )?;
    if miss_code != Some(1) || !has_finding(&miss_rep, "SR-C-TOOL-MISSING", "error") {
        return Err(format!("missing verus must fail closed:\n{miss_rep}").into());
    }
    let miss_rec = miss_rep.get("receipt").ok_or("missing miss receipt")?;
    assert_receipt_fields(
        miss_rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "verus",
            status: "tool-missing",
            checked: 0,
            cheats: 0,
        },
    )?;

    let allow_missing_dir = setup_critical_fixture(&CriticalOpts {
        backend: "verus",
        allow_missing_tool: true,
        core_lib_rs: "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n",
        ..default_opts()
    })?;
    let (allow_code, allow_rep) = run_strict_json(
        allow_missing_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&bolero_only),
    )?;
    if allow_code != Some(0) || !has_finding(&allow_rep, "SR-C-TOOL-MISSING", "warn") {
        return Err(format!("allow_missing_tool=true must warn and pass:\n{allow_rep}").into());
    }

    let none_dir = setup_critical_fixture(&CriticalOpts {
        backend: "none",
        core_lib_rs: "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n",
        ..default_opts()
    })?;
    let (none_code, none_rep) = run_strict_json(
        none_dir.path(),
        &["verify", "--base", "HEAD"],
        Some(&bolero_only),
    )?;
    if none_code != Some(0) || !has_finding(&none_rep, "SR-C-TOOL-MISSING", "warn") {
        return Err(format!("backend=none must warn SR-C-TOOL-MISSING:\n{none_rep}").into());
    }
    let none_rec = none_rep.get("receipt").ok_or("missing none receipt")?;
    assert_receipt_fields(
        none_rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "none",
            status: "none",
            checked: 0,
            cheats: 0,
        },
    )
}

#[test]
fn pure_core_gate2_regressions_and_rel_path() -> TestResult {
    let cases: &[PureCoreCase<'_>] = &[
        (
            "c01_build_rs_io",
            "pub fn ok() -> u8 { 1 }\n",
            Some(("build.rs", "fn main() { let _ = std::fs::write(\"out.txt\", b\"hi\"); }\n")),
        ),
        (
            "c02_use_std_alias",
            "use std as s;\npub fn f() { let _ = s::fs::read(\"a\"); }\n",
            None,
        ),
        (
            "c02_extern_crate_std_alias",
            "extern crate std as s;\npub fn f() { let _ = s::fs::read(\"a\"); }\n",
            None,
        ),
        (
            "c03_non_cfg_test_mod_tests",
            "pub mod tests;\n",
            Some(("src/tests.rs", "pub fn t() { let _ = std::fs::read(\"a\"); }\n")),
        ),
    ];

    for (label, lib_rs, extra_file) in cases {
        let dir = setup_fast_fixture(&CriticalOpts {
            core_lib_rs: lib_rs,
            extra_core_file: *extra_file,
            ..default_opts()
        })?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(1) || !has_finding(&rep, "SR-C-PURE-CORE", "error") {
            return Err(format!("pure-core `{label}` expected SR-C-PURE-CORE:\n{rep}").into());
        }
    }

    let c04_dir = setup_fast_fixture(&CriticalOpts {
        core_lib_rs: "#[cfg_attr(all(), path = \"../sneaky/io.rs\")]\npub mod sneaky;\n",
        extra_core_file: Some(("sneaky/io.rs", "pub fn f() { let _ = std::fs::read(\"a\"); }\n")),
        ..default_opts()
    })?;
    let (c04_code, c04_rep) = run_strict_json(c04_dir.path(), &["fast"], None)?;
    if c04_code != Some(1) {
        return Err(format!("c04_cfg_attr_path expected exit 1:\n{c04_rep}").into());
    }
    assert_pure_core_rel_file(&c04_rep, "crates/domain-dir/sneaky/io.rs")
}

#[test]
fn anti_cheat_gate2_reject_regressions() -> TestResult {
    let cases: &[(&str, &str)] = &[
        (
            "c05_raw_const_admit",
            "fn admit() {}\npub fn f() -> *const u8 { let val = 1_u8; &raw const *{ admit(); &val } }\n",
        ),
        (
            "c05_raw_const_assume",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let val = 1_u8; let _p = &raw const *{ kani::assume(false); &val }; }\n}\n",
        ),
        (
            "c06_method_call_ok",
            "#[cfg(kani)]\nmod m {\n    struct S;\n    impl S { fn ok(&self, _v: u8) -> bool { true } }\n    #[kani::proof]\n    fn p() { let s = S; let a: u8 = kani::any(); kani::assume(s.ok(a)); }\n}\n",
        ),
        (
            "c06_method_call_is_power_of_two",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume(a.is_power_of_two()); }\n}\n",
        ),
        (
            "c07_block_true",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume({ let _unused = a; true }); }\n}\n",
        ),
        (
            "c07_if_true_else",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume(if true { true } else { a > 0 }); }\n}\n",
        ),
        (
            "c07_match_wildcard_true",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume(match a { _ => true }); }\n}\n",
        ),
        (
            "c07_macro_or",
            "#[cfg(kani)]\nmod m {\n    macro_rules! always_true { () => { true }; }\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume(always_true!() || a > 0); }\n}\n",
        ),
        (
            "c07_xor_self_zero",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); kani::assume((a ^ a) == 0); }\n}\n",
        ),
        (
            "c09_bare_assume_alias",
            "#[cfg(kani)]\nmod m {\n    use kani::assume;\n    #[kani::proof]\n    fn p() { let a: u8 = kani::any(); assume(a > 0); }\n}\n",
        ),
        (
            "c10_concrete_struct_field",
            "#[cfg(kani)]\nmod m {\n    struct S { x: u8, y: u8 }\n    #[kani::proof]\n    fn p() { let s = S { x: kani::any(), y: 1 }; kani::assume(s.y > 0); }\n}\n",
        ),
    ];

    for (label, src) in cases {
        let dir = setup_fast_fixture(&CriticalOpts {
            core_lib_rs: src,
            ..default_opts()
        })?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(1) || !has_finding(&rep, "SR-C-PROOF-CHEAT", "error") {
            return Err(format!("case `{label}` expected SR-C-PROOF-CHEAT:\n{rep}").into());
        }
    }
    Ok(())
}

#[test]
fn anti_cheat_gate2_positive_and_boundary_cases() -> TestResult {
    let cases: &[(&str, &str)] = &[
        (
            "c08_nested_helper_inside_proof",
            "#[cfg(kani)]\nmod m {\n    #[kani::proof]\n    fn p() {\n        fn inner(x: u8) {\n            kani::assume(x > 0);\n        }\n        let a: u8 = kani::any();\n        inner(a);\n    }\n}\n",
        ),
        (
            "c08_cfg_kani_trait_default_method",
            "#[cfg(kani)]\ntrait T {\n    fn m(x: u8) {\n        kani::assume(x > 0);\n    }\n}\n",
        ),
        (
            "c09_use_kani_any_alias",
            "#[cfg(kani)]\nmod m {\n    use kani::any;\n    #[kani::proof]\n    fn p() {\n        let a: u8 = any();\n        kani::assume(a > 0);\n    }\n}\n",
        ),
        (
            "c10_symbolic_struct_field",
            "#[cfg(kani)]\nmod m {\n    struct S { x: u8, y: u8 }\n    #[kani::proof]\n    fn p() {\n        let s = S { x: kani::any(), y: 1 };\n        kani::assume(s.x > 0);\n    }\n}\n",
        ),
    ];

    for (label, src) in cases {
        let dir = setup_fast_fixture(&CriticalOpts {
            core_lib_rs: src,
            ..default_opts()
        })?;
        let (code, rep) = run_strict_json(dir.path(), &["fast"], None)?;
        if code != Some(0) || has_any_rule(&rep, "SR-C-PROOF-CHEAT") {
            return Err(format!("positive case `{label}` expected pass with 0 SR-C-PROOF-CHEAT:\n{rep}").into());
        }
    }
    Ok(())
}

#[test]
fn verus_zero_verified_regression() -> TestResult {
    let ok_bolero = build_mock_cargo_bolero(0)?;
    let zero_verus = build_mock_verus(0, "verification results:: 0 verified, 0 errors\n")?;
    let path_zero = prepend_paths(&[ok_bolero.path(), zero_verus.path()]);

    let dir = setup_critical_fixture(&CriticalOpts {
        backend: "verus",
        core_lib_rs: concat!(
            "macro_rules! verus {\n",
            "    ($($t:tt)*) => {};\n",
            "}\n",
            "verus! { proof fn p() {} }\n",
            "pub fn add_checked(left: u8, right: u8) -> Option<u8> { left.checked_add(right) }\n",
        ),
        ..default_opts()
    })?;

    let (code, rep) = run_strict_json(dir.path(), &["verify", "--base", "HEAD"], Some(&path_zero))?;
    if code != Some(1) || !has_finding(&rep, "SR-C-PROOF-FAIL", "error") {
        return Err(format!("verus 0 verified must fail with SR-C-PROOF-FAIL:\n{rep}").into());
    }
    let rec = rep.get("receipt").ok_or("missing verus receipt")?;
    assert_receipt_fields(
        rec,
        &ExpectedReceipt {
            assurance: "critical",
            backend: "verus",
            status: "fail",
            checked: 0,
            cheats: 0,
        },
    )
}

fn assert_pure_core_rel_file(report: &Value, expected_suffix: &str) -> TestResult {
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("missing findings array")?;
    let matching: Vec<&str> = findings
        .iter()
        .filter(|item| {
            item.get("rule").and_then(Value::as_str) == Some("SR-C-PURE-CORE")
                && item.get("severity").and_then(Value::as_str) == Some("error")
        })
        .filter_map(|item| item.get("file").and_then(Value::as_str))
        .collect();
    if matching.is_empty() {
        return Err(format!("expected SR-C-PURE-CORE finding with file path:\n{report}").into());
    }
    for file_path in matching {
        if file_path.starts_with("\\\\?\\")
            || Path::new(file_path).is_absolute()
            || !file_path.ends_with(expected_suffix)
        {
            return Err(format!(
                "expected relative finding file ending with `{expected_suffix}`, got `{file_path}`"
            )
            .into());
        }
    }
    Ok(())
}

fn default_opts() -> CriticalOpts<'static> {
    CriticalOpts {
        assurance: "critical",
        backend: "kani",
        core_crates: &["pure-domain"],
        allow_missing_tool: false,
        core_lib_rs: CLEAN_CORE_LIB,
        extra_core_deps: "",
        extra_ws_deps: "",
        extra_core_file: None,
        shell_lib_rs: None,
        include_shell_crate: false,
        include_cap_std_stub: false,
        core_dir_name: "domain-dir",
    }
}

fn setup_fast_fixture(opts: &CriticalOpts<'_>) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    write_root_files(tmp.path(), opts)?;
    write_stub_crates(tmp.path(), opts)?;
    write_core_and_shell_crates(tmp.path(), opts)?;
    Ok(tmp)
}

fn setup_critical_fixture(opts: &CriticalOpts<'_>) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    write_root_files(tmp.path(), opts)?;
    write_stub_crates(tmp.path(), opts)?;
    write_core_and_shell_crates(tmp.path(), opts)?;
    lock_and_commit_fixture(tmp.path())?;
    Ok(tmp)
}

fn write_root_files(dir: &Path, opts: &CriticalOpts<'_>) -> TestResult {
    let quoted_core: Vec<String> = opts
        .core_crates
        .iter()
        .map(|crate_name| format!("\"{crate_name}\""))
        .collect();
    let strict_toml = format!(
        "schema = 1\nassurance = \"{}\"\nmin_publish_age_days = 7\n\n[proof]\nbackend = \"{}\"\ncore_crates = [{}]\nallow_missing_tool = {}\n\n[hardened]\nrequire_bolero = false\nrequire_no_panic = false\n\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.80\n\n[paths]\nbuilder_writable = [\"crates/*/src/**\"]\nbuilder_never = [\"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\"]\nprotected = [\"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/Cargo.toml\", \"Cargo.toml\", \"Cargo.lock\", \"clippy.toml\", \"rust-toolchain.toml\", \"strict-rust.*\", \"spec/**\", \"review/**\"]\n\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n\n[agents]\nenabled = [\"claude\"]\n",
        opts.assurance,
        opts.backend,
        quoted_core.join(", "),
        opts.allow_missing_tool
    );

    let root_manifest = if opts.extra_ws_deps.is_empty() {
        ROOT_CARGO_TOML.to_owned()
    } else {
        format!("{ROOT_CARGO_TOML}\n[workspace.dependencies]\n{}", opts.extra_ws_deps)
    };
    write_file(dir, "Cargo.toml", &root_manifest)?;
    write_file(dir, "rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\ncomponents = [\"clippy\", \"rustfmt\"]\n")?;
    write_file(dir, "clippy.toml", "future-size-threshold = 2048\nallow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-panic-in-tests = true\nallow-indexing-slicing-in-tests = true\ndisallowed-methods = []\ndisallowed-types = []\n")?;
    write_file(dir, "strict-rust.toml", &strict_toml)?;
    write_file(dir, "spec/behaviour.md", "## SR-001: Checked addition\nGiven u8::MAX and 1\nWhen added\nThen returns None\n")
}

fn write_stub_crates(dir: &Path, opts: &CriticalOpts<'_>) -> TestResult {
    write_file(dir, "crates/bolero/Cargo.toml", "[package]\nname = \"bolero\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")?;
    write_file(dir, "crates/bolero/src/lib.rs", BOLERO_STUB_LIB)?;
    write_file(dir, "crates/kani/Cargo.toml", "[package]\nname = \"kani\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")?;
    write_file(dir, "crates/kani/src/lib.rs", KANI_STUB_LIB)?;
    if opts.include_shell_crate {
        write_file(dir, "crates/app-shell/Cargo.toml", "[package]\nname = \"app-shell\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n")?;
        write_file(
            dir,
            "crates/app-shell/src/lib.rs",
            opts.shell_lib_rs.unwrap_or("pub fn shell_ok() -> u8 { 1 }\n"),
        )?;
    }
    if opts.include_cap_std_stub {
        write_file(
            dir,
            "crates/cap-std/Cargo.toml",
            "[package]\nname = \"cap-std\"\nversion = \"3.0.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n",
        )?;
        write_file(dir, "crates/cap-std/src/lib.rs", "pub struct Dir;\n")?;
    }
    Ok(())
}

fn write_core_and_shell_crates(dir: &Path, opts: &CriticalOpts<'_>) -> TestResult {
    let core_dir = format!("crates/{}", opts.core_dir_name);
    let mut core_manifest = String::from("[package]\nname = \"pure-domain\"\nversion = \"0.1.0\"\nedition.workspace = true\nrust-version.workspace = true\nlicense.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n");
    if !opts.extra_core_deps.trim_start().starts_with('[') {
        core_manifest.push_str(opts.extra_core_deps);
    }
    core_manifest.push_str("\n[dev-dependencies]\nbolero = { path = \"../bolero\" }\nkani = { path = \"../kani\" }\n");
    if opts.extra_core_deps.trim_start().starts_with('[') {
        core_manifest.push('\n');
        core_manifest.push_str(opts.extra_core_deps);
    }

    write_file(dir, &format!("{core_dir}/Cargo.toml"), &core_manifest)?;
    write_file(dir, &format!("{core_dir}/src/lib.rs"), opts.core_lib_rs)?;
    write_file(dir, &format!("{core_dir}/tests/behaviour.rs"), CLEAN_BEHAVIOUR_RS)?;
    if let Some((rel, content)) = opts.extra_core_file {
        write_file(dir, &format!("{core_dir}/{rel}"), content)?;
    }

    let spec_hash = sha256_file_normalized(&dir.join("spec/behaviour.md"))?;
    let spec_rev = json!({
        "schema": 1, "kind": "spec", "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-author", "fresh_session": true },
        "spec_file": "spec/behaviour.md", "spec_hash": spec_hash,
        "scenarios": [{ "id": "SR-001", "ok": true, "notes": "concrete postcondition" }], "problems": []
    });
    write_file(dir, "review/spec-001.json", &serde_json::to_string_pretty(&spec_rev)?)?;

    let beh_rel = format!("{core_dir}/tests/behaviour.rs");
    let beh_hash = sha256_file_normalized(&dir.join(&beh_rel))?;
    let test_rev = json!({
        "schema": 1, "verdict": "pass",
        "reviewer": { "tool": "claude", "model": "same-as-verifier", "fresh_session": true },
        "files": { beh_rel: beh_hash },
        "scenarios": [{ "id": "SR-001", "tests": ["behaviour::sr_001_bolero_add"], "ok": true }],
        "problems": [], "equivalent_mutants": []
    });
    write_file(dir, "review/2026-12-25-001.json", &serde_json::to_string_pretty(&test_rev)?)
}

fn lock_and_commit_fixture(dir: &Path) -> TestResult {
    let lock_out = Command::cargo_bin("strict-check")?
        .current_dir(dir)
        .args(["lock", "--format", "json"])
        .output()?;
    if !lock_out.status.success() {
        return Err(format!("strict-check lock failed:\n{}", String::from_utf8_lossy(&lock_out.stdout)).into());
    }
    run_ok_cmd(dir, "git", &["init"])?;
    run_ok_cmd(dir, "git", &["config", "user.name", "Critical Tester"])?;
    run_ok_cmd(dir, "git", &["config", "user.email", "critical@example.invalid"])?;
    run_ok_cmd(dir, "git", &["config", "core.autocrlf", "false"])?;
    run_ok_cmd(dir, "git", &["add", "."])?;
    run_ok_cmd(dir, "git", &["commit", "-m", "locked critical fixture"])
}

fn build_mock_cargo_bolero(exit_code: i32) -> Result<TempDir, Box<dyn std::error::Error>> {
    let template = r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("cargo-bolero 0.13.0-mock");
        std::process::exit(0);
    }
    if __EXIT__ == 0 {
        println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
    }
    std::process::exit(__EXIT__);
}
"#;
    compile_mock_exe("cargo-bolero", &template.replace("__EXIT__", &exit_code.to_string()))
}

fn build_mock_cargo_kani(exit_code: i32, stdout_body: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let template = r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("cargo-kani 0.57.0-mock");
        std::process::exit(0);
    }
    if !args.windows(2).any(|pair| pair[0] == "-p" && pair[1] == "pure-domain") {
        eprintln!("expected -p pure-domain, got {args:?}");
        std::process::exit(2);
    }
    print!("__BODY__");
    std::process::exit(__EXIT__);
}
"#;
    let src = template
        .replace("__BODY__", &stdout_body.replace('\n', "\\n"))
        .replace("__EXIT__", &exit_code.to_string());
    compile_mock_exe("cargo-kani", &src)
}

fn build_mock_verus(exit_code: i32, stdout_body: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let template = r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("Verus 0.1.0-mock");
        std::process::exit(0);
    }
    let has_entry = args.iter().any(|arg| arg.ends_with("lib.rs"));
    if !has_entry {
        eprintln!("expected lib.rs entry target, got {args:?}");
        std::process::exit(2);
    }
    print!("__BODY__");
    std::process::exit(__EXIT__);
}
"#;
    let src = template
        .replace("__BODY__", &stdout_body.replace('\n', "\\n"))
        .replace("__EXIT__", &exit_code.to_string());
    compile_mock_exe("verus", &src)
}

fn compile_mock_exe(base_name: &str, src: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let src_path = dir.path().join(format!("{base_name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_owned()
    };
    let bin_path = dir.path().join(exe_name);
    fs::write(&src_path, src)?;
    let out = StdCommand::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "failed to compile mock {base_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(dir)
}

fn prepend_paths(dirs: &[&Path]) -> OsString {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut joined = OsString::new();
    for (idx, dir) in dirs.iter().enumerate() {
        if idx > 0 {
            joined.push(sep);
        }
        joined.push(dir.as_os_str());
    }
    if let Some(existing) = env::var_os("PATH") {
        joined.push(sep);
        joined.push(existing);
    }
    joined
}

struct ExpectedReceipt<'a> {
    assurance: &'a str,
    backend: &'a str,
    status: &'a str,
    checked: u64,
    cheats: u64,
}

fn assert_receipt_fields(rec: &Value, expected: &ExpectedReceipt<'_>) -> TestResult {
    let got_a = rec.get("assurance").and_then(Value::as_str);
    let got_b = rec.get("proof_backend").and_then(Value::as_str);
    let got_s = rec.get("proof_status").and_then(Value::as_str);
    let got_c = rec.get("proofs_checked").and_then(Value::as_u64);
    let got_h = rec.get("proof_cheats_found").and_then(Value::as_u64);
    if got_a != Some(expected.assurance)
        || got_b != Some(expected.backend)
        || got_s != Some(expected.status)
        || got_c != Some(expected.checked)
        || got_h != Some(expected.cheats)
    {
        return Err(format!(
            "receipt mismatch: expected ({}, {}, {}, {}, {}), got:\n{rec}",
            expected.assurance, expected.backend, expected.status, expected.checked, expected.cheats
        )
        .into());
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
    let (code, stdout, stderr) = run_strict_raw(dir, args, "json", override_path)?;
    let value: Value = serde_json::from_slice(&stdout).map_err(|err| {
        format!(
            "invalid JSON for {:?} (code {code:?}): {err}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    })?;
    Ok((code, value))
}

fn run_strict_text(
    dir: &Path,
    args: &[&str],
    override_path: Option<&OsString>,
) -> Result<String, Box<dyn std::error::Error>> {
    let (code, stdout, _) = run_strict_raw(dir, args, "text", override_path)?;
    if code != Some(0) {
        return Err(format!(
            "strict-check {:?} text failed (code {code:?}): {}",
            args,
            String::from_utf8_lossy(&stdout)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn run_strict_raw(
    dir: &Path,
    args: &[&str],
    format: &str,
    override_path: Option<&OsString>,
) -> Result<RawRunOutput, Box<dyn std::error::Error>> {
    let mut cmd = Command::cargo_bin("strict-check")?;
    cmd.current_dir(dir).args(args).args(["--format", format]);
    if let Some(path_val) = override_path {
        cmd.env("PATH", path_val);
    }
    let output = cmd.output()?;
    Ok((output.status.code(), output.stdout, output.stderr))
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
