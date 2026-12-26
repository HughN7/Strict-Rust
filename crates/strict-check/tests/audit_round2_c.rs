use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use strict_check::config::load_config;
use strict_check::env_scrub::scrub_env_pairs;
use strict_check::output::Severity;
use strict_check::proof::{ProofGateReq, anti_cheat, pure_core, verify_proof_gates};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CRIT_ROOT_CARGO: &str = r#"[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.97"
license = "MIT"
"#;

const CRIT_TOML: &str = r#"schema = 1
assurance = "critical"
min_publish_age_days = 7

[proof]
backend = "none"
core_crates = ["core"]
allow_missing_tool = false

[mutation]
unresolved_survivors_max = 0
score_soft_floor = 0.8

[paths]
builder_writable = ["crates/*/src/**"]
builder_never = []
protected = []

[catalog]
runtime = []
dev = []
proc_macro = []

[agents]
enabled = []
"#;

#[test]
fn c01_to_c05_and_c08_anti_cheat_bypasses_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let src = r#"
use fake::admit;
use fake::assume as my_assume;

#[cfg(not(kani))]
fn disabled_when_kani() {}

#[verifier(external_body)]
fn ext_body() {}

verus! {
    assume_specification [target_fn](x: u8);
}

macro_rules! hide_assume {
    ($cond:expr) => {
        kani::assume($cond);
    };
}

#[cfg(kani)]
pub fn pub_helper_assume(val: u8) {
    kani::assume(val > 0);
}

#[cfg(kani)]
fn uncalled_helper_assume(val: u8) {
    kani::assume(val > 0);
}

struct Dummy;
trait DummyTrait {
    fn admit();
    fn tr_macro() {
        some_macro! { admit(); }
    }
}
impl DummyTrait for Dummy {
    fn admit() {}
}
impl Dummy {
    some_macro! { kani::assume(false); }
}

pub fn fn_ptrs_and_ufcs() {
    let _f1 = fake::admit;
    let _f2 = fake::assume;
    <Dummy as DummyTrait>::admit();
    let _ = my_assume;
    let _ = admit;
}

#[kani::proof]
fn contradiction_checks() {
    let val: u8 = kani::any();
    kani::assume(val > 10 && val < 5);
    let flag: bool = kani::any();
    kani::assume(flag && !flag);
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let findings = anti_cheat::scan_anti_cheat(root);
    let required = [
        "importing `admit`",
        "aliasing `assume`",
        "non-call reference to `fake::admit`",
        "non-call reference to `fake::assume`",
        "UFCS call to `DummyTrait::admit`",
        "external_body",
        "assume_specification",
        "cfg(...not(kani)...)",
        "pub_helper_assume",
        "uncalled_helper_assume",
        "macro",
        "constant or vacuous",
    ];
    assert_rule_messages(&findings, "SR-C-PROOF-CHEAT", &required)
}

#[test]
fn c04_deeply_nested_expression_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let opens = "(".repeat(75);
    let closes = ")".repeat(75);
    let code = format!("pub fn deep() -> u8 {{ {opens}1u8{closes} }}\n");
    write_file(root, "crates/core/src/lib.rs", &code)?;
    let findings = anti_cheat::scan_anti_cheat(root);
    if !findings.iter().any(|finding| {
        finding.rule == "SR-C-PROOF-CHEAT" && finding.message.contains("depth")
    }) {
        return Err(format!("expected depth fail-closed finding, got: {findings:#?}").into());
    }
    Ok(())
}

#[test]
fn c06_c09_c10_c11_pure_core_manifest_macros_and_transitive_deps() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    let root_cargo = format!(
        "{CRIT_ROOT_CARGO}\n[patch.crates-io]\nserde = {{ path = \"vendor/serde\" }}\n"
    );
    write_file(root, "Cargo.toml", &root_cargo)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        r#"[package]
name = "core"
version = "0.1.0"
edition = "2024"

[lib]
path = "custom_lib.rs"

[[bin]]
name = "core-bin"
path = "custom_bin.rs"

[dependencies]
helper = "0.1.0"
"#,
    )?;
    write_file(
        root,
        "Cargo.lock",
        r#"version = 4

[[package]]
name = "core"
version = "0.1.0"
dependencies = ["helper"]

[[package]]
name = "helper"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["libc"]

[[package]]
name = "libc"
version = "0.2.191"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )?;
    write_file(
        root,
        "crates/core/custom_lib.rs",
        r#"
use std::*;
use std::os;
pub fn f() {
    println!("leak");
    let _s = include_str!("data.txt");
    evil_mac!(mod hidden; include!("x.rs"); std::$path);
}
"#,
    )?;
    write_file(
        root,
        "crates/core/custom_bin.rs",
        "pub fn main() { let _ = std::fs::read(\"x\"); }\n",
    )?;
    write_file(
        root,
        "crates/core/src/bin/sneaky.rs",
        "pub fn main() { let _ = std::time::SystemTime::now(); }\n",
    )?;

    let cfg = load_config(root)?;
    let findings = pure_core::check_pure_core(root, &cfg);
    let required = [
        "[patch]",
        "transitively depends on forbidden I/O/system crate `libc`",
        "custom_lib.rs",
        "println!",
        "include_str!",
        "mod <name>;",
        "include",
        "custom_bin.rs",
        "src/bin/sneaky.rs",
    ];
    assert_rule_messages(&findings, "SR-C-PURE-CORE", &required)
}

#[test]
fn c13_ci_fail_closed_and_pure_core_error_forces_fail_status() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "crates/core/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;

    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let mut findings = Vec::new();
    let req = ProofGateReq {
        root,
        config: Some(&cfg),
        env: &env,
        ci: true,
    };
    let summary = verify_proof_gates(&req, &mut findings);
    if summary.status != "fail"
        || !findings.iter().any(|finding| {
            finding.rule == "SR-C-TOOL-MISSING" && matches!(finding.severity, Severity::Error)
        })
    {
        return Err(format!("expected CI fail-closed for backend=none: {summary:?}, {findings:#?}").into());
    }

    let allow_missing_cfg = CRIT_TOML
        .replace("backend = \"none\"", "backend = \"kani\"")
        .replace("allow_missing_tool = false", "allow_missing_tool = true");
    write_file(root, "strict-rust.toml", &allow_missing_cfg)?;
    let cfg_kani = load_config(root)?;
    let empty_bin = tempfile::tempdir()?;
    let empty_env = scrub_env_pairs(
        &[(std::ffi::OsString::from("PATH"), empty_bin.path().as_os_str().to_os_string())],
        None,
    );
    let mut kani_findings = Vec::new();
    let kani_req = ProofGateReq { root, config: Some(&cfg_kani), env: &empty_env, ci: true };
    let kani_summary = verify_proof_gates(&kani_req, &mut kani_findings);
    if kani_summary.status != "tool-missing"
        || !kani_findings.iter().any(|finding| {
            finding.rule == "SR-C-TOOL-MISSING" && matches!(finding.severity, Severity::Error)
        })
    {
        return Err(format!("expected CI fail-closed even with allow_missing_tool=true: {kani_summary:?}, {kani_findings:#?}").into());
    }

    // Pure-core error must force proof_status = "fail" even when anti-cheat finds 0 cheats
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(
        root,
        "crates/core/src/lib.rs",
        "pub fn leak() { let _ = std::fs::read(\"x\"); }\n",
    )?;
    let cfg_leak = load_config(root)?;
    let mut leak_findings = Vec::new();
    let leak_req = ProofGateReq {
        root,
        config: Some(&cfg_leak),
        env: &env,
        ci: false,
    };
    let leak_summary = verify_proof_gates(&leak_req, &mut leak_findings);
    if leak_summary.status != "fail" || leak_summary.cheats_found != 0 {
        return Err(format!(
            "expected pure_core error to force status=fail with 0 cheats: {leak_summary:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn c07_stderr_spoof_kani_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let bin_dir = tempfile::tempdir()?;
    setup_minimal_critical_crate(root)?;
    build_mock_exe(
        bin_dir.path(),
        "cargo-kani",
        "fn main() { if std::env::args().any(|a| a == \"--version\") { println!(\"cargo-kani 0.56.0\"); return; } eprintln!(\"VERIFICATION:- SUCCESSFUL\"); }\n",
    )?;
    let env = env_with_bin_dir(bin_dir.path());
    write_file(
        root,
        "strict-rust.toml",
        &CRIT_TOML.replace("backend = \"none\"", "backend = \"kani\""),
    )?;
    let cfg = load_config(root)?;
    let mut findings = Vec::new();
    let req = ProofGateReq { root, config: Some(&cfg), env: &env, ci: true };
    let sum = verify_proof_gates(&req, &mut findings);
    if sum.status != "fail" {
        return Err(format!("stderr-spoofed kani must fail: {sum:?}, {findings:#?}").into());
    }
    Ok(())
}

#[test]
fn c12_verus_duplicate_and_stderr_summary_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let bin_dir = tempfile::tempdir()?;
    setup_minimal_critical_crate(root)?;
    write_file(
        root,
        "strict-rust.toml",
        &CRIT_TOML.replace("backend = \"none\"", "backend = \"verus\""),
    )?;
    let env = env_with_bin_dir(bin_dir.path());
    let cfg = load_config(root)?;
    let req = ProofGateReq { root, config: Some(&cfg), env: &env, ci: true };

    build_mock_exe(
        bin_dir.path(),
        "verus",
        "fn main() { if std::env::args().any(|a| a == \"--version\") { println!(\"Verus 0.1.0\"); return; } println!(\"verification results:: 1 verified, 0 errors\"); println!(\"verification results:: 0 verified, 1 errors\"); }\n",
    )?;
    let mut dup_findings = Vec::new();
    let dup_sum = verify_proof_gates(&req, &mut dup_findings);
    if dup_sum.status != "fail" {
        return Err(format!("duplicate summary verus must fail: {dup_sum:?}, {dup_findings:#?}").into());
    }

    build_mock_exe(
        bin_dir.path(),
        "verus",
        "fn main() { if std::env::args().any(|a| a == \"--version\") { println!(\"Verus 0.1.0\"); return; } eprintln!(\"verification results:: 1 verified, 0 errors\"); }\n",
    )?;
    let mut err_findings = Vec::new();
    let err_sum = verify_proof_gates(&req, &mut err_findings);
    if err_sum.status != "fail" {
        return Err(format!("stderr-spoofed verus must fail: {err_sum:?}, {err_findings:#?}").into());
    }
    Ok(())
}

fn setup_minimal_critical_crate(root: &Path) -> TestResult {
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "crates/core/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")
}

fn env_with_bin_dir(bin_dir: &Path) -> strict_check::env_scrub::ScrubbedEnv {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let path_var = format!(
        "{}{}{}",
        bin_dir.display(),
        sep,
        std::env::var("PATH").unwrap_or_else(|_| String::new())
    );
    scrub_env_pairs(
        &[(
            std::ffi::OsString::from("PATH"),
            std::ffi::OsString::from(path_var),
        )],
        None,
    )
}

fn build_mock_exe(out_dir: &Path, name: &str, source: &str) -> TestResult {
    let src_path = out_dir.join(format!("{name}.rs"));
    fs::write(&src_path, source)?;
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let status = StdCommand::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(out_dir.join(exe_name))
        .status()?;
    if !status.success() {
        return Err(format!("rustc failed to compile mock {name}").into());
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

fn assert_rule_messages(
    findings: &[strict_check::output::Finding],
    rule: &str,
    needles: &[&str],
) -> TestResult {
    for needle in needles {
        let matched = findings.iter().any(|finding| {
            finding.rule == rule
                && (finding.message.contains(needle)
                    || finding.file.as_deref().is_some_and(|file| file.contains(needle)))
        });
        if !matched {
            return Err(format!("missing {rule} matching `{needle}`; got: {findings:#?}").into());
        }
    }
    Ok(())
}
