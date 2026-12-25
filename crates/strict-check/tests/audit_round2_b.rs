use std::fs;
use std::path::Path;

use strict_check::config::load_config;
use strict_check::env_scrub::scrub_env_pairs;
use strict_check::hardened::run_hardened_gates;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HARDENED_ROOT_CARGO: &str = r#"[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.97"
license = "MIT"
"#;

const HARDENED_TOML: &str = r#"schema = 1
assurance = "hardened"
min_publish_age_days = 7

[hardened]
require_bolero = false
require_no_panic = false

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
fn h_02_and_h_03_profile_release_validation_unknown_fields_and_ci_fail_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let bad_toml = format!("{HARDENED_TOML}\nextra_unknown_field = true\n");
    write_file(root, "strict-rust.toml", &bad_toml)?;
    if load_config(root).is_ok() {
        return Err("strict-rust.toml must reject unknown fields".into());
    }

    write_file(root, "strict-rust.toml", HARDENED_TOML)?;
    let bad_cargo = format!(
        "{HARDENED_ROOT_CARGO}\n[profile.release]\npanic = \"abort\"\nopt-level = 0\ndebug-assertions = true\n"
    );
    write_file(root, "Cargo.toml", &bad_cargo)?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "crates/app/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let summary = run_hardened_gates(root, &cfg, &env, true);
    let np_errors = summary
        .findings
        .iter()
        .filter(|finding| finding.rule == "SR-H-NO-PANIC" && matches!(finding.severity, strict_check::output::Severity::Error))
        .count();
    if np_errors < 4 {
        return Err(format!("expected >= 4 SR-H-NO-PANIC errors (profile + CI unconfigured), got {np_errors}: {:?}", summary.findings).into());
    }
    if summary.bolero_status != "fail" {
        return Err(format!("expected bolero_status=fail, got {}", summary.bolero_status).into());
    }
    Ok(())
}

#[test]
fn h_04_bolero_shadowing_ignore_cfg_missing_runner_and_zero_iters_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", HARDENED_TOML)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(root, "crates/app/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;
    let evil_tests = r#"
mod bolero {
    pub fn fake() {}
}
macro_rules! check { () => {}; }

#[test]
#[ignore]
fn sr_001_ignored() {
    bolero::check!().for_each(|_val| {});
}

#[test]
#[cfg(any())]
fn sr_002_cfg_off() {
    bolero::check!().for_each(|_val| {});
}

#[test]
fn sr_003_no_runner() {
    let _builder = bolero::check!();
}

#[test]
fn sr_004_zero_iters_and_dead_branch() {
    if false {
        bolero::check!().with_iterations(0).for_each(|_val| {});
    }
}
"#;
    write_file(root, "crates/app/tests/behaviour.rs", evil_tests)?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let summary = run_hardened_gates(root, &cfg, &env, false);
    let bolero_errs = summary
        .findings
        .iter()
        .filter(|finding| finding.rule == "SR-H-BOLERO" && matches!(finding.severity, strict_check::output::Severity::Error))
        .count();
    if bolero_errs < 6 {
        return Err(format!("expected >= 6 SR-H-BOLERO errors, got {bolero_errs}: {:?}", summary.findings).into());
    }
    Ok(())
}

#[test]
fn h_05_no_panic_cfg_bare_without_use_dummy_and_missing_dep_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace(
        "require_no_panic = false",
        "require_no_panic = true\nno_panic_crates = [\"missing-dep\"]",
    );
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        "crates/missing-dep/Cargo.toml",
        "[package]\nname = \"missing-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "crates/missing-dep/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "#[cfg(debug_assertions)]\n#[no_panic::no_panic]\npub fn gated() -> u8 { 1 }\n\n#[no_panic]\npub fn bare_unimported() -> u8 { 1 }\n\n#[no_panic::no_panic]\nfn _dummy() {}\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let summary = run_hardened_gates(root, &cfg, &env, false);
    if !summary.findings.iter().any(|finding| finding.rule == "SR-H-NO-PANIC" && finding.message.contains("does not declare")) {
        return Err(format!("expected missing dep error for no_panic_crates: {:?}", summary.findings).into());
    }

    let cfg_app = HARDENED_TOML.replace(
        "require_no_panic = false",
        "require_no_panic = true\nno_panic_crates = [\"app\"]",
    );
    write_file(root, "strict-rust.toml", &cfg_app)?;
    let cfg2 = load_config(root)?;
    let summary2 = run_hardened_gates(root, &cfg2, &env, false);
    if !summary2.findings.iter().any(|finding| finding.rule == "SR-H-NO-PANIC" && finding.message.contains("zero unconditional non-dummy")) {
        return Err(format!("expected zero unconditional non-dummy #[no_panic] error: {:?}", summary2.findings).into());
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
