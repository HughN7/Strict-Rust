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

#[test]
fn r2_s2_01_to_07_hardened_round2_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    let cargo = format!(
        "{HARDENED_ROOT_CARGO}\n[profile.release.package.app]\ndebug-assertions = true\n"
    );
    write_file(root, "Cargo.toml", &cargo)?;
    write_file(root, ".cargo/config.toml", "[build]\nrustflags = [\"-C\", \"opt-level=0\"]\n")?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "use other::noop as no_panic;\n#[no_panic::no_panic]\npub fn body_cfg(x: u8) -> u8 { #[cfg(not(test))] panic!(); x }\n#[no_panic::no_panic]\npub fn gen_only<T>(val: T) -> T { val }\n",
    )?;
    write_file(
        root,
        "crates/app/tests/behaviour.rs",
        "use bolero::check as fuzz;\nmacro_rules! fuzz { () => {}; }\n#[test]\nfn t() { #[cfg(false)] { fuzz!().for_each(|_v| {}); } }\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    let required = [
        "local path override",
        "release.package.app",
        "rustflags",
        "shadowing `no_panic`",
        "contains `#[cfg]`",
        "macro_rules!",
        "contains `#[cfg]` or `#[cfg_attr]`",
    ];
    assert_contains_all(&sum.findings, &required)?;
    // R2-S2-07: unconfigured + ci=true must return status "fail", not "unconfigured"
    let empty_tmp = tempfile::tempdir()?;
    write_file(empty_tmp.path(), "strict-rust.toml", HARDENED_TOML)?;
    write_file(empty_tmp.path(), "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(empty_tmp.path(), "crates/app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    write_file(empty_tmp.path(), "crates/app/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;
    let empty_cfg = load_config(empty_tmp.path())?;
    let empty_sum = run_hardened_gates(empty_tmp.path(), &empty_cfg, &env, true);
    if empty_sum.no_panic_status != "fail" {
        return Err(format!("R2-S2-07 expected no_panic_status=fail in CI, got {}", empty_sum.no_panic_status).into());
    }
    Ok(())
}

#[test]
fn r3_s2_01_to_05_hardened_round3_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"-C\", \"debug-assertions\"]\n[env]\nCARGO_PROFILE_RELEASE_OPT_LEVEL = \"0\"\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        "extern crate other as no_panic;\n#[cfg(any())]\npub fn dead_wrap() { #[no_panic::no_panic] pub fn never() -> i32 { 1 } }\npub struct Boxed<T>(pub T);\nimpl<T> Boxed<T> { #[no_panic::no_panic] pub fn uninst() -> i32 { 1 } }\n",
    )?;
    write_file(
        root,
        "crates/app/tests/behaviour.rs",
        "use my_crate::fake::bolero;\nextern crate fake as bolero;\n#[cfg(any())]\nfn dead_wrap() { #[test] fn skipped() { bolero::check!().for_each(|_v| {}); } }\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    let required = [
        "rustflags override weakens",
        "CARGO_PROFILE_RELEASE_OPT_LEVEL",
        "extern crate ... as ...",
        "zero unconditional non-dummy",
        "aliasing `bolero`",
        "extern crate ... as bolero",
        "#[ignore]` or `#[cfg(...)]",
    ];
    assert_contains_all(&sum.findings, &required)
}

#[test]
fn r4_s2_01_to_04_hardened_round4_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--codegen=panic=abort\"]\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "#[cfg(false)]\n#[path = \"fake_bolero.rs\"]\nmod fake_bolero;\n",
            "pub fn gen_outer<T>() { #[no_panic::no_panic] pub fn inner() {} }\n",
            "pub fn arm_wrap() { match () { #[cfg(false)] () => { #[no_panic::no_panic] pub fn dead() { let _ = 1; } }, _ => {} } }\n",
            "pub struct Foo;\nimpl Foo { #[cfg(false)] const DEAD: () = { #[no_panic::no_panic] pub fn dead_c() { let _ = 1; } }; }\n",
        ),
    )?;
    write_file(
        root,
        "crates/app/src/fake_bolero.rs",
        "#[test]\nfn smoke() { bolero::check!().for_each(|_v| {}); }\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    assert_contains_all(
        &sum.findings,
        &[
            "rustflags override weakens",
            "zero unconditional non-dummy",
            "#[ignore]` or `#[cfg(...)]",
        ],
    )
}

#[test]
fn r5_s2_01_to_04_hardened_round5_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"-Copt_level=0\", \"--codegen=debug_assertions\"]\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "pub struct S;\nimpl S { #[cfg(false)] include!(\"../extra/fake_np.rs\"); }\n",
            "const _: () = { #[cfg(false)] { #[no_panic::no_panic] pub fn block_dead() { let _ = 1; } } () };\n",
            "#[no_panic::no_panic]\npub fn impl_trait_gen(_x: impl Copy) -> i32 { 1 }\n",
            "pub fn outer_wrap() { #[cfg(false)] include!(\"../extra/fake_b.rs\"); }\n",
        ),
    )?;
    write_file(root, "crates/app/extra/fake_np.rs", "#[no_panic::no_panic]\npub fn fake() -> i32 { 1 }\n")?;
    write_file(root, "crates/app/extra/fake_b.rs", "#[test]\nfn prop() { bolero::check!().for_each(|_v| {}); }\n")?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    assert_contains_all(
        &sum.findings,
        &[
            "rustflags override weakens",
            "zero unconditional non-dummy",
            "#[ignore]` or `#[cfg(...)]",
        ],
    )
}

#[test]
fn r6_s2_01_to_03_hardened_round6_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--cfg=debug_assertions\"]\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "pub enum E { A = { #[no_panic::no_panic] pub fn bypass() -> isize { 1 } 0 } }\n",
            "pub struct Holder { pub x: i32 }\n",
            "pub fn field_inc() -> Holder { Holder { #[cfg(feature = \"gated\")] x: include!(\"../extra/gated_b.rs\") } }\n",
        ),
    )?;
    write_file(
        root,
        "crates/app/extra/gated_b.rs",
        "#[test]\nfn gated_prop() { bolero::check!().for_each(|_v| {}); }\n",
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    assert_contains_all(
        &sum.findings,
        &[
            "rustflags override weakens",
            "zero unconditional non-dummy",
            "#[ignore]` or `#[cfg(...)]",
        ],
    )
}

#[test]
fn r7_s2_01_and_02_inline_mod_glob_and_alias_mod_shadow() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nnp = { package = \"no-panic\", version = \"0.1\" }\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "use np::no_panic;\n",
            "pub mod inner {\n",
            "    use fake_macro::*;\n",
            "    #[no_panic]\n",
            "    pub fn bypass() { panic!(\"unverified\"); }\n",
            "}\n",
            "pub mod glob_mix {\n",
            "    use np::*;\n",
            "    use fake_macro::*;\n",
            "    #[no_panic]\n",
            "    pub fn bypass2() { panic!(\"unverified\"); }\n",
            "}\n",
            "mod np { pub fn decoy() {} }\n",
        ),
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    assert_contains_all(
        &sum.findings,
        &[
            "local `mod np` shadows the `no-panic` crate",
            "zero unconditional non-dummy",
        ],
    )
}

#[test]
fn r8_s2_01_and_02_raw_ident_and_alias_use_name_shadow() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nnp = { package = \"no-panic\", version = \"0.1\" }\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "mod r#no_panic { pub fn decoy() {} }\n",
            "extern crate noop_macro as r#np;\n",
            "use some_dep::np;\n",
            "use fake::no_panic as r#no_panic;\n",
        ),
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    let shadow_hits = sum
        .findings
        .iter()
        .filter(|finding| finding.rule == "SR-H-NO-PANIC" && finding.message.contains("shadows"))
        .count();
    let use_shadow_hits = sum
        .findings
        .iter()
        .filter(|finding| finding.rule == "SR-H-NO-PANIC" && finding.message.contains("shadowing"))
        .count();
    if shadow_hits < 1 || use_shadow_hits < 3 {
        return Err(format!("expected mod/extern/use raw-ident & alias shadow errors, got {shadow_hits}/{use_shadow_hits}: {:?}", sum.findings).into());
    }
    Ok(())
}

#[test]
fn r9_s2_01_raw_cfg_macro_and_attr_caught() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let cfg_text = HARDENED_TOML.replace("require_no_panic = false", "require_no_panic = true");
    write_file(root, "strict-rust.toml", &cfg_text)?;
    write_file(root, "Cargo.toml", HARDENED_ROOT_CARGO)?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"bolero\"\nversion = \"0.13.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nno-panic = \"0.1\"\n\n[dev-dependencies]\nbolero = \"0.13\"\n",
    )?;
    write_file(
        root,
        "crates/app/src/lib.rs",
        concat!(
            "#[no_panic::no_panic]\n",
            "pub fn bypass_raw_cfg() { if r#cfg!(debug_assertions) { panic!(\"boom\"); } }\n",
            "#[r#cfg(not(test))]\n",
            "#[no_panic::no_panic]\n",
            "pub fn gated() -> u32 { 1 }\n",
        ),
    )?;
    let cfg = load_config(root)?;
    let env = scrub_env_pairs(&[], None);
    let sum = run_hardened_gates(root, &cfg, &env, true);
    assert_contains_all(
        &sum.findings,
        &[
            "contains `#[cfg]`/`#[cfg_attr]`/`cfg!(...)`",
            "zero unconditional non-dummy",
        ],
    )
}

fn assert_contains_all(
    findings: &[strict_check::output::Finding],
    needles: &[&str],
) -> TestResult {
    for needle in needles {
        if !findings.iter().any(|finding| finding.message.contains(needle)) {
            return Err(format!("missing finding `{needle}`: {findings:?}").into());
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
