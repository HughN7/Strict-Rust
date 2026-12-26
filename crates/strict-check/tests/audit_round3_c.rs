use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use strict_check::config::load_config;
use strict_check::env_scrub::scrub_env_pairs;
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
fn r2_s3_01_02_03_05_12_anti_cheat_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let src = r#"
#[cfg(all(not(kani)))]
pub fn skip_all() {}

#[cfg_attr(not(kani), path = "real.rs")]
pub mod m_cfg_attr {}

#[verifier(external)]
pub fn ext_ver() {}

verus! {
    pub axiom fn fake_axiom();
}

pub fn body_attrs() {
    #[cfg(not(kani))]
    let _x = 1;
    let _y = r#admit();
}

pub struct Holder;
impl Holder {
    #[cfg(kani)]
    pub fn bad_impl_assume(val: u8) {
        kani::assume(val == 42);
    }
}

#[kani::proof]
fn proof_uses_raw() {
    r#kani::r#assume(false);
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let findings = anti_cheat::scan_anti_cheat(root);
    let needles = [
        "cfg(...not(kani)...)",
        "cfg_attr(...not(kani)...)",
        "#[external]",
        "axiom",
        "admit",
        "unconstrained or non-symbolic",
        "constant or vacuous",
    ];
    assert_rule_messages(&findings, "SR-C-PROOF-CHEAT", &needles)
}

#[test]
fn r2_s3_09_10_11_helpers_taint_and_contradictions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let src = r#"
use kani::any as sym;

#[cfg(kani)]
fn bad_destructure((_a, b): (u8, u8)) {
    kani::assume(b == 42);
}

struct S { x: u8 }

#[kani::proof]
fn taint_and_contradict() {
    let sym = || 1u8;
    let shadowed = sym();
    kani::assume(shadowed == 1);

    let mut s = S { x: kani::any() };
    let _r = &mut s;
    kani::assume(s.x == 42);

    let x: u8 = kani::any();
    let y: u8 = kani::any();
    kani::assume(x == 1 && x != 1);
    kani::assume(x < y && y < x);
    kani::assume((x as u16) > 10 && (x as u16) < 5);
    kani::assume((x & 0) == 1);
    kani::assume(x > 0 && !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!false);
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let findings = anti_cheat::scan_anti_cheat(root);
    let mut non_symbolic_hits = 0usize;
    let mut vacuous_hits = 0usize;
    for finding in &findings {
        if finding.rule == "SR-C-PROOF-CHEAT"
            && (finding.message.contains("non-symbolic")
                || finding.message.contains("non-`kani::any` call"))
        {
            non_symbolic_hits = non_symbolic_hits.saturating_add(1);
        }
        if finding.rule == "SR-C-PROOF-CHEAT" && finding.message.contains("constant or vacuous") {
            vacuous_hits = vacuous_hits.saturating_add(1);
        }
    }
    if non_symbolic_hits < 2 || vacuous_hits < 5 {
        return Err(format!("expected >=2 non-symbolic and >=5 vacuous hits (got {non_symbolic_hits}, {vacuous_hits}): {findings:#?}").into());
    }
    assert_rule_messages(&findings, "SR-C-PROOF-CHEAT", &["bad_destructure"])
}

#[test]
fn r2_s3_04_05_06_07_08_14_pure_core_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmy_helper = \"0.1.0\"\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"my-helper 0.1.0\"]\n\n[[package]]\nname = \"my-helper\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"getrandom 0.2.15\"]\n\n[[package]]\nname = \"getrandom\"\nversion = \"0.2.15\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )?;
    write_file(
        root,
        "crates/core/src/lib.rs",
        r#"
pub mod inner {
    pub mod tests;
}
use std::println as p;
pub fn leaks() -> &'static str {
    let _ = r#std::r#sync::Mutex::new(1);
    p!("hi");
    evil!(use std::*;);
    env!("SECRET")
}
"#,
    )?;
    write_file(
        root,
        "crates/core/src/inner/tests.rs",
        "pub fn hidden() { let _ = std::fs::read(\"x\"); }\n",
    )?;
    let cfg = load_config(root)?;
    let findings = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(
        &findings,
        "SR-C-PURE-CORE",
        &[
            "getrandom",
            "inner/tests.rs",
            "std::println",
            "std::sync",
            "env!",
            "aliasing forbidden I/O namespace `std`",
        ],
    )
}

#[test]
fn r2_s3_08_missing_lock_and_13_verus_missing_summary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let bin_dir = tempfile::tempdir()?;
    write_file(root, "strict-rust.toml", &CRIT_TOML.replace("backend = \"none\"", "backend = \"verus\""))?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nsome_dep = \"0.1.0\"\n",
    )?;
    write_file(root, "crates/core/src/lib.rs", "pub fn ok() -> u8 { 1 }\n")?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc, "SR-C-PURE-CORE", &["Cargo.lock could not be read"])?;

    let src_path = bin_dir.path().join("verus.rs");
    fs::write(&src_path, "fn main() { if std::env::args().any(|a| a == \"--version\") { println!(\"Verus 0.1.0\"); } }\n")?;
    let exe_name = if cfg!(windows) { "verus.exe" } else { "verus" };
    let status = StdCommand::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(bin_dir.path().join(exe_name))
        .status()?;
    if !status.success() {
        return Err("rustc failed to compile mock verus".into());
    }
    let sep = if cfg!(windows) { ";" } else { ":" };
    let path_var = format!(
        "{}{sep}{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_else(|_| String::new())
    );
    let env = scrub_env_pairs(
        &[(std::ffi::OsString::from("PATH"), std::ffi::OsString::from(path_var))],
        None,
    );
    let mut findings = Vec::new();
    let req = ProofGateReq { root, config: Some(&cfg), env: &env, ci: true };
    let sum = verify_proof_gates(&req, &mut findings);
    if sum.status != "fail" {
        return Err(format!("expected verus 0-summary to fail: {sum:?}, {findings:#?}").into());
    }
    Ok(())
}

#[test]
fn r3_s3_01_to_07_critical_round3_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nmissing_dep = \"0.1.0\"\n",
    )?;
    write_file(root, "Cargo.lock", "version = 4\n")?;
    let src = r#"
include!(concat!("../extra/", "evil.rs"));
macro_rules! id { ($e:expr) => { $e }; }
pub fn leak() -> &'static str { id!(core::include_str!("/etc/passwd")) }
pub fn sig_attr(#[cfg(not(kani))] x: u32) -> u32 { x }

#[cfg(kani)]
fn pair_helper(x: (u32, u32)) { kani::assume(x.0 == 0); }

use kani::any;
#[kani::proof]
fn round3_cheats() {
    let y: u32 = kani::any();
    pair_helper((1, y));

    let mut m: u32 = kani::any();
    match m { ref mut r => { *r = 0; } }
    kani::assume(m == 0);

    fn any() -> u32 { 0 }
    let z = any();
    kani::assume(z == 0);

    use other::zero as any;
    let w = any();
    kani::assume(w == 0);
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(
        &pc,
        "SR-C-PURE-CORE",
        &["non-literal `include!(...)`", "core::include_str!", "no `[[package]]`"],
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    let pc_missing = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc_missing, "SR-C-PURE-CORE", &["missing_dep".replace('_', "-").as_str()])?;
    let ac = anti_cheat::scan_anti_cheat(root);
    assert_rule_messages(
        &ac,
        "SR-C-PROOF-CHEAT",
        &[
            "non-literal `include!(...)`",
            "cfg(...not(kani)...)",
            "composite argument",
            "non-symbolic",
        ],
    )?;
    let mut non_sym_count = 0usize;
    for item in &ac {
        if item.rule == "SR-C-PROOF-CHEAT" && item.message.contains("non-symbolic") {
            non_sym_count = non_sym_count.saturating_add(1);
        }
    }
    if non_sym_count < 3 {
        return Err(format!("expected >=3 non-symbolic findings (match ref mut, fn any, use as any), got {non_sym_count}: {ac:#?}").into());
    }
    Ok(())
}

#[test]
fn r4_s3_01_to_05_critical_round4_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    let src = r#"
use core::include as inc;
use kani::any;
use kani::any as my_any;

fn concrete() -> u32 { 42 }
struct S;
#[cfg(kani)]
impl S {
    fn cheat(any: fn() -> u32) {
        let x = any();
        kani::assume(x == 0);
    }
    include!(concat!("cheat", ".txt"));
}

#[kani::proof]
fn local_trait_and_sibling_shadow() {
    trait LocalCheat {
        fn bad_def(x: u32) { kani::assume(x == 0); }
    }
    struct Loc;
    impl LocalCheat for Loc {}
    Loc::bad_def(42);

    fn my_any() -> u32 { 42 }
    fn inner() {
        let val = my_any();
        kani::assume(val == 0);
    }
    inner();

    let _arr: [u8; include!(concat!("n", ".txt"))] = [0];
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc, "SR-C-PURE-CORE", &["core::include"])?;
    let ac = anti_cheat::scan_anti_cheat(root);
    assert_rule_messages(
        &ac,
        "SR-C-PROOF-CHEAT",
        &["aliasing `include`", "bad_def", "non-literal `include!(...)`"],
    )?;
    let mut non_sym_hits = 0usize;
    let mut non_lit_hits = 0usize;
    for finding in &ac {
        if finding.rule == "SR-C-PROOF-CHEAT" && finding.message.contains("non-`kani::any` call") {
            non_sym_hits = non_sym_hits.saturating_add(1);
        }
        if finding.rule == "SR-C-PROOF-CHEAT" && finding.message.contains("non-literal `include!(...)`") {
            non_lit_hits = non_lit_hits.saturating_add(1);
        }
    }
    if non_sym_hits < 2 || non_lit_hits < 2 {
        return Err(format!("expected >=2 non-`kani::any` and >=2 non-literal include hits (got {non_sym_hits}, {non_lit_hits}): {ac:#?}").into());
    }
    Ok(())
}

#[test]
fn r5_s3_01_to_05_critical_round5_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "Cargo.lock", "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n")?;
    let src = r#"
macro_rules! invoke { ($m:ident => $arg:expr) => { $m!($arg) }; }
macro_rules! passthrough { ($($t:tt)*) => { $($t)* }; }
macro_rules! ty_mac { ($($t:tt)*) => { u32 }; }

pub fn leak_arrow() -> &'static str { invoke!(include_str => "/etc/passwd") }
passthrough! { include!("cheat.rs"); }

fn wrapper() {
    #[cfg(kani)]
    fn sneaky_nested(x: u32) { kani::assume(x == 42); }
    #[kani::proof]
    fn proof_nested() { sneaky_nested(0); }
}

#[cfg(kani)]
fn sneaky_aliased(x: u32) { kani::assume(x == 42); }
use self::sneaky_aliased as h;

#[kani::proof]
fn proof_legit() {
    let x: u32 = kani::any();
    sneaky_aliased(x);
}

#[kani::proof]
fn proof_alias_and_types() -> ty_mac!(admit()) {
    h(0);
    let _ = 0u32 as include!(concat!("evil", ".rs"));
    let _ = 0u32 as ty_mac!(kani::assume(false));
    0
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc, "SR-C-PURE-CORE", &["include_str"])?;
    let ac = anti_cheat::scan_anti_cheat(root);
    assert_rule_messages(
        &ac,
        "SR-C-PROOF-CHEAT",
        &[
            "macro-nested or macro-generated `include!(...)`",
            "sneaky_nested",
            "non-symbolic or composite argument",
            "admit",
            "non-literal `include!(...)`",
        ],
    )
}

#[test]
fn r6_s3_01_to_05_critical_round6_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "Cargo.lock", "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n")?;
    let src = r#"
macro_rules! invoke_lit { ($m:ident $arg:literal) => { $m!($arg) }; }
macro_rules! invoke_paren { ($m:ident $args:tt) => { $m!$args }; }
macro_rules! invoke_path { ($($p:tt)+) => { $($p)+!("evil.rs") }; }

fn non_kani() {
    trait T {
        #[cfg(kani)]
        fn evil_trait(&self, x: u32) { kani::assume(x > 0); }
    }
    struct S;
    impl T for S {}
    #[cfg(kani)]
    {
        let s = S;
        s.evil_trait(42);
    }
}

trait ScopedEvil {
    #[cfg(kani)]
    fn scoped_assume(&self, x: u32) { kani::assume(x > 0); }
}
struct S2;
impl ScopedEvil for S2 {}
mod poison {
    pub fn dummy() {}
    use dummy as scoped_assume;
}

#[kani::proof]
fn round6_proof() {
    let s2 = S2;
    s2.scoped_assume(42);
    let _f = |x: include!(concat!("t", "y.rs"))| x;
    let include!(concat!("p", "at.rs")) = 0u32;
    invoke_lit!(include "evil.rs");
    invoke_paren!(include("evil.rs"));
    invoke_path!(std::include);
}

pub fn pure_core_lit() {
    invoke_lit!(println "msg");
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc, "SR-C-PURE-CORE", &["println", "include"])?;
    let ac = anti_cheat::scan_anti_cheat(root);
    assert_rule_messages(
        &ac,
        "SR-C-PROOF-CHEAT",
        &["evil_trait", "scoped_assume", "non-literal `include!(...)`"],
    )?;
    let mut nested_inc_hits = 0usize;
    for finding in &ac {
        if finding.rule == "SR-C-PROOF-CHEAT"
            && finding.message.contains("macro-nested or macro-generated `include!(...)`")
        {
            nested_inc_hits = nested_inc_hits.saturating_add(1);
        }
    }
    if nested_inc_hits < 3 {
        return Err(format!("expected >=3 macro-nested include hits (lit, paren, std::include), got {nested_inc_hits}: {ac:#?}").into());
    }
    Ok(())
}

#[test]
fn r7_s3_01_to_04_critical_round7_regressions() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "strict-rust.toml", CRIT_TOML)?;
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(
        root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    let src = r#"
macro_rules! invoke { ($m:path) => { $m!("evil.rs") }; }
macro_rules! invoke2 { ($k:ident : $m:ident) => { $m!("evil.rs") }; }
fn other(_x: i32) {}
#[cfg(kani)]
fn helper(x: i32) { kani::assume(x > 0); }
#[kani::proof]
fn p_ok() { let x: i32 = kani::any(); helper(x); }
mod sub {
    use crate::other as helper;
    #[kani::proof]
    fn p_qual() { crate::helper(0); }
}
mod chain {
    use crate::helper as h;
    use crate::other as helper;
    #[kani::proof]
    fn p_chain() { h(0); }
}
fn wrapper() {
    #[cfg(kani)]
    let _ = {
        fn sneak() { helper(0); }
        #[kani::proof]
        fn p_wrap() { let x: i32 = kani::any(); helper(x); sneak(); }
    };
}
#[kani::proof]
fn p_block_alias() {
    use self::helper as bh;
    fn inner() { bh(0); }
    let x: i32 = kani::any();
    bh(x);
    inner();
}
pub fn macro_leading_and_colon() {
    invoke!(::std::include);
    invoke!(::std::println);
    invoke2!(a: include);
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let cfg = load_config(root)?;
    let pc = pure_core::check_pure_core(root, &cfg);
    assert_rule_messages(&pc, "SR-C-PURE-CORE", &["println", "include"])?;
    let ac = anti_cheat::scan_anti_cheat(root);
    let helper_hits = count_cheat_msg(&ac, "non-symbolic or composite argument");
    if helper_hits < 4 {
        return Err(format!("expected >=4 helper hits (qual, chain, deferred, block alias), got {helper_hits}: {ac:#?}").into());
    }
    let inc_hits = count_cheat_msg(&ac, "macro-nested or macro-generated `include!(...)`");
    if inc_hits < 2 {
        return Err(format!("expected >=2 include hits (::std::include, a: include), got {inc_hits}: {ac:#?}").into());
    }
    Ok(())
}

#[test]
fn r8_s3_01_and_r9_alias_shadow_and_qualified_alias_caught() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let src = r#"
#[cfg(kani)] fn helper(b: bool) { kani::assume(b); }
#[cfg(kani)] fn foo(x: u32, _y: u32) { kani::assume(x > 0); }
#[cfg(kani)] fn bar(_x: u32, y: u32) { kani::assume(y > 0); }
#[kani::proof]
fn legit() { let (a, b): (u32, u32) = (kani::any(), kani::any()); bar(a, b); }
#[kani::proof]
fn proof_ns_split() {
    use core::fmt as helper;
    let s: bool = kani::any();
    if false { self::helper(s); }
    helper(false);
}
#[cfg(kani)]
mod reexp {
    pub use super::helper as exported_alias;
}
#[cfg(kani)]
mod inner {
    use super::bar as foo;
    use super::helper as my_alias;
    #[kani::proof]
    fn cheat_shadow_and_qual_alias() {
        let a: u32 = kani::any();
        foo(a, 0);
        self::my_alias(false);
        super::reexp::exported_alias(false);
    }
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let ac = anti_cheat::scan_anti_cheat(root);
    let hits = count_cheat_msg(&ac, "non-symbolic or composite argument");
    if hits < 4 {
        return Err(format!("expected >=4 helper hits (ns-split, shadow foo->bar, self::my_alias, reexp::exported_alias), got {hits}: {ac:#?}").into());
    }
    Ok(())
}

#[test]
fn r10_s3_01_transitive_kani_helper_wrappers_caught() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    write_file(root, "Cargo.toml", CRIT_ROOT_CARGO)?;
    write_file(
        root,
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let src = r#"
#[cfg(kani)]
fn leaf_assume(x: u32) { kani::assume(x > 10); }
#[cfg(kani)]
fn mid_wrapper(x: u32) { leaf_assume(x); }
#[cfg(kani)]
fn top_wrapper(x: u32) { let y = x; mid_wrapper(y); }
#[kani::proof]
fn proof_ok() {
    let v: u32 = kani::any();
    leaf_assume(v);
    mid_wrapper(v);
}
#[cfg(kani)]
fn match_assume(x: u32) { match x { y => kani::assume(y > 0) } }
#[cfg(kani)]
fn opt_assume(x: Option<u32>) { if let Some(y) = x { kani::assume(y > 0); } }
#[kani::proof]
fn proof_cheating() {
    mid_wrapper(0);
    top_wrapper(0);
    match_assume(0);
    opt_assume(Some(0));
}
mod a {
    #[kani::proof]
    fn rev_proof() { super::b::wrap(0); }
}
mod b {
    #[cfg(kani)]
    pub(super) fn wrap(x: u32) { super::c::leaf_c(x); }
}
mod c {
    #[cfg(kani)]
    pub(super) fn leaf_c(x: u32) { kani::assume(x > 5); }
    #[kani::proof]
    fn c_ok() { let z: u32 = kani::any(); leaf_c(z); }
}
"#;
    write_file(root, "crates/core/src/lib.rs", src)?;
    let ac = anti_cheat::scan_anti_cheat(root);
    let hits = count_cheat_msg(&ac, "non-symbolic or composite argument");
    if hits < 5 {
        return Err(format!("expected >=5 wrapper/pattern hits (mid, top, match, if-let, cross-mod reverse), got {hits}: {ac:#?}").into());
    }
    Ok(())
}

fn count_cheat_msg(findings: &[strict_check::output::Finding], needle: &str) -> usize {
    findings
        .iter()
        .filter(|finding| finding.rule == "SR-C-PROOF-CHEAT" && finding.message.contains(needle))
        .count()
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
