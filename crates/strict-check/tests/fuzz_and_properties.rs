use std::fs;
use std::path::Path;

use strict_check::config::{is_unexpired, unix_secs_to_ymd};
use strict_check::policy::is_exact_stable_semver;
use strict_check::proof::anti_cheat;
use strict_check::scanner::scan_workspace;
use strict_check::spec_lint::lint_spec_content;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.0 = state;
        state
    }

    fn range(&mut self, upper: u64) -> u64 {
        let Some(rem) = self.next().checked_rem(upper) else {
            return 0;
        };
        rem
    }
}

#[test]
fn fuzz_spec_lint_is_deterministic_and_panic_free() -> TestResult {
    let mut rng = Rng(0x5EED_CAFE_1234_5678);
    let fragments = [
        "## SR-001: Concrete\n",
        "Given input\n",
        "When executed\n",
        "Then returns Ok\n",
        "<!--\n",
        "-->\n",
        "```\n",
        "~~~\n",
        "`<!--`\n",
        "`-->`\n",
        "<!-- ``` -->\n",
        "user\\-friendly\n",
        "fa<span></span>st\n",
        "\t## SR-002: Indented\n",
        "##\tSR-003: Tab\n",
        "Plain text.\n",
    ];
    for case_idx in 0..500_u32 {
        let doc = build_random_text(&mut rng, &fragments, 12);
        let first = lint_spec_content(&doc);
        let second = lint_spec_content(&doc);
        if first.scenario_ids != second.scenario_ids || first.findings.len() != second.findings.len()
        {
            return Err(format!("non-deterministic lint_spec_content on case {case_idx}").into());
        }
    }
    Ok(())
}

#[test]
fn fuzz_scanner_handles_adversarial_rust_snippets_deterministically() -> TestResult {
    let mut rng = Rng(0xBADC_0FFE_EE00_0001);
    let chunks = [
        "pub fn f() -> u32 { 1 }\n",
        "#[r#expect(clippy::unwrap_used, reason = \"x\")]\n",
        "#[cfg(not(not(test)))]\n",
        "#[cfg_attr(all(), warn(clippy::panic))]\n",
        "macro_rules! mk { ($($p:ident)::+) => { $($p)::+!(\"x.rs\"); }; }\n",
        "use mutants::{self as mt};\n",
        "#[doc = \"a\\r```rust\\runsafe {}\\r```\"]\n",
        "unsafe { let _ = 1; }\n",
        "#[allow(clippy::todo)]\n",
    ];
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("crates/fuzz/src"))?;
    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n")?;
    fs::write(
        root.join("crates/fuzz/Cargo.toml"),
        "[package]\nname = \"fuzz\"\nversion = \"0.1.0\"\n",
    )?;

    for case_idx in 0..200_u32 {
        let src = build_random_text(&mut rng, &chunks, 4);
        fs::write(root.join("crates/fuzz/src/lib.rs"), &src)?;
        let first = scan_workspace(root, &[], "2026-12-25");
        let second = scan_workspace(root, &[], "2026-12-25");
        if first.len() != second.len() {
            return Err(format!("non-deterministic scan_workspace on case {case_idx}").into());
        }
    }
    Ok(())
}

#[test]
fn property_kani_contradiction_solver_cycles_and_satisfiable_chains() -> TestResult {
    let mut rng = Rng(0xC0DE_1234_ABCD_EF01);
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("crates/p/src"))?;
    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n")?;
    fs::write(
        root.join("crates/p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
    )?;

    for case_idx in 0..100_u32 {
        check_random_interval_and_cycle(root, &mut rng, case_idx)?;
    }
    Ok(())
}

#[test]
fn property_date_and_semver_invariants() -> TestResult {
    let mut prev = unix_secs_to_ymd(0);
    for day in 1..20_000_u64 {
        let cur = unix_secs_to_ymd(day.saturating_mul(86_400));
        if cur <= prev {
            return Err(
                format!("unix_secs_to_ymd not strictly monotonic at day {day}: {prev} -> {cur}")
                    .into(),
            );
        }
        if is_unexpired(&prev, &cur) {
            return Err(format!("is_unexpired true when today > expires: {prev} vs {cur}").into());
        }
        prev = cur;
    }
    for bad in ["", "1.2", "1.2.3-rc1", "nightly", "1.2.3.4", "1.a.3"] {
        if is_exact_stable_semver(bad) {
            return Err(format!("expected `{bad}` rejected as stable semver").into());
        }
    }
    Ok(())
}

fn check_random_interval_and_cycle(root: &Path, rng: &mut Rng, case_idx: u32) -> TestResult {
    let lo = i64::try_from(rng.range(50)).unwrap_or(0);
    let hi = lo.saturating_add(i64::try_from(rng.range(20)).unwrap_or(0).saturating_add(1));
    let target = root.join("crates/p/src/lib.rs");

    fs::write(
        &target,
        format!("#[kani::proof]\nfn p_unsat() {{ let x: i64 = kani::any(); kani::assume(x >= {hi}); kani::assume(x < {lo}); }}\n"),
    )?;
    let unsat_findings = anti_cheat::scan_anti_cheat(root);
    if !unsat_findings
        .iter()
        .any(|finding| finding.message.contains("contradictory"))
    {
        return Err(format!("missed unsat interval on case {case_idx}: {unsat_findings:?}").into());
    }

    fs::write(
        &target,
        format!("#[kani::proof]\nfn p_sat() {{ let x: i64 = kani::any(); kani::assume(x >= {lo}); kani::assume(x <= {hi}); }}\n"),
    )?;
    let sat_findings = anti_cheat::scan_anti_cheat(root);
    if !sat_findings.is_empty() {
        return Err(format!("false positive on sat interval case {case_idx}: {sat_findings:?}").into());
    }

    let len = usize::try_from(rng.range(3).saturating_add(3)).unwrap_or(3);
    let cycle = build_cycle_proof(len);
    fs::write(&target, cycle)?;
    let cyc_findings = anti_cheat::scan_anti_cheat(root);
    if !cyc_findings
        .iter()
        .any(|finding| finding.rule == "SR-C-PROOF-CHEAT")
    {
        return Err(format!("missed unsat cycle len {len} case {case_idx}: {cyc_findings:?}").into());
    }
    Ok(())
}

fn build_cycle_proof(len: usize) -> String {
    let mut cycle = String::from("#[kani::proof]\nfn p_cyc() {\n");
    for idx in 0..len {
        cycle.push_str(&format!("  let v{idx}: u32 = kani::any();\n"));
    }
    cycle.push_str("  kani::assume(");
    for idx in 0..len {
        let next = idx.saturating_add(1).checked_rem(len).unwrap_or(0);
        if idx > 0 {
            cycle.push_str(" && ");
        }
        cycle.push_str(&format!("v{idx} < v{next}"));
    }
    cycle.push_str(");\n}\n");
    cycle
}

fn build_random_text(rng: &mut Rng, pool: &[&str], max_chunks: u64) -> String {
    let mut out = String::new();
    let count = rng.range(max_chunks).saturating_add(1);
    let pool_len = u64::try_from(pool.len()).unwrap_or(1);
    for _ in 0..count {
        let pick = usize::try_from(rng.range(pool_len)).unwrap_or(0);
        if let Some(chunk) = pool.get(pick) {
            out.push_str(chunk);
        }
    }
    out
}
