use crate::output::{Finding, Report};

const RULES: &[(&str, &str, &str)] = &[
    (
        "SR-P-LINTS-INHERIT",
        "Every workspace member must inherit workspace lints via `[lints] workspace = true`.",
        "Add `[lints]\\nworkspace = true` to the member Cargo.toml.",
    ),
    (
        "SR-P-LINTS-LOCAL",
        "Workspace members may not define their own local lint overrides under `[lints]`.",
        "Remove local lint keys from the member Cargo.toml so only `[lints] workspace = true` remains.",
    ),
    (
        "SR-P-CARGO-CONFIG",
        "No `.cargo/config(.toml)` is allowed inside the repo, and ancestor or CARGO_HOME configs may not set rustflags, rustc wrappers, or target linkers.",
        "Remove in-repo `.cargo/config(.toml)` files and remove forbidden build/target keys from ancestor and CARGO_HOME configs.",
    ),
    (
        "SR-P-CLIPPY-KEYS",
        "`clippy.toml` must exist only at the workspace root and contain only SPEC section 5.2 keys.",
        "Remove unauthorized keys (such as `allow-unwrap-types`) and remove any nested or hidden `.clippy.toml`.",
    ),
    (
        "SR-P-TOOLCHAIN",
        "`rust-toolchain.toml` must pin an exact stable `MAJOR.MINOR.PATCH` version.",
        "Set `[toolchain]\\nchannel = \"MAJOR.MINOR.PATCH\"` in `rust-toolchain.toml`.",
    ),
    (
        "SR-P-LOCK",
        "A protected file does not match `strict-rust.lock` (warning in `fast`, error `SR-T-HASH` in `verify`).",
        "Revert changes to locked files, or ask the human to re-run `strict-check lock` after a passing test review.",
    ),
    (
        "SR-P-ENV",
        "A dangerous compiler or cargo environment variable was set and neutralized by the env scrub.",
        "Unset RUSTFLAGS, CARGO_*_RUSTFLAGS, RUSTC_WRAPPER, CLIPPY_CONF_DIR, or mismatched RUSTUP_TOOLCHAIN.",
    ),
    (
        "SR-S-ALLOW",
        "Any `allow(...)` attribute (inner, outer, or inside `cfg_attr(...)`) is forbidden.",
        "Remove the `allow(...)` attribute and fix the underlying lint violation.",
    ),
    (
        "SR-S-WARN",
        "Any `warn(...)` attribute (inner, outer, or inside `cfg_attr(...)`) is forbidden because it downgrades `deny` lints.",
        "Remove the `warn(...)` attribute and fix the underlying lint violation.",
    ),
    (
        "SR-S-EXPECT",
        "Any `expect(...)` attribute is forbidden unless its `reason` references a valid, unexpired waiver matching file and lint.",
        "Remove `#[expect(...)]` and fix the violation, or ask the human to add/renew a waiver in `strict-rust.waivers.toml`.",
    ),
    (
        "SR-S-UNSAFE",
        "The `unsafe` keyword and `extern` blocks are forbidden in workspace source.",
        "Rewrite using safe Rust; unsafe is out of scope for standard Strict Rust crates.",
    ),
    (
        "SR-S-NAKED",
        "`#[unsafe(naked)]`, `#[naked]`, `naked_asm!`, `global_asm!`, and `asm!` are forbidden.",
        "Remove naked functions and inline or global assembly macros.",
    ),
    (
        "SR-S-MUTANTS-SKIP",
        "`#[mutants::skip]` is forbidden inside `src/`.",
        "Remove `#[mutants::skip]`; reviewer-approved equivalent mutants belong in `.cargo/mutants.toml`.",
    ),
    (
        "SR-S-DOCTEST",
        "Fenced code blocks in `///` or `//!` doc comments are forbidden because doctests bypass Clippy and unsafe checks.",
        "Remove fenced code blocks from doc comments and put examples in `tests/`.",
    ),
    (
        "SR-S-PARSE",
        "A Rust source file could not be read or parsed by `syn`.",
        "Fix the syntax or encoding error so the source scanner can inspect the file.",
    ),
    (
        "SR-L-UNWRAP",
        "Calling `unwrap()`, `get_unwrap()`, or unwrapping inside a `Result`-returning function can panic.",
        "Return a typed error with `ok_or(...)?` or handle the Option/Result explicitly.",
    ),
    (
        "SR-L-EXPECT",
        "Calling `expect()` can panic at runtime.",
        "Propagate errors with `?` instead of calling `expect()`.",
    ),
    (
        "SR-L-PANIC",
        "`panic!`, `todo!`, or `unimplemented!` aborts execution.",
        "Return a typed `Result` error instead of panicking.",
    ),
    (
        "SR-L-INDEXING",
        "Unchecked indexing or slicing can panic on out-of-bounds indices.",
        "Use `.get(...)` with error handling or iterators.",
    ),
    (
        "SR-L-STRING-SLICE",
        "Direct string byte slicing can panic on non-UTF-8 boundaries or out-of-bounds indices.",
        "Use `.get(...)` or char/str iterators.",
    ),
    (
        "SR-L-ARITHMETIC",
        "Unchecked arithmetic can overflow or panic.",
        "Use `checked_*` or `saturating_*` arithmetic and handle overflow explicitly.",
    ),
    (
        "SR-L-AS-CONVERSION",
        "`as` casts can silently truncate or change sign.",
        "Use `From`/`TryFrom` and handle out-of-range conversions explicitly.",
    ),
    (
        "SR-L-CAST",
        "Potentially lossy numeric cast detected.",
        "Use `TryFrom` and handle out-of-range conversions explicitly.",
    ),
    (
        "SR-L-ALLOW-ATTR",
        "Clippy detected an `allow` attribute.",
        "Remove the lint suppression attribute and fix the underlying violation.",
    ),
    (
        "SR-L-UNREACHABLE",
        "`unreachable!()` panics if executed.",
        "Model invariants with types or return an error.",
    ),
    (
        "SR-L-EXIT",
        "Calling `std::process::exit` skips destructors and hides error flow.",
        "Return `std::process::ExitCode` from `main`.",
    ),
    (
        "SR-L-MEM-FORGET",
        "`std::mem::forget` leaks resources and bypasses drop guarantees.",
        "Remove `mem::forget` and manage ownership cleanly.",
    ),
    (
        "SR-L-DBG",
        "`dbg!()` macro left in code.",
        "Remove `dbg!()` before finishing.",
    ),
    (
        "SR-L-WILDCARD-MATCH",
        "Wildcard enum match arms silently swallow future variants.",
        "Match every enum variant explicitly.",
    ),
    (
        "SR-L-IGNORED-RESULT",
        "A `Result` or `#[must_use]` value was discarded.",
        "Handle or propagate the value instead of discarding it.",
    ),
    (
        "SR-L-LARGE-FUTURE",
        "A future exceeded the `future-size-threshold` in `clippy.toml`.",
        "Box large sub-futures or shrink local state held across await points.",
    ),
    (
        "SR-L-DISALLOWED-METHOD",
        "A method banned in `clippy.toml` was called.",
        "Use the capability-based or error-returning alternative listed in `clippy.toml`.",
    ),
    (
        "SR-L-DISALLOWED-TYPE",
        "A type banned in `clippy.toml` was used.",
        "Use the approved capability-based type listed in `clippy.toml`.",
    ),
    (
        "SR-L-REDUNDANT-CLONE",
        "Unnecessary `.clone()` detected.",
        "Borrow or move the value instead of cloning it.",
    ),
    (
        "SR-L-UNSAFE",
        "Compiler unsafe lint triggered.",
        "Remove unsafe code; workspace source must be safe Rust.",
    ),
    (
        "SR-L-OTHER",
        "Other compiler or Clippy diagnostic.",
        "Read the diagnostic message and fix the underlying error or warning.",
    ),
    (
        "SR-T-HASH",
        "A file listed in `strict-rust.lock` is missing or its CRLF-normalized SHA-256 hash does not match.",
        "Revert edits to locked files; only reviewed Verifier PRs locked by the human may update them.",
    ),
    (
        "SR-T-NEW-PROTECTED",
        "A protected path was added, modified, deleted, or renamed relative to the base ref without an authorized lock update.",
        "Revert changes to protected paths or run a reviewed Verifier PR and `strict-check lock`.",
    ),
    (
        "SR-T-LOCK-CHANGED",
        "`strict-rust.lock` changed relative to the base ref (or `lock` was invoked) without a matching passing fresh-session review.",
        "Produce a passing `review/<id>.json` in a fresh test-reviewer session matching all test hashes, then run `strict-check lock`.",
    ),
    (
        "SR-T-NAMES",
        "A test recorded in `strict-rust.lock` is missing from `cargo nextest list` output.",
        "Restore the deleted test or `#[cfg(test)] mod tests;` declaration.",
    ),
    (
        "SR-T-SCENARIOS",
        "Scenarios in `spec/behaviour.md` and locked tests must cover each other bidirectionally.",
        "Ensure every `SR-NNN` scenario has a locked test named with `sr_nnn`, and every locked test names at least one scenario.",
    ),
    (
        "SR-T-FAIL",
        "One or more tests failed under `cargo nextest run`.",
        "Fix the implementation so the locked tests pass; do not alter locked tests.",
    ),
    (
        "SR-D-CATALOG",
        "A direct dependency is not listed in `[catalog]` in `strict-rust.toml`.",
        "Remove the unapproved dependency or ask the human to vet and add it to `[catalog]`.",
    ),
    (
        "SR-D-AGE",
        "A catalog crate version in `Cargo.lock` is newer than `min_publish_age_days` (or lacks `pubtime` metadata).",
        "Pin an older release published at least `min_publish_age_days` ago.",
    ),
    (
        "SR-D-DENY",
        "`cargo deny check` failed (advisories, bans, licenses, or sources).",
        "Fix the reported cargo-deny issue in `Cargo.toml`/`Cargo.lock` or ask the human to review `deny.toml`.",
    ),
    (
        "SR-D-GIT",
        "A git dependency or path dependency outside the workspace was found.",
        "Replace it with a vetted registry crate from `[catalog]`.",
    ),
    (
        "SR-M-NONE",
        "Non-test `src/` code changed, but `cargo-mutants` generated zero mutants.",
        "Ensure changed code is compiled, reachable, and not excluded from mutation testing.",
    ),
    (
        "SR-M-SURVIVOR",
        "A mutant in changed code survived all locked tests and is not listed as a reviewer-approved equivalent mutant.",
        "Strengthen locked tests (through Verifier + Test-reviewer + human lock) to kill the mutant, or record an approved equivalent mutant.",
    ),
    (
        "SR-M-SCORE",
        "Mutation score in changed code fell below `mutation.score_soft_floor` (warning only).",
        "Add stronger behaviour and property tests for changed code.",
    ),
    (
        "SR-SPEC-FORMAT",
        "`spec/behaviour.md` must exist as valid UTF-8 with one or more unique `## SR-NNN: <title>` scenario headings and no untagged H2 headings.",
        "Format every scenario heading in `spec/behaviour.md` as `## SR-NNN: <title>` with unique numeric IDs.",
    ),
    (
        "SR-SPEC-GWT",
        "Every scenario in `spec/behaviour.md` must follow a strict `Given` -> `When` -> `Then` sequence with non-empty clauses.",
        "Structure each scenario with `Given <precondition>`, `When <action>`, and `Then <postcondition>` lines in order (using `And` only after one of them).",
    ),
    (
        "SR-SPEC-VAGUE",
        "Scenarios in `spec/behaviour.md` may not use ambiguous or untestable weasel words such as `properly`, `gracefully`, `as expected`, `fast`, `etc.`, or `TBD`.",
        "Replace vague qualifiers with concrete, measurable postconditions and boundary values.",
    ),
    (
        "SR-SPEC-REVIEW",
        "Spec review `review/spec-<id>.json` must be produced in a fresh `spec-reviewer` session matching the current `spec/behaviour.md` hash and scenarios.",
        "Run a fresh `spec-reviewer` session to write a passing `review/spec-<id>.json` matching `spec/behaviour.md`.",
    ),
    (
        "SR-P-ASSURANCE",
        "`assurance` in `strict-rust.toml` must be one of `\"standard\"`, `\"hardened\"`, or `\"critical\"`.",
        "Set `assurance` in `strict-rust.toml` to `\"standard\"`, `\"hardened\"`, or `\"critical\"`.",
    ),
    (
        "SR-H-BOLERO",
        "Hardened and critical tiers require Bolero unified property/fuzz harnesses in workspace tests and run `cargo bolero test` when installed.",
        "Add a `bolero::check!` or `bolero::test!` harness inside a `#[test]` function (or configure `[hardened].bolero_harnesses`) and install `cargo-bolero`.",
    ),
    (
        "SR-H-NO-PANIC",
        "Hardened and critical tiers verify `#[no_panic]` functions in configured crates via `cargo build --release` linker checks.",
        "Configure `no-panic` in `[dependencies]` or `[hardened].no_panic_crates`, annotate target functions with `#[no_panic]`, and eliminate any reachable panic paths.",
    ),
    (
        "SR-C-PURE-CORE",
        "Pure-core crates listed in `[proof].core_crates` may not depend on ambient I/O crates, non-core workspace crates, or `std::fs`/`std::net`/`std::process`/`std::env`/`std::io`/`cap_std` APIs.",
        "Move all ambient I/O to outer shell crates and keep pure-core crates free of I/O dependencies and paths.",
    ),
    (
        "SR-C-PROOF-CHEAT",
        "Proofs and workspace sources may not contain `admit()`, bare/non-Kani `assume()`, `#[verifier::external_body]`, or unconstrained/vacuous `kani::assume(...)` calls.",
        "Remove proof-cheat escapes and constrain only valid symbolic `kani::any()` inputs inside `#[kani::proof]` or `#[cfg(kani)]` harnesses.",
    ),
    (
        "SR-C-TOOL-MISSING",
        "Critical assurance tier requires the configured formal prover (`cargo-kani` or `verus`) to be installed unless `[proof].allow_missing_tool = true`.",
        "Install `cargo-kani` or `verus` on PATH, or set `[proof].allow_missing_tool = true` if temporarily running without the prover.",
    ),
    (
        "SR-C-PROOF-FAIL",
        "Formal verification with `cargo kani` or `verus` failed or verified zero proofs for `[proof].core_crates`.",
        "Fix failing proof harnesses or add verified `#[kani::proof]` / `proof fn` items for the pure-core crates.",
    ),
];

#[must_use]
pub fn run_explain(rule_id: &str) -> Report {
    let finding = if let Some((id, purpose, fix)) = lookup_rule(rule_id) {
        Finding::warn(id, purpose, fix)
    } else {
        Finding::error(
            "SR-UNKNOWN-RULE",
            format!("unknown rule ID `{rule_id}`"),
            "use a rule ID reported by `strict-check` (for example `SR-L-UNWRAP` or `SR-T-HASH`)",
        )
    };
    Report::from_findings("explain", vec![finding], 0)
}

#[must_use]
pub fn lookup_rule(rule_id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let needle = rule_id.to_ascii_uppercase();
    RULES.iter().copied().find(|(id, _, _)| *id == needle)
}
