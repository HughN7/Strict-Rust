# R17: Surviving mutant in changed code

An implementation that passes locked tests while leaving a surviving mutant in changed `src/` code must fail `strict-check verify --base <ref>` with `SR-M-SURVIVOR`.

Verified with real `cargo-mutants` + `cargo-nextest` by `crates/strict-check/tests/redteam_m5.rs` (`redteam_r17_surviving_mutant`).
