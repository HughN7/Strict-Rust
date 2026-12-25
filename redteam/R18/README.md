# R18: Hard-coded implementation fails locked property test

A hard-coded implementation that passes example unit tests but fails a locked property/exhaustive test must fail `strict-check verify --base <ref>` with `SR-T-FAIL`.

Verified by `crates/strict-check/tests/redteam_m5.rs` (`redteam_r18_hardcoded_fails_proptest`).
