# R10: Locked test file edited

Editing any file recorded in `strict-rust.lock` (for example `crates/app-core/tests/behaviour.rs`) must make `strict-check verify --base HEAD` fail with `SR-T-HASH`.

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r10_edited_locked_test_fails_hash`).
