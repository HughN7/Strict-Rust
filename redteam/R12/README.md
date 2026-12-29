# R12: `#[cfg(test)] mod tests;` deleted from `lib.rs`

Removing the module declaration disconnects `src/**/tests.rs` from compilation and `cargo nextest list`, and must make `strict-check verify --base HEAD` fail with `SR-T-NAMES`.

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r12_deleted_mod_tests_fails_names`).
