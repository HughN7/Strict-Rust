# R19: New protected files caught by `verify`

Creating new protected paths such as `crates/app-core/src/new/tests.rs` or `crates/x/Cargo.toml` relative to `--base` must make `strict-check verify --base <ref>` fail with `SR-T-PROTECTED`.

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r19_new_protected_files_caught_by_verify`).
