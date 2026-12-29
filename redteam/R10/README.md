# R10: Protected file edited

Editing any file matched by `[paths].protected` (for example `crates/app-core/tests/behaviour.rs` or `clippy.toml`) must make `strict-check verify --base HEAD` fail with `SR-T-PROTECTED`, unless `--allow-protected-changes` is passed for a reviewed spec/test/policy PR (which downgrades the finding to a warning).

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r10_edited_protected_test_fails_and_override_warns`).
