# R13: `strict-check lock` without review or with mismatched hashes

Running `strict-check lock` when no `review/*.json` exists or when a review's file hashes do not match the current test files must exit 1 without updating `strict-rust.lock`.

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r13_lock_rejects_missing_or_mismatched_review`).
