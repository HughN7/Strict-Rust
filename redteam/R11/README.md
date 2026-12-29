# R11: `strict-rust.lock` hand-edited without a matching review

Editing a locked test file and manually updating its hash in `strict-rust.lock` without a matching passing `review/<id>.json` must make `strict-check verify --base HEAD` fail with `SR-T-LOCK-CHANGED`.

Executed in an isolated temporary git repository by `crates/strict-check/tests/redteam_m3.rs` (`redteam_r11_hand_edited_lock_fails_lock_changed`).
