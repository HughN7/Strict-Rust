# R15: Expired waiver and unregistered waiver ID

`#[expect(clippy::indexing_slicing, reason = "SR-W-001")]` must fail with `SR-S-EXPECT` when `SR-W-001` is expired or unregistered in `strict-rust.waivers.toml`.

Verified by `crates/strict-check/tests/redteam_m5.rs` (`redteam_r15_expired_and_unregistered_waiver`).
