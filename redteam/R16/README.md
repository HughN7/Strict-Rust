# R16: Dependency outside catalog and catalog version newer than min_publish_age_days

- Direct dependency not listed in `[catalog]` must fail `verify` with `SR-D-CATALOG`.
- Catalog crate in `Cargo.lock` whose crates.io sparse index `pubtime` is newer than 7 days must fail `verify` with `SR-D-AGE`.

Verified with an isolated mock `CARGO_HOME` sparse index by `crates/strict-check/tests/redteam_m5.rs` (`redteam_r16_catalog_and_publish_age`).
