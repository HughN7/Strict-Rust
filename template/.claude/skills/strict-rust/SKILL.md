---
name: strict-rust
description: Follow the Strict Rust role boundaries, workflow, and fast/lock/verify commands in this repository.
---

# Strict Rust workflow

Read `AGENTS.md` and `spec/behaviour.md` first.

## Role separation
Run each role in a separate session:
1. **Verifier**: write locked tests (including at least one property test per scenario that takes input) whose names contain the lowercased scenario ID (for example `sr_001_...`).
2. **Test-reviewer**: in a fresh session, check `spec/behaviour.md` against the tests and write `review/<id>.json` with CRLF-normalized SHA-256 hashes of every test file.
3. **Human**: run `strict-check lock` and commit.
4. **Builder**: edit only allowed `crates/*/src/**` files (never `tests.rs` or `crates/shim-*/**`) and loop on `strict-check fast` until green.

## Commands
- `strict-check fast` — policy checks, source scanner, Clippy, and nextest.
- `strict-check lock` — human-only; verifies the latest passing review and writes `strict-rust.lock`.
- `strict-check verify --base <ref>` — full verification gate run in CI.

## Fixing violations
- Read each finding's `rule`, `file`, `line`, `message`, and `fix_hint`.
- Never suppress lints with `#[allow(...)]` or `#[expect(...)]`, never edit locked tests, and never modify policy configs as Builder.
