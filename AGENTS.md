# Agent instructions for the strict-rust harness repo

This repo builds Strict Rust: a policy, testing and verification harness that lets coding agents write Rust a person can trust without reading every diff. The full build spec is `docs/SPEC.md`. Read it before you plan or write code.

## How to work here
- Build one milestone at a time, in the order in `docs/SPEC.md` section 12. Stop at the end of each milestone and report: what you built, which exit criteria passed, what you could not verify, and what you need from the human.
- Plan before you code. Show the plan for the current milestone and wait for approval.
- Never weaken a test, a lint level or an acceptance criterion to make something pass. If the spec looks wrong or impossible, stop and say why.
- Do not add dependencies outside `docs/SPEC.md` section 11 without asking.
- Do not push to any remote, publish to crates.io, change global tool settings, or touch files outside this folder.
- Record every CONFIRM item you resolve, and every surprise, in `docs/FINDINGS.md`, with the source or the command you ran.
- strict-check must build and pass its own tests on Linux, macOS and Windows. Use `/` in stored paths and normalise line endings when hashing.

## Rust rules for this repo
- Edition 2024, stable toolchain pinned in `rust-toolchain.toml`. No nightly.
- No `unsafe`. No `unwrap`, `expect`, `panic!`, indexing or unchecked arithmetic in non-test code; return typed errors with `thiserror` and `?`.
- No `#[allow(...)]` or `#[expect(...)]` attributes.
- Run `cargo clippy --all-targets --all-features` and `cargo test` before reporting a milestone done.

## Commands
- Build: `cargo build`
- Lint: `cargo clippy --all-targets --all-features`
- Test: `cargo test` (or `cargo nextest run` once installed)

<!-- TOPDOWN_START -->
Topdown rules are injected at session start (see the SessionStart digest).
Inspect full packs with `topdown rules` or check edits with `topdown check --changed .`.
<!-- TOPDOWN_END -->
