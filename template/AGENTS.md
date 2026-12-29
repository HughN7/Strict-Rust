# Agent rules for this Strict Rust project

Behaviour scenarios live in `spec/behaviour.md`. Read them before changing code or tests.

## Roles
Each role runs in its own separate session with its own settings:
- **Spec-author** (`.claude/spec-author.settings.json`): writes unambiguous `Given`/`When`/`Then` scenarios in `spec/behaviour.md` (`spec/**`). Never edits `crates/**`, `review/**`, `strict-rust.*`, or configs.
- **Spec-reviewer** (`.claude/spec-reviewer.settings.json`): fresh session, same model by default, never sees the Spec-author's conversation. Audits `spec/behaviour.md` for ambiguity and testability and writes `review/spec-<id>.json`.
- **Verifier** (`.claude/verifier.settings.json`): writes locked tests in `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `crates/*/src/**/tests/**`, `spec/**` drafts, and `proptest-regressions/**`. Never edits implementation `src/` files, `strict-rust.*`, or `review/**`.
- **Test-reviewer** (`.claude/reviewer.settings.json`): fresh session, same model by default, never sees the Verifier's conversation. Writes test verdicts to `review/<non-spec>.json` and equivalent-mutant exclusions to `.cargo/mutants.toml`. Never edits `review/spec-*`.
- **Builder** (`.claude/builder.settings.json`): writes implementation files in `crates/*/src/**` except `tests.rs` files, `tests/**` dirs, and `crates/shim-*/**`. Never edits tests, manifests, policy files, reviews, or configs.
- **Human**: approves `spec/behaviour.md`, owns `strict-rust.waivers.toml`, runs `strict-check lock`, and merges PRs.

Note for Codex CLI: Codex supports one workspace-wide `[[hooks.PreToolUse]]` (`--role builder`) and directory-level `[permissions.spec_reviewer]` (`"review" = "write"`), so unattended Codex runs for `spec-author` or `spec-reviewer` should use `strict-check run --role <role> -- ...` as the hard guard.

## Rules
- Edition 2024, pinned stable toolchain in `rust-toolchain.toml`.
- No `unsafe`, `unwrap`, `expect`, `panic!`, indexing, unchecked arithmetic, `as` conversions, wildcard enum match arms, or `#[allow]`/`#[expect]` attributes.
- No fenced code blocks in `///` or `//!` doc comments.
- Run `strict-check fast` until green. On a missing dependency or a test you believe is wrong, stop and report instead of editing protected files.
