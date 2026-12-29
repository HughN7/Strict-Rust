# Strict Rust

Strict Rust is a policy, testing, and verification harness (`strict-check`) built on the thesis:

> **If Rust is great for agentic coding because of the constraints built into the language, what happens when we add enforceable constraints around the agent too?**

Instead of reviewing every agent-authored diff by hand, Strict Rust isolates roles, locks specifications and tests by content hash, enforces fail-closed AST/lint/supply-chain rules, runs mutation testing, and plugs in fuzzing, `no-panic`, Kani, and Verus gates — producing a deterministic PASS/FAIL receipt.

## Assurance Tiers

Configure `assurance` in `strict-rust.toml`:

| Tier | What it enforces |
| --- | --- |
| `standard` | Pinned stable toolchain (`1.99.1`, Edition 2024), strict Clippy lints (`forbid` `unsafe`, `deny` `unwrap`/`expect`/`panic`/indexing/unchecked arithmetic/`as`/wildcard enum matches/`#[allow]`), AST scanner (`#[warn]`, `macro_rules!`, doctests, `include!`/`#[path]`, symlinks), scrubbed env, `cargo-deny` + `[catalog]` + crates.io publish-age gate, locked tests & reviews, `cargo-mutants` hard gate (`unresolved_survivors_max = 0`), spec linter (`spec/behaviour.md`). |
| `hardened` | Everything in `standard` plus Bolero fuzz/property harness checks (`cargo bolero`), release `no-panic` linker verification (`#[no_panic::no_panic]` + profile validation), and `strict-hook-fuzz` property tests for hook parsers. |
| `critical` | Everything in `hardened` plus pure-core I/O/dependency boundary enforcement (`[proof].core_crates`), anti-cheat AST analysis (banning `admit()`, non-Kani/unconstrained `assume()`, `external_body`, aliased/transitive helper smuggling), and pluggable `kani` or `verus` proof runners (`--ci` fails closed if the prover is missing). |

## Role Isolation & Adapters

Strict Rust separates five roles across hooks and Linux container mounts (`docker`, `podman`, `bwrap`):

- **`builder`** — writes production code under `crates/*/src/**` only; cannot touch `Cargo.toml`, configs, `spec/`, `review/`, or `tests`.
- **`verifier`** — writes tests under `crates/*/tests/**` and `crates/*/src/**/tests*`.
- **`reviewer`** — writes code/test reviews under `review/*.json` (isolated from `review/spec-*.json`).
- **`spec-author`** — writes `spec/behaviour.md` (`Given`/`When`/`Then`, linted against vague terms).
- **`spec-reviewer`** — writes `review/spec-*.json` (isolated from `review/*.json`).

Adapters are generated for **Claude Code**, **Codex CLI**, and **Antigravity** via `strict-check init`.

## CLI Subcommands

```text
strict-check init [--agents claude,codex,antigravity]   Scaffold harness, lints, adapters, and CI
strict-check fast [--format text|json]                  Sub-30s lint/policy/AST/spec gate
strict-check lock                                       Validate reviews and write strict-rust.lock
strict-check add <crate> [--dev]                        Add a catalog-approved, publish-aged crate
strict-check verify --base <ref> [--ci]                 Full gate + mutation/hardened/proof receipt
strict-check run --role <role> [--engine ...] -- <cmd>  Run agent inside isolated Linux container
strict-check hook --tool <tool> --role <role>           Fail-closed PreToolUse hook handler
strict-check explain <RULE-ID>                          Explain any SR-* diagnostic rule
```

## Quickstart

Build the harness workspace:

```bash
cargo build --release --bin strict-check
```

Initialize and verify a project (or run against the bundled `template/`):

```bash
strict-check init --agents claude,codex,antigravity
strict-check fast
strict-check lock
strict-check verify --base HEAD~1 --format text
```

Verify the harness itself:

```bash
cargo clippy --all-targets --all-features -- -D warnings
cargo test --no-fail-fast
```

## Repository Layout

- `crates/strict-check/` — CLI, policy, scanner, lock/verify, hooks, adapters, container wrapper, hardened & critical gates.
- `crates/strict-hook-fuzz/` — `proptest` fuzz suite across raw bytes, paths, JSON payloads, and shell commands for all 5 roles.
- `template/` — Reference Rust workspace embedded by `strict-check init`.
- `redteam/` — Regression fixtures (`R1`–`R19`).
- `docs/SPEC.md` — Full build specification.
- `docs/FINDINGS.md` — `CONFIRM` resolutions, environment notes, and adversarial audit log (173 findings remediated across Stage 0 + Rounds 1–12).

## License

Dual-licensed under MIT OR Apache-2.0 (see [LICENSE](LICENSE)).
