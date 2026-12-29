# Strict Rust

Strict Rust is a lean, language-focused policy, testing, and verification harness (`strict-check`) built on the thesis:

> **If Rust is great for agentic coding because of the constraints built into the language, what happens when we add enforceable constraints around the code itself?**

Instead of shipping brittle CLI-specific agent hooks, shell allowlists, or container wrappers, Strict Rust focuses exclusively on **making Rust code verifiable and producing a deterministic PASS/FAIL receipt**. Agent orchestration, planning, and role separation are delegated cleanly to external frameworks (Firstmate, GSD, Superpowers, Claude Code, Codex CLI, Antigravity, OpenCode, etc.) paired with GitHub `CODEOWNERS` and branch protection — see **[docs/AGENT-WORKFLOWS.md](docs/AGENT-WORKFLOWS.md)**.

## Assurance Tiers

Configure `assurance` in `strict-rust.toml`:

| Tier | What it enforces |
| --- | --- |
| `standard` | Pinned stable toolchain (`1.99.1`, Edition 2024), strict Clippy lints (`forbid` `unsafe`, `deny` `unwrap`/`expect`/`panic`/indexing/unchecked arithmetic/`as`/wildcard enum matches/`#[allow]`), AST scanner (`#[warn]`, `macro_rules!`, doctests, `include!`/`#[path]`, symlinks), scrubbed env, `cargo-deny` + `[catalog]` + crates.io publish-age gate, spec linter (`spec/behaviour.md`), protected-path git diff guard (`SR-T-PROTECTED`), detached test-module guard (`SR-T-NAMES`), bidirectional scenario coverage (`SR-T-SCENARIOS`), and diff-scoped `cargo-mutants` (`unresolved_survivors_max = 0`). |
| `hardened` | Everything in `standard` plus Bolero fuzz/property harness checks (`cargo bolero`) and release `no-panic` linker verification (`#[no_panic::no_panic]` + profile validation). |
| `critical` | Everything in `hardened` plus pure-core I/O/dependency boundary enforcement (`[proof].core_crates`), anti-cheat AST analysis (banning `admit()`, non-Kani/unconstrained `assume()`, `external_body`, aliased/transitive helper smuggling), and pluggable `kani` or `verus` proof runners (`--ci` fails closed if the prover is missing). |

## CLI Subcommands

```text
strict-check init                                           Scaffold pure Rust template, lints, CODEOWNERS, and CI
strict-check fast [--format text|json]                      Sub-30s policy/AST/spec/clippy/nextest gate
strict-check add <crate> [--dev]                            Add a catalog-approved, publish-aged crate
strict-check verify --base <ref> [--ci] [--allow-protected-changes]
                                                            Full gate + mutation/hardened/proof receipt
strict-check explain <RULE-ID>                              Explain any SR-* diagnostic rule
```

## Quickstart

Build the harness workspace:

```bash
cargo build --release --bin strict-check
```

Initialize and verify a project (or run against the bundled `template/`):

```bash
strict-check init
strict-check fast
strict-check verify --base origin/main --format text
```

For deliberate spec, test, or policy PRs (reviewed via `.github/CODEOWNERS`), pass `--allow-protected-changes` to downgrade `SR-T-PROTECTED` findings from errors to warnings while keeping them visible in the receipt.

Verify the harness itself:

```bash
cargo clippy --all-targets --all-features -- -D warnings
cargo test --no-fail-fast
```

## Agent Orchestrator Integration

See **[docs/AGENT-WORKFLOWS.md](docs/AGENT-WORKFLOWS.md)** for:
- The Two-PR Pattern (Spec/Test/Policy PR vs. Implementation PR)
- Integration guidance for Firstmate, GSD, Superpowers, Claude Code, Codex CLI, Antigravity, and OpenCode
- A drop-in `AGENTS.md` / `CLAUDE.md` prompt block
- GitHub `CODEOWNERS` + branch protection blueprint
- Tier selection, waivers (`no-panic` + `clippy::mem_forget`), and `.cargo/mutants.toml` equivalent mutants

## Repository Layout

- `crates/strict-check/` — CLI, policy, AST scanner, protected-path diff guard, detached test-module guard, supply-chain checks, mutation testing, hardened & critical gates.
- `template/` — Reference Rust workspace embedded by `strict-check init` (including `.github/CODEOWNERS` and `.github/workflows/strict-rust.yml`).
- `redteam/` — Regression fixtures (`R1`–`R10`, `R12`, `R14`–`R19`).
- `docs/AGENT-WORKFLOWS.md` — Practical guide for pairing Strict Rust with external agent frameworks.
- `docs/SPEC.md` — Original full build specification.
- `docs/FINDINGS.md` — `CONFIRM` resolutions, environment notes, and adversarial audit log.

## License

Dual-licensed under MIT OR Apache-2.0 (see [LICENSE](LICENSE)).
