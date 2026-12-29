# Using Strict Rust with Agent Frameworks & Orchestrators

Strict Rust focuses exclusively on **language, supply-chain, testing, mutation, and formal-proof verification** (`strict-check`). It intentionally does **not** ship CLI-specific PreToolUse/Stop hooks, shell command allowlists, container mount wrappers, role-switching files, or review JSON ceremonies.

Those workflow concerns belong in the agent framework you already use (Firstmate, GSD, Superpowers, Claude Code, Codex CLI, Antigravity, OpenCode, etc.) and in GitHub's native branch protection + `CODEOWNERS`.

---

## 1. The Recommended Core Pattern: Two-PR Separation

Even without tool hooks, you get strong separation of duties by splitting work into two kinds of pull requests:

### A. Spec / Test / Policy PR (`--allow-protected-changes`)
Changes any file matched by `[paths].protected` in `strict-rust.toml`:
- `spec/behaviour.md` (`## SR-NNN:` Given/When/Then scenarios)
- `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `crates/*/src/**/tests/**`
- `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`, `clippy.toml`, `deny.toml`, `rust-toolchain.toml`
- `strict-rust.toml`, `strict-rust.waivers.toml`, `.cargo/mutants.toml`, `.github/**`

Verification command:
```bash
strict-check verify --base origin/main --ci --allow-protected-changes --format text
```
- Downgrades `SR-T-PROTECTED` findings from errors to warnings so deliberate spec/test/policy changes pass while remaining visible in the receipt.
- GitHub `CODEOWNERS` + required PR review is the hard enforcement boundary for these PRs.

### B. Implementation PR (Default — No Override)
Changes only production code under `crates/*/src/**`.

Inner edit loop (agent):
```bash
strict-check fast --format json
```
PR gate (CI):
```bash
strict-check verify --base origin/main --ci --format text
```
- Any edit, addition, deletion, or rename of a test, spec, manifest, lint config, or CI file fails closed with `SR-T-PROTECTED`.
- Disconnecting, redirecting, or macro-generating `#[cfg(test)] mod tests;` fails with `SR-T-NAMES`.
- Bidirectional traceability checks (`SR-T-SCENARIOS`) ensure every `## SR-NNN:` scenario has a matching `sr_nnn` test and no test is untagged.
- Diff-scoped `cargo-mutants` ensures new production logic is actually exercised by the tests (`unresolved_survivors_max = 0`).

---

## 2. Integrating with External Agent Frameworks

### Firstmate / GSD / Superpowers (Phase-Based Orchestrators)
Map your orchestrator's phases directly onto Strict Rust artifacts:

| Orchestrator Phase | What the Agent Edits | Gate Command |
| --- | --- | --- |
| **Plan / Spec** | `spec/behaviour.md` (`## SR-NNN:` Given/When/Then, no vague words) | `strict-check fast --format json` |
| **Write Tests (TDD Red)** | `crates/*/tests/**` and `crates/*/src/**/tests.rs` named with `sr_nnn_*` | `strict-check verify --base origin/main --allow-protected-changes` (expect test failures only, zero `SR-SPEC-*` / `SR-T-SCENARIOS` errors) |
| **Implement (TDD Green)** | `crates/*/src/**` only | `strict-check fast --format json` on every iteration |
| **Verify / Ship** | Nothing extra (fix any surviving mutants or diagnostics) | `strict-check verify --base origin/main --ci --format text` — attach `target/strict-rust/receipt.json` to the PR/handoff summary |

Key tips for orchestrator prompts:
- **Never instruct the implementation worker to touch tests or configs.** If a test seems wrong or incomplete, stop and route back to the spec/test PR.
- **Treat `target/strict-rust/receipt.json` as the machine-readable exit criterion.** Do not accept "looks good" or "cargo test passed" without `verdict == "PASS"`.
- **Keep spec and implementation reviews in separate fresh sessions** when your orchestrator supports subagents or multi-agent reviews. Having a fresh reviewer check `spec/behaviour.md` for ambiguities and check tests for weak assertions replaces the old `review/*.json` files without brittle schema coupling.

### Claude Code / Codex CLI / Antigravity / OpenCode (Drop-In Prompt Block)
Add a short block like this to your project's `AGENTS.md` or `CLAUDE.md` (or global framework instructions):

```markdown
## Strict Rust Workflow

- Do NOT modify `Cargo.toml`, `crates/*/Cargo.toml`, `clippy.toml`, `deny.toml`,
  `rust-toolchain.toml`, `strict-rust.*`, `.cargo/mutants.toml`, `spec/**`, or test
  files during an implementation task. If a change or new dependency is genuinely
  required, stop and propose a separate spec/test/policy PR (which requires
  `--allow-protected-changes` and CODEOWNERS approval).
- Never add `unsafe`, `unwrap`, `expect`, `panic!`, indexing, unchecked arithmetic,
  `as` casts, wildcard enum matches, `#[allow(...)]`, `#[warn(...)]`, unwaivered
  `#[expect(...)]`, or inline `#[cfg(test)]`/`#[test]` inside unprotected `src/` files.
  Return typed errors with `?` and place unit tests in external `src/**/tests.rs`.
- In a spec/test/policy PR, add dependencies with `strict-check add <crate> [--dev]`
  (enforces `[catalog]` and `min_publish_age_days`; edits protected `crates/*/Cargo.toml`).
- Before finishing any edit pass, run `strict-check fast --format json`.
- For any unfamiliar rule ID, run `strict-check explain <RULE-ID>`.
- Before opening or updating a PR, run `strict-check verify --base origin/main --format text`
  and fix every error (including surviving mutants in `SR-M-SURVIVOR`).
```

### Optional Lightweight Hook (If You Want One)
Even though Strict Rust no longer ships role-isolation hooks, you can still configure your own CLI tool's stop/post-task hook to run:
```bash
strict-check fast --format text
```
That gives instant feedback on policy, AST, Clippy, spec, and nextest checks with zero fragile shell-parsing logic.

---

## 3. GitHub Enforcement Blueprint

Pair `strict-check verify` with GitHub repository settings so no agent can bypass the gate:

1. **Keep `.github/CODEOWNERS`** (scaffolded by `strict-check init`) updated with real team/owner handles covering:
   - `/strict-rust.toml`, `/strict-rust.waivers.toml`, `/.cargo/`, `/.github/`
   - `/Cargo.toml`, `/Cargo.lock`, `/crates/*/Cargo.toml`, `/clippy.toml`, `/deny.toml`, `/rust-toolchain.toml`
   - `/spec/`, `/crates/*/tests/`, `/crates/*/src/**/tests.rs`, `/crates/*/src/**/tests/`
2. **Enable Branch Protection on `main`:**
   - Require pull requests before merging.
   - Require review from Code Owners (so `--allow-protected-changes` PRs cannot merge silently).
   - Require status checks to pass (`verify (Linux)`, `fast (windows-latest)`, `fast (macos-latest)`).
   - Disable force pushes and branch deletions.
3. **Separate CI Workflows (Optional):** Keep your default PR workflow running `strict-check verify --base origin/${{ github.base_ref }} --ci` with **no** `--allow-protected-changes`. Only allow humans (via a label or manual approval) to re-run with `--allow-protected-changes` when reviewing a spec/test/policy PR.

---

## 4. Choosing an Assurance Tier

Configure `assurance` in `strict-rust.toml`:

- **`standard`** (default): Ideal for most apps, CLIs, and backend services. Enforces strict Clippy lints, AST scanner, scrubbed env, `cargo-deny` + catalog + publish-age checks, `spec/behaviour.md` linter, `SR-T-PROTECTED`, `SR-T-NAMES`, `SR-T-SCENARIOS`, and diff-scoped `cargo-mutants`.
- **`hardened`**: Adds Bolero unified property/fuzz testing (`cargo bolero`) and release-build `no-panic` linker verification (`#[no_panic::no_panic]`). Useful for parsers, codecs, protocol handlers, and safety-sensitive libraries.
  - Note: `cargo-bolero 0.13` compiles `lib test` with coverage instrumentation on stable Rust; place Bolero harnesses in `src/tests.rs` and list them under `[hardened].bolero_harnesses`.
  - Note: `no-panic` expands to `core::mem::forget` on its internal drop guard. Add a narrow, expiring waiver in `strict-rust.waivers.toml` and `#[expect(clippy::mem_forget, reason = "SR-W-0001")]` rather than relaxing `clippy::mem_forget`.
- **`critical`**: Adds strict pure-core boundary checks (`[proof].core_crates` must have zero ambient I/O crates or APIs), AST proof anti-cheat analysis (banning `admit()`, non-Kani/unconstrained `assume()`, `external_body`, helper smuggling), and pluggable `kani` or `verus` formal verification (`--ci` fails closed if the prover is missing).

---

## 5. Waivers & Equivalent Mutants

- **Scoped Waivers (`strict-rust.waivers.toml`):** Only for genuine tool/macro requirements (like `no-panic` + `clippy::mem_forget`). Every waiver requires an ID, exact file path, lint name, justification, and future expiry date:
  ```toml
  [[waiver]]
  id = "SR-W-0001"
  file = "crates/app-core/src/lib.rs"
  lint = "clippy::mem_forget"
  reason = "no-panic proc-macro expands to core::mem::forget on its internal drop guard"
  expires = "2027-06-30"
  ```
- **Equivalent Mutants (`.cargo/mutants.toml`):** Only `exclude_re = [...]` is permitted (`exclude_globs` and other keys are rejected). Each entry is validated at load time: it must be at least 8 characters and contain `:` with at least 3 characters on each side (for example `"crates/app-core/src/lib.rs: in parse: replace parse with 0"`), matched literally against `<file>: in <fn_name>: <replacement>` so broad fragments like `"true"`, `"return"`, `": true"`, or `"Some("` are rejected immediately. Because `.cargo/mutants.toml` is in `[paths].protected`, any change requires `--allow-protected-changes` and `CODEOWNERS` review.
- **Windows Environment Note:** `strict-check` scrubs dangerous compiler/cargo env vars before invoking tools, while preserving required Windows OS/MSVC discovery variables (`SYSTEMDRIVE`, `WINDIR`, `PROGRAMFILES`, `PROGRAMFILES(X86)`, `PROGRAMW6432`, `PROGRAMDATA`, `LIB`, `LIBPATH`, `INCLUDE`, `COMSPEC`, `PATHEXT`) so `rustc` can locate `link.exe` without `vcvars64.bat`. On hardened hosts, ensure those directories are owned and writable only by administrators.
