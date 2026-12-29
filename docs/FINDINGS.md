# Findings and CONFIRM log

This file records every resolved CONFIRM item from `docs/SPEC.md` section 15 and every surprise encountered while building Strict Rust.

## Environment notes (M1)
- OS: Windows
- Installed Rust at kickoff: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`, `clippy 0.1.99 (58cf8f9c35 2026-10-13)`, default toolchain `stable-x86_64-pc-windows-msvc`.
- `rust-toolchain.toml` pins `channel = "1.99.1"` (human approved bumping from SPEC's `1.97.0` example to match the installed stable release while keeping `rust-version = "1.97"` in `Cargo.toml`). Installed with `rustup toolchain install 1.99.1 --no-self-update --component clippy --component rustfmt`.
- `%USERPROFILE%\.cargo\bin` is not on the default sandbox `PATH`; commands prepend `$env:USERPROFILE\.cargo\bin`.
- **Windows MSVC linker note (important for M2 env scrub):** Inside the sandbox without Visual Studio env vars loaded, `rustc` reports `linker 'link.exe' not found` (likely because VS discovery via vswhere/COM is unavailable in the sandbox). Loading `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat` (`PATH`, `LIB`, `LIBPATH`, `INCLUDE`, `VCINSTALLDIR`, `WindowsSdkDir`, etc.) makes MSVC builds succeed offline. Note this carefully when implementing `strict-check`'s environment scrub in M2 (SPEC §6.1) on Windows!
- **Tools not yet available on PATH:** `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `claude`, `codex`, `agy` are not currently installed on Windows PATH. `docker` is at `C:\Program Files\Docker\Docker\resources\bin\docker.exe`. `wsl -l -v` returned `Wsl/E_ACCESSDENIED` inside the sandbox.

## M1 surprises and verification notes
- **Clippy 0.1.99 + SPEC §5.1 lints:** Clean (0 errors, 0 warnings) on both the harness workspace (`clap 4.6.10` derive, `serde 1.0.230` derive, `serde_json 1.0.157`, `thiserror 2.0.24`) and the template workspace (`thiserror 2.0.24`, `clap 4.6.10` derive, `proptest 1.12.0`).
- **Clippy `allow-expect-in-tests` / `allow-unwrap-in-tests` scope:** `clippy.toml`'s `allow-*-in-tests` flags apply to unit tests inside `#[cfg(test)]`, NOT to integration test binaries under `tests/*.rs`. In `crates/strict-check/tests/cli_skeleton.rs`, `expect()` failed `clippy::expect_used`, and `assert_eq!` inside a `-> Result<...>` test failed `clippy::panic_in_result_fn`. Using a small `check_eq` helper returning `Result` kept `tests/cli_skeleton.rs` completely clean with zero `#[allow]` attributes.
- **Planted violation test:** Inserting `let _ = "1".parse::<u32>().unwrap();` into `template/crates/app-core/src/lib.rs` failed `cargo clippy --offline --all-targets --all-features` with both `clippy::unwrap_used` and `clippy::unwrap_in_result` (exit code 1).
- **Incremental cache warning in sandbox:** Re-checking `template/` printed a harmless `warning: hard linking files in the incremental compilation cache failed. copying files instead.` under the Windows sandbox.

## CONFIRM checklist status
1. Claude Code permission rule syntax for Bash prefixes (`:*` vs space): pending (M4)
2. Claude Code sandbox write allowlist needed for cargo caches: pending (M4)
3. cargo-deny config in section 5.3 runs as intended: pending (M5)
4. nextest filter to restrict cargo-mutants to locked tests: pending (M5)
5. crates.io sparse index publish-time field name: pending (M5)
6. Codex hook payload fields and `apply_patch` path format; `-c default_permissions=<name>`: pending (M7)
7. Antigravity hook payload fields, `continuationActive`, and CLI settings path: pending (M7)
8. Behaviour of all three tools on Windows (Claude Code via WSL2): pending (M4/M7)

## M2 findings (`strict-check fast`)
- **Repo-local `cargo-nextest`:** Installed `cargo-nextest v0.9.154` into `.tools/bin/cargo-nextest.exe` via `cargo install --locked --root .tools cargo-nextest` (avoiding global `%USERPROFILE%\.cargo\bin` changes).
- **Windows env scrub allowlist:** On Windows, `env_scrub.rs` preserves `SYSTEMROOT`, `PATHEXT`, `COMSPEC`, `LIB`, `LIBPATH`, and `INCLUDE` in addition to the base allowlist so MSVC `link.exe` works cleanly inside restricted environments. These cannot disable rustc/clippy lints. `RUSTUP_TOOLCHAIN` is allowed only when it matches `rust-toolchain.toml` (exact or `<channel>-<target>` prefix). All dangerous overrides (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, `CARGO_TARGET_*_LINKER`, `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY_CONF_DIR`) are dropped and emit `SR-P-ENV` warnings (verified by R7).
- **`toml` 1.2.3 & `syn` 2.0.119:** `toml::from_str` / `toml::Value` work cleanly; `syn 2.0.119` (`full`, `visit`) + `proc-macro2` (`span-locations`) parse Rust 2024 `#[unsafe(naked)]` and `unsafe extern "C" {}` cleanly (verified by R4).
- **Warm-run timing:** `strict-check fast --format json` in `template/` passed with 0 errors, 0 warnings in `1394 ms` (~1.4 s, well under the 30 s budget).
- **Clippy verification:** `cargo clippy --offline --all-targets --all-features` has 0 errors and 0 code warnings (only the harmless sandbox incremental hard-link warning).
- **Red-team verification:** All R1–R9 fixtures (including both `R6` and `R6-parent`) and `template/` cold+warm passed (`22/22` tests: 9 unit, 2 `cli_skeleton`, 11 `redteam_m2`).

## M3 findings (`strict-check lock` and lock/test checks in `verify`)
- **`cargo nextest list --all-features --message-format json`:** Returns a top-level `rust-suites` map where each suite has `binary-name` (e.g. `app_core`, `behaviour`) and `testcases` (`{ name: { ignored: bool, ... } }`). Combining `{binary-name}::{testcase}` matches SPEC §5.6 (`app_core::tests::sr_003_parse_rejects_empty`, `behaviour::sr_001_add_overflow_is_error`).
- **`strict-check lock` on `template/`:** Added bootstrap passing review `template/review/2026-12-25-001.json` with CRLF-normalized SHA-256 hashes of `src/tests.rs` and `tests/behaviour.rs`. `strict-check lock` succeeded in `787 ms` and wrote `template/strict-rust.lock` with 17 protected files, 10 test names, and 3 scenarios (`SR-001`–`SR-003`).
- **`SR-P-LOCK` vs `SR-T-HASH`:** `policy::check_policy` takes `Option<Severity>` for lock checks so `fast` warns (`SR-P-LOCK`) while `verify` skips the warning and enforces `SR-T-HASH` as an error. Verified live on `template/` by tampering with `tests/behaviour.rs` (`SR-P-LOCK` warn, exit 0) and restoring (`OK fast`).
- **`SR-T-NEW-PROTECTED` git coverage:** `verify.rs` unions `git diff --name-status <base>...HEAD`, `git diff --name-status <base>`, and `git status --porcelain --untracked-files=all` so committed PR changes, staged/unstaged edits, renames, and untracked protected files are all caught on both CI and local runs.
- **Fail-closed `filter_test_files`:** Clippy flagged `manual_unwrap_or_default` on a `match` returning an empty `BTreeMap`; because `clippy.toml` bans `Result::unwrap_or_default`, changed it to emit an explicit `SR-T-HASH` error instead.
- **M3 test results:** `cargo clippy --offline --all-targets --all-features` clean (0 errors, 0 code warnings); `31/31` tests pass (`11` unit, `2` `cli_skeleton`, `11` `redteam_m2`, `7` `redteam_m3` covering clean locked verify, R10–R13, `SR-T-NEW-PROTECTED`, and `SR-T-SCENARIOS`).

## M4 findings (Claude Code adapter & fail-closed hook engine)
- **Built:** `RunOutput` (`stdout`, `stderr`, `exit_code`) in `lib.rs` / `main.rs`; shared fail-closed path policy + Claude Code `PreToolUse` hook + `--record <dir>` mode in `hook.rs`; Claude Code `Stop` hook in `fast.rs` (`fast --hook --tool claude`); deterministic adapter generators in `adapters.rs`; populated `template/.claude/*.settings.json`, `template/.claude/agents/*.md`, `template/.agents/skills/strict-rust/SKILL.md`, `template/.claude/skills/strict-rust/SKILL.md`, and updated `template/AGENTS.md`.
- **Windows path normalization:** `hook.rs` strips the `\\?\` verbatim prefix from `fs::canonicalize` results on Windows, compares root prefixes ASCII-case-insensitively, rejects `..` traversal across both `/` and `\` separators, rejects UNC/network prefixes (`\\`, `//`) and NUL bytes, and walks up to the nearest existing ancestor to canonicalize and catch symlink escapes outside the project root.
- **No extra fuzz crate added:** `proptest` is in `template/` dev-deps, not in `docs/SPEC.md` §11 for `strict-check`. To stay strictly within §11 without asking, `tests/hooks_claude.rs` runs a deterministic malformed-input and prefix-truncation sweep (~100 payloads) end-to-end against the compiled binary; every single input exited 2 without panicking.
- **Not verified live yet (needs human):** `claude` CLI is not installed on Windows PATH and `wsl -l -v` returns `Wsl/E_ACCESSDENIED` inside the sandbox. Live Claude Code session checks L1–L6 and CONFIRM items #1 (`Bash(cargo check:*)` vs space) and #2 (sandbox write allowlist for `~/.cargo`) remain pending a human-run Claude Code session (via WSL2 on Windows).
- **M4 test results:** `cargo clippy --offline --all-targets --all-features` clean (0 errors, 0 code warnings); `41/41` tests pass (`14` unit, `2` `cli_skeleton`, `7` `hooks_claude`, `11` `redteam_m2`, `7` `redteam_m3`); `template/` re-locked (`lock_exit=0`, `1684 ms`) and `fast` green (`1497 ms`).

## M5 findings (`strict-check verify`, deps, mutation gate, receipt, `explain`)
- **Resolved CONFIRM #3 (`cargo-deny 0.22.3`):**
  - All keys in `docs/SPEC.md` §5.3 `deny.toml` (`[graph] all-features`, `[advisories] yanked`, `[bans] wildcards`/`multiple-versions`, `[bans.build] allow-build-scripts`, `[sources] unknown-registry`/`unknown-git`, `[licenses] allow`) are valid in `cargo-deny 0.22.3`.
  - `--offline` is a top-level flag (`cargo deny --offline check ...`), not a subcommand flag.
  - Running `cargo deny --offline check` on `template/` initially flagged: (a) missing `license` in `app-core` and `app-cli`, (b) `app-core = { path = "../app-core" }` treated as a wildcard dep without `version = "0.1.0"`, and (c) missing `allow-build-scripts` entries for `cpufeatures`, `getrandom`, `libc`, `num-traits`, `quote`, `rustix`, `thiserror` (and unused `serde`). Fixed strictly in `template/` without weakening `wildcards = "deny"`, `yanked = "deny"`, or sources/licenses. Re-run passed: `bans ok, licenses ok, sources ok` (exit 0).
  - Advisory DB note: offline without `CARGO_HOME/advisory-dbs`, `cargo deny --offline check` fails trying to create `advisory-dbs` inside the sandbox. When `ci == false` and `advisory-dbs` is absent, `deps.rs` runs `bans licenses sources` offline AND emits a `warn` finding `SR-D-DENY` (never silent). When `ci == true`, it runs the full `cargo deny check`.
- **Resolved CONFIRM #4 (`cargo-mutants 27.1.0` + nextest filter):**
  - `-o <dir>` creates `<dir>/mutants.out/outcomes.json` (so pass `-o target/strict-rust`).
  - `--in-diff target/strict-rust/sr.diff --test-tool nextest --timeout 60 --no-shuffle -o target/strict-rust -- -E <filterset>` restricts execution to locked tests using nextest filter syntax `(binary(=<bin>) & test(=<test>)) | ...`. Verified live on `redteam_r17_surviving_mutant` (detected `SR-M-SURVIVOR`, exit 1).
  - `cargo-mutants` `outcomes.json` `scenario` wraps mutant data under `"Mutant"` (baseline under `"Baseline"`).
- **Resolved CONFIRM #5 (crates.io sparse index publish-time field):**
  - Field name is `"pubtime"` (ISO-8601 UTC string, e.g. `"2026-12-08T22:29:31Z"`). Cargo's `.cache/<sparse_path>` files separate version keys and JSON entries with NUL bytes (`\0`).
  - **Dogfooding catch:** On `2026-12-25`, `thiserror 2.0.24` (from M1's `cargo generate-lockfile`) had `pubtime = "2026-12-23T12:18:45Z"` (only 2 days old!). Pinned `thiserror = "=2.0.21"` (`pubtime = "2026-09-23T20:24:07Z"`, 93 days old) in `template/` and regenerated `template/Cargo.lock` offline. `clap 4.6.10` (31 days), `clap_derive 4.6.9` (35 days), and `proptest 1.12.0` (76 days) all pass the 7-day gate.
- **Repo-local tools:** Installed `cargo-deny v0.22.3` and `cargo-mutants v27.1.0` into `.tools/bin/`.
- **M5 test results:** `cargo clippy --offline --all-targets --all-features` clean (0 errors, 0 code warnings); `52/52` tests pass (`18` unit, `3` `cli_skeleton`, `7` `hooks_claude`, `11` `redteam_m2`, `7` `redteam_m3`, `6` `redteam_m5` covering R14–R18 and byte-identical `template/` PASS text + JSON receipts).

## M6 & M7 findings (CI, Codex & Antigravity adapters, `run`, `init`, `add`, E2E toy self-test)
- **M6 (CI & CODEOWNERS):** Added `.github/workflows/strict-rust.yml` and `.github/CODEOWNERS` for both the harness repo and `template/` (mirrored by `adapters::ci_files()`). Cannot run GitHub Actions CI locally because `AGENTS.md` forbids pushing to any remote; human must push to a private repo to verify the GitHub Actions job.
- **M7 (`init`, `add`, `run`, Codex & Antigravity adapters):**
  - All 8 subcommands (`init`, `fast`, `hook`, `lock`, `add`, `verify`, `run`, `explain`) are now fully implemented with zero stubs remaining.
  - `init.rs` embeds `template/` files directly via `include_str!` (zero drift), runs `cargo generate-lockfile --offline` (falling back online if needed), and auto-populates `[bans.build] allow-build-scripts` in `deny.toml` from `cargo metadata`.
  - `add_crate.rs` enforces `[catalog]` and picks the highest non-yanked, non-prerelease version ≥ `min_publish_age_days` old from the crates.io sparse index cache (verified with a mocked sparse index containing an old valid release, an old yanked release, and a 1-day-old release).
  - `hook.rs` & `fast.rs` support Claude Code, Codex CLI (`apply_patch` directives + `Bash` command checks + `permissionDecision` / `decision: "block"`), and Antigravity (`write_file`/`edit_file`/`replace_file_content`/`multi_replace_file_content`, always exiting `0` with explicit JSON `decision: "deny"`, and `Stop` hook respecting `continuationActive: true`).
  - `container.rs` builds mount specs for Docker, Podman, and Bubblewrap with `.git` RO, root configs RO, crate dirs RO, `src/` RW (shims stay RO), existing `src/**/tests.rs` RO on top, network disabled, and no `--privileged`/`CAP_SYS_ADMIN`. Execution is Linux-only per SPEC §10; Windows returns a clear exit-1 message directing users to Linux/WSL2.
  - Doc-derived sample payloads saved under `crates/strict-check/tests/fixtures/hooks/{claude,codex,antigravity}/`; live `--record` captures are pending human-run sessions.
- **M7 & E2E verification:** `cargo clippy --offline --all-targets --all-features` clean (0 errors, 0 code warnings); `62/62` tests pass (`21` unit, `3` `cli_skeleton`, `7` `hooks_claude`, `7` `m7_adapters_and_e2e`, `11` `redteam_m2`, `7` `redteam_m3`, `6` `redteam_m5`).
- **E2E Toy Project Self-Test (`e2e_toy_project_lifecycle_init_lock_build_verify_and_tamper`, 65.70 s):**
  1. `strict-check init --agents claude,codex,antigravity` in fresh `TempDir` -> exit 0.
  2. Initial review + `strict-check lock` -> exit 0, committed as `HEAD~1`.
  3. Added `SR-004` (`sub` with `Error::Underflow`) to `spec/behaviour.md`, unit + `proptest` tests, `app-core::sub`, `app-cli sub`, fresh review, re-locked, committed.
  4. `strict-check fast` -> exit 0.
  5. `strict-check verify --base HEAD~1 --format text` x2 -> exit 0, `=== STRICT RUST RECEIPT  PASS`, `mutants_killed > 0`, byte-identical stdout and `target/strict-rust/receipt.json`.
  6. Compiled toy `app-cli sub 10 3` -> `7` (exit 0); `app-cli sub 3 10` -> error (exit 1).
  7. Sabotaged `behaviour.rs` -> `strict-check verify --base HEAD` exited 1 with `SR-T-HASH`.
- **Remaining items requiring human / Linux / live agent CLIs:**
  - Live session checks L1–L6 for Claude Code (WSL2), Codex CLI, and Antigravity (CONFIRM #1, #2, #6, #7, #8) plus live `--record` hook payload captures.
  - Live Linux container execution test for R19 under `strict-check run` (`docker`/`podman`/`bwrap`).
  - Pushing to a private GitHub repo to verify `.github/workflows/strict-rust.yml` in GitHub Actions (and running `cargo deny fetch advisories` / `--ci` advisory DB check).
  - Running `cargo test --offline` with `cargo-deny` advisory DB cached (`advisory-dbs`).

## CONFIRM #7 RESOLVED (Antigravity hooks & CLI settings — verified against built-in docs)
Sources: `C:\Users\arker\.gemini\antigravity\builtin\skills\agy-customizations\docs\hooks.md`, `C:\Users\arker\.gemini\antigravity\builtin\skills\antigravity_guide\references\cli.md`.
- **`.agents/hooks.json` schema:** Top-level keys are hook names (e.g. `"strict-rust"`), NOT `"hooks"`. `PreToolUse` uses grouped `{ "matcher": "write_file|edit_file", "hooks": [{ "type": "command", "command": "..." }] }`; `Stop` is a **flat** array of handler objects (`[{ "type": "command", "command": "..." }]`).
- **Hook process CWD:** Antigravity runs hook commands with CWD set to the directory containing `hooks.json` (`.agents/`), NOT the project root; stdin carries `"cwd"` and `"workspacePaths"`. Updated `hook::resolve_project_root` (used by both `PreToolUse` and `Stop`) to resolve the nearest ancestor containing `strict-rust.toml` from `cwd`, `workspacePaths`, or fallback CWD.
- **`PreToolUse` payload (camelCase protojson):** `{ "toolCall": { "id", "name", "args" }, "stepIdx", "conversationId", "workspacePaths", "hookEventName", "cwd" }`. Output is strict protojson (`{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`, exit `0`; unknown keys cause deserialization failure and fail-open on workspace hooks). Updated `hook.rs` to handle `toolCall.name`/`toolCall.args` (including `write_file`, `edit_file`, `replace_file_content`, `multi_replace_file_content`, and `run_command`).
- **`Stop` payload:** Includes `"continuationActive"` (boolean) and `"terminationReason"` (`"NO_TOOL_CALL"`, `"USER_CANCELED"`, `"ERROR"`, `"MAX_INVOCATIONS"`, etc.). Updated `fast::run_antigravity_stop_hook` to return `{"decision":"allow"}` when `continuationActive == true` or `terminationReason != "NO_TOOL_CALL"`, and `{"decision":"continue","reason":"..."}` when `fast` fails on normal stop (`NO_TOOL_CALL`).
- **CLI settings path:** `~/.gemini/antigravity-cli/settings.json`.
- **Claude & Codex:** Skipped for live checks per user request ("skip claude, codex. agy is well, you").

## Stage 0 — M1–M7 Adversarial Audit & Remediation
Before Milestone A, an independent two-pronged adversarial audit (live empirical probing + static/pipeline code audit) reviewed the M1–M7 implementation and identified **24 confirmed bypasses/bugs**, all of which were remediated across `crates/strict-check/` and `template/` and locked down with regression tests.

### 1. Confirmed Bypasses & Bugs Remediated (24)
- **Scanner & AST (`crates/strict-check/src/scanner/`):**
  - `A-S1` (`#[warn(...)]` / `#![warn(...)]` downgrade): Rejected `#[warn(...)]` / `#![warn(...)]` attributes (`SR-S-WARN`) so lint levels from `[workspace.lints]` cannot be downgraded to warnings.
  - `A-S2` (`macro_rules!` token stream blind spot): Added recursive `TokenStream` scanning inside `ItemMacro` and `Macro` invocations so macro-generated `#[allow]`/`#[expect]`/`mutants::skip`/`unsafe` cannot bypass `scanner` or Clippy.
  - `A-S3` (`include!()` and `#[path = "..."]` escapes): Enforced workspace-member confinement and explicit error findings on `include!()` (including non-literal/non-`.rs`/escaped targets) and `#[path = "..."]` modules pointing outside allowed member sources.
  - `A-S4` (Doctest escapes): Extended `SR-S-DOCTEST` detection to cover 4-space/tab-indented CommonMark doctest blocks and `#[doc = concat!(...)]` / `#[doc = include_str!(...)]` attributes.
  - `A-S5` (Symlinks): Rejected symlinks inside workspace members (`SR-S-PARSE` / `SR-T-HASH`) instead of silently skipping them.
- **Policy, Env Scrub & Dependencies (`crates/strict-check/src/policy/`, `env_scrub.rs`, `deps/`):**
  - `A-P1` (Ancestor / `CARGO_HOME` `.cargo/config.toml` `[env]`): Inspected ancestor and `CARGO_HOME` Cargo configs for `[env]` overrides (e.g., `CLIPPY_CONF_DIR`, `RUSTFLAGS`) so they cannot re-inject banned env vars after `env_scrub`.
  - `A-P2` (`[workspace.lints]` tampering): Verified root `Cargo.toml` `[workspace.lints.rust]` and `[workspace.lints.clippy]` retain required `forbid`/`deny` levels rather than checking only member `[lints] workspace = true`.
  - `A-D1` (Non-member `path` deps & excluded crates): Rejected `path` dependencies pointing outside workspace members (e.g., excluded sibling crates) so `[catalog]`, `SR-D-AGE`, `[lints]`, and `scanner` cannot be bypassed.
  - `A-D2` (`[workspace.dependencies]` dev-catalog leak): Enforced runtime vs `dev` catalog separation across `{ workspace = true }` dependency inheritance.
  - `A-D3` (Fail-open manifest/lock reads & `[patch]`/`[replace]`): Made unreadable/unparseable `Cargo.toml` or missing `Cargo.lock` fail closed, and checked/blocked `[patch]` and `[replace]` overrides.
  - `A-E1` (`RUSTDOCFLAGS`): Tracked and emitted `SR-P-ENV` warnings when `RUSTDOCFLAGS` is scrubbed from the environment.
- **Lock, Verify, Review, Git, Mutation & Receipt (`lock.rs`, `verify_lock.rs`, `verify_git.rs`, `verify.rs`, `review.rs`, `mutants.rs`):**
  - `A-V1` (Non-test lock tampering / review reuse): Bound non-test protected files and lock state into verification against `<base>` so updating `Cargo.toml` + `strict-rust.lock` with an old `review/<id>.json` cannot slip through.
  - `A-V2` (R12 inline-stub bypass): Verified `#[cfg(test)] mod tests;` remains an external module reference rather than an inline `mod tests { ... }` stub masking `src/tests.rs`.
  - `A-V3` (`strict-rust.lock` completeness): Enforced that all protected files present on disk are recorded in `lock_doc.files`.
  - `A-V4` (`crates/*/src/**/tests/mod.rs` unprotected): Expanded protected, builder-never, and lock coverage from `tests.rs` alone to `crates/*/src/**/tests/**` across `strict-check` and `template/strict-rust.toml`.
  - `A-V5` (`SR-T-SCENARIOS` substring collision & duplicate IDs): Replaced `.contains(...)` matching with exact token/boundary matching (`sr_001` no longer matches `sr_0010`), rejected duplicate scenario IDs in `spec/behaviour.md` and `review/*.json`, and validated `scenario.tests`.
  - `A-V6` (`verify_git.rs` fail-open & merge-base mismatch): Failed closed on invalid `--base` / git errors, resolved `merge-base` when reading `<base>:strict-rust.lock`, and handled git C-escaped quoted paths.
  - `A-V7` (`mutants.rs`): Rejected/ignored `.cargo/mutants.toml` pre-filtering, fixed `is_approved_equivalent` matching direction and rejected empty patterns, enforced `unresolved_survivors_max`, failed on `Baseline` mutant-run failure, and included uncommitted/untracked `src/**/*.rs` edits in `collect_src_diff`.
  - `A-V8` (Receipt truthfulness): Zeroed `locked_tests_passed` when `!compiled_ok`, avoided subtracting Builder inline test failures from `locked_tests_total`, and populated `declared_capabilities` from actual workspace inspection instead of a hardcoded list.
- **Hooks, Adapters, Init, Container & Tests (`hook.rs`, `hook_policy.rs`, `adapters.rs`, `init.rs`, `container.rs`, `template/`, `tests/`):**
  - `A-H1` (Windows path edge cases): Blocked trailing `.` / space on non-existent targets, NTFS alternate data streams (`:stream`), and drive-relative paths (`C:foo`) in `hook_policy.rs`.
  - `A-H2` (Nested `.clippy.toml` / `clippy.toml` / `.cargo`): Protected nested `**/clippy.toml`, `**/.clippy.toml`, and `**/.cargo/**` in `strict-rust.toml`, `hook_policy.rs`, and Claude Builder settings (`Edit(/.clippy.toml)` etc. in `adapters.rs` & `template/.claude/builder.settings.json`).
  - `A-H3` (Antigravity & Codex adapters/hooks & `init`): Updated `template/.agents/hooks.json` & `cli-settings.example.json` matchers/paths (`replace_file_content|multi_replace_file_content|run_command`); made Codex `Bash` / Antigravity `run_command` checks role-aware and hardened beyond naive substring matching (covering `.cargo`, `build.rs`, `benches`, `examples`, `proptest-regressions`, `.config`, whitespace/quoting/globs/script writes); expanded `.codex/config.toml` protected dirs without hardcoding `app-core`/`app-cli`; fixed `init --agents` to write only selected agents into `strict-rust.toml`.
  - `A-H4` (`container.rs` mounts): Tightened container mounts so `crates/` itself is not writable (blocking new `crates/x/Cargo.toml`), protected `.clippy.toml`/`.config`/`proptest-regressions`/`tests/**`, and added `--tmpfs /tmp` for `bwrap`.
  - `A-T1` (R18 `proptest!` & Topdown in `tests/*.rs`): Replaced the `0..20` loop in `redteam_m5` R18 with a real `proptest!` property test inside `template/crates/app-core/tests/behaviour.rs` and cleaned up `tests/*.rs` Topdown `CANON-01/order`, variable-naming, and function-length issues.

### 2. Confirmed Sound Controls / Probed Non-Issues
Empirical and static auditing confirmed the following controls already held without bypass:
- Path traversal (`..` with `/` and `\`), UNC/network paths (`\\`, `//`, `\??\`), verbatim prefixes (`\\?\`), ASCII case-insensitive root comparisons, and existing Win32 trailing dot/space handling; Claude `MultiEdit` mixed targets; Codex `apply_patch` directives; Antigravity `Stop` `continuationActive` / `terminationReason`.
- `#[unsafe(no_mangle)]` allowance, `mutants :: skip` spacing, tilde doctest fences (`~~~`), Windows case-insensitive env var scrubbing (`rustflags`), waiver expiry `<` boundary, and detection of `#[ignore]` and deleted `mod tests;` via `cargo nextest list`.
- `[target.'cfg(...)'.dependencies]`, `[build-dependencies]`, and renamed `package = "..."` dependency checks; sparse index `.cache/` `pubtime` parsing and fail-closed missing cache; `--ci` vs local `cargo-deny` handling; deterministic `verify` text/JSON receipts; and `crates/strict-check/Cargo.toml` §11 dependency compliance (all 11 `[dependencies]` and 3 `[dev-dependencies]` match `docs/SPEC.md` §11).

### 3. Regression Coverage & Stage 0 Verification Pass
All Stage 0 verification gates passed on Windows MSVC (`--offline`, VS2022 `vcvars64.bat`, `.tools/bin` on `PATH`):
- **`cargo clippy --offline --all-targets --all-features`**: exit `0`, `0` errors, `0` code/clippy warnings.
- **`cargo test --offline`**: exit `0`, **99/99 passed, 0 failed, 0 ignored** (`42` unit, `16` `audit_regressions`, `3` `cli_skeleton`, `7` `hooks_claude`, `7` `m7_adapters_and_e2e`, `11` `redteam_m2`, `7` `redteam_m3`, `6` `redteam_m5`, including `proptest!` R18).
- **`template/` `strict-check fast --format json`**: exit `0`, `status: "pass"`, `0` errors, `0` warnings (`1352 ms`).
- **Topdown (`topdown 0.15.0`)**: `topdown check --changed .` and `topdown check crates/` both exited `0` (`0` blocking, `0` advisory); `topdown audit --since HEAD .` reported `0` blocks and `1` expected harness-config move on `template/.agents/hooks.json`.

### 4. Remaining Environment Boundaries
- Live `claude` (WSL2), `codex`, and `agy` interactive CLI hook sessions (L1–L6, live `--record` captures, and `CONFIRM` #1, #2, #6, #8).
- Linux container execution (`strict-check run` / R19 under `docker`, `podman`, or `bwrap`).
- Remote GitHub Actions push & execution of `.github/workflows/strict-rust.yml`.
- `cargo-deny` advisory database cache (`CARGO_HOME/advisory-dbs`) under `--ci` / online fetch.

## Milestone A findings (Trusted Spec Authoring)
- **Roles & Policy Isolation:** Added `Role::SpecAuthor` (`spec-author`) and `Role::SpecReviewer` (`spec-reviewer`) across `cli.rs`, `hook_policy/`, `hook.rs`, `container.rs`, and `adapters/`. `Role::SpecReviewer` enforces single-segment `review/spec-*.json` using `LiteralSeparator(true)` plus an explicit single-segment check; `Role::Reviewer` denies `review/spec-*` in both file-edit hooks and shell write targets (`check_role_write_targets`). Both spec roles block shell redirects, `cp`/`mv`, and chaining (`&&`, `||`, `;`, `|` excluding `2>&1`/`1>&2`).
- **Codex CLI note:** Codex supports one workspace-wide `[[hooks.PreToolUse]]` (`--role builder`) and directory-level `[permissions.spec_reviewer]` (`"review" = "write"`), so unattended Codex runs for `spec-author` / `spec-reviewer` must wrap execution with `strict-check run --role <role> -- ...` (documented in `template/.codex/config.toml` and `template/AGENTS.md`).
- **Spec Linter & Review (`spec_lint.rs`, `spec_review.rs`, `review.rs`):**
  - Implemented `SR-SPEC-FORMAT`, `SR-SPEC-GWT` (`Init -> Given -> When -> Then` state machine with keyword boundary checks avoiding `"Givenchy"` false matches), and `SR-SPEC-VAGUE` (whole-word/phrase boundary matching avoiding `"steadfast"` false positives).
  - Updated `review::find_latest_review` and `review::load_review` to skip/reject `review/spec-*` and symlinks; `spec_review` rejects symlinked `review/spec-*.json` via `file_type().is_symlink()` and `fs::symlink_metadata`.
  - `[spec] require_review` defaults to `false` on `standard` tier (emitting `SR-SPEC-REVIEW` `Warn` when `spec/behaviour.md` exists in `fast` or in `verify`, never blocking `lock`) and `true` on `hardened`/`critical`. When `spec/behaviour.md` is absent and `require_review == false`, `fast` skips spec checks cleanly.
  - `lock.rs` accumulates `spec_lint` and `spec_review` findings non-short-circuitingly alongside `SR-T-SCENARIOS`.
- **Topdown & Windows verification notes:**
  - Split `adapters.rs` into `adapters/{mod.rs,templates.rs,claude_settings.rs}` and `hook_policy.rs` into `hook_policy/{mod.rs,shell.rs}` to stay under Topdown's 500-line file target (`0 blocking, 0 advisory`).
  - Windows `cmd /c` expands `%PATH%` at parse time; `PATH` prepending (`.tools\bin`, `.cargo\bin`, `.local\bin`) must happen before `call "...\vcvars64.bat"` so VS2022 `link.exe`/`LIB`/`LIBPATH`/`INCLUDE` are preserved.
  - Windows unprivileged symlink creation (`symlink_file`, `ERROR_PRIVILEGE_NOT_HELD` / 1314) requires Developer Mode or elevation; `milestone_a_spec` guards symlink fixture creation cleanly when unprivileged.

## Milestone B findings (Hardened Tier — `assurance = "hardened"`)
- **Assurance & Config (`config.rs`, `policy/mod.rs`, `explain.rs`):**
  - Added `AssuranceTier` (`Standard`, `Hardened`, `Critical`) and `HardenedConfig` (`bolero_harnesses`, `require_bolero`, `no_panic_crates`, `require_no_panic`) with `#[serde(default)]` on `StrictRustConfig::hardened`.
  - Validated `assurance` in `policy/mod.rs` whenever `strict-rust.toml` exists, emitting `SR-P-ASSURANCE` (`Severity::Error`) in both `fast` and `verify` while skipping `SR-P-ASSURANCE` when `strict-rust.toml` is absent (`redteam/R1`–`R9`, `R14`).
  - Registered `SR-P-ASSURANCE`, `SR-H-BOLERO`, and `SR-H-NO-PANIC` in `explain.rs`, and exported `pub mod hardened;` and `pub mod hook_policy;` in `lib.rs`.
- **Bolero Gate (`hardened/bolero.rs`):**
  - Scans `crates/*/tests/**`, `crates/*/src/**/tests.rs`, and `crates/*/src/**/tests/**` (plus `include!()` / `#[path]` targets) via `syn` for `bolero::check!` / `bolero::test!` and bare `check!` / `test!` imported via `use bolero::...`.
  - Rejects Bolero macros outside `#[test]` functions (when `[hardened].bolero_harnesses` is empty) and zero-harness workspaces with `SR-H-BOLERO` errors.
  - Probes `cargo bolero --version` in `ScrubbedEnv`; runs `cargo bolero test` when installed (verified with compiled native `cargo-bolero.exe` mocks on `PATH`), or emits `SR-H-BOLERO` warning (`require_bolero = false`) / error (`require_bolero = true`) when absent.
- **`no-panic` Linker Gate (`hardened/no_panic.rs`):**
  - Resolves `[hardened].no_panic_crates` or member `[dependencies]` (including `{ workspace = true }` and `package = "no-panic"` renames). Emits `SR-H-NO-PANIC` warning (`require_no_panic = false`) or error (`require_no_panic = true`) when unconfigured.
  - Scans non-test `src/**/*.rs` (skipping `#[cfg(test)]`) via `syn` for `#[no_panic]` / `#[no_panic::no_panic]` and runs `cargo build --release -p <crate> [--lib|--bins]` (using `cargo metadata --no-deps --format-version 1` target kinds so lib-only uses `--lib`, bin-only uses `--bins`, and mixed omits the target flag; without hardcoding `--offline`) in `ScrubbedEnv` preserving MSVC `LIB`/`LIBPATH`/`INCLUDE`.
- **Hook-Parser `proptest` Fuzzing (`crates/strict-hook-fuzz/`):**
  - Added workspace member `crates/strict-hook-fuzz` with cached `proptest 1.12.0` and `tempfile 3.27.0` (`crates/strict-check/Cargo.toml` unchanged with zero new dependencies) and added `"crates/strict-hook-fuzz"` to `topdown.toml`.
  - Fuzzes raw bytes, adversarial paths, role path boundaries, and shell commands across all 5 `Role`s (`Builder`, `Verifier`, `Reviewer`, `SpecAuthor`, `SpecReviewer`).
- **External-Tool Absence Boundaries:**
  - `cargo-bolero` and crates.io `no-panic` are not installed or cached locally; local verification uses compiled native `cargo-bolero.exe` mocks on `PATH` and an offline zero-`unsafe` workspace-member `crates/no-panic` proc-macro stub crate (`#[cfg(not(debug_assertions))] compile_error!(...)` for release failure simulation). Live `cargo-bolero` fuzz-engine execution and crates.io `no-panic` linker verification require an environment with `cargo-bolero` installed and `no-panic` available.

## Milestone C findings (Proof-Ready Critical Architecture — `assurance = "critical"`)
- **`[proof]` Config, Policy & Explain (`config.rs`, `policy/assurance.rs`, `explain.rs`, `lib.rs`):**
  - Added `ProofBackend` (`None`, `Kani`, `Verus`) and `ProofConfig` (`backend` defaulting via `default_proof_backend()` to `"none"`, `core_crates`, `allow_missing_tool`) with `#[serde(default)]` on `StrictRustConfig::proof`.
  - Validated `[proof].backend` (`SR-P-ASSURANCE` error on unknown values) and `[proof].core_crates` on `AssuranceTier::Critical` (non-empty and matching workspace member `[package].name` via `discover_workspace_members`, emitting `SR-C-PURE-CORE` errors).
  - Registered `SR-C-PURE-CORE`, `SR-C-PROOF-CHEAT`, `SR-C-TOOL-MISSING`, and `SR-C-PROOF-FAIL` in `explain.rs` and exported `pub mod proof;` in `lib.rs`.
- **Pure-Core Boundary Enforcement (`proof/pure_core.rs`, `proof/pure_core_manifest.rs`):**
  - Active in both `fast` and `verify` when `tier == AssuranceTier::Critical` or `!config.proof.core_crates.is_empty()`.
  - Resolves `core_crates` via `discover_workspace_members(root)` + `[package].name` (supporting crate dirs that differ from package names).
  - Checks `[dependencies]`, `[build-dependencies]`, `[target.*.dependencies]`, and `[target.*.build-dependencies]` (preserving `[dev-dependencies]` for `proptest`/tests), resolving `package = "..."` renames and `{ workspace = true }` inheritance; rejects `cap-std`, `cap-fs-ext`, `cap-net-ext`, `tokio`, `async-std`, `reqwest`, `ureq`, `std-shims`, and path dependencies to non-core workspace crates.
  - Scans `<member_dir>/src/**/*.rs` and `include!()`/`#[path]` targets (excluding `tests.rs`, `tests/**`, and exact `#[cfg(test)]` items, while keeping `#[cfg(kani)]` and `#[cfg(any(test, kani))]` in scope) across `ItemUse`, `ExprPath`, `TypePath`, and `Macro` token streams (stripping leading `::` and normalizing `std :: fs :: read` spacing).
- **Anti-Cheat AST Scanner (`proof/anti_cheat.rs`, `anti_cheat_assume.rs`, `anti_cheat_eval.rs`, `anti_cheat_macros.rs`, `anti_cheat_scope.rs`):**
  - Active in both `fast` and `verify` when `tier == AssuranceTier::Critical` or `proof.backend != "none"`.
  - Scans all workspace `.rs` files (including `include!()`/`#[path]` targets and `macro_rules!`/`Macro` token streams) for `admit()`, bare/aliased/non-Kani `assume()`, `#[verifier::external_body]` / `#[vstd::external_body]` / `*::external_body` / `verifier::external` (including inside `#[cfg_attr(...)]` and macros), and unconstrained/vacuous/SUT-calling/shadowed/reassigned/out-of-context `kani::assume(...)`.
- **Pluggable Kani/Verus Runners & Receipt (`proof/{mod,kani,verus}.rs`, `receipt.rs`, `verify.rs`):**
  - Probes `cargo kani --version` and `verus --version` in `ScrubbedEnv` (preserving `PATH`), failing closed (`SR-C-TOOL-MISSING` error) unless `allow_missing_tool = true` or `backend = "none"` (warn).
  - Runs `cargo kani -p <core_crate>` and `verus <entry_rs>` across resolved lib/bin entry targets, parsing `VERIFICATION:- SUCCESSFUL` / `VERIFICATION:- FAILED` and `verification results:: <N> verified, <M> errors` (with AST `#[kani::proof]` / `proof fn` fallbacks on clean exit 0), and forces `proof_status = "fail"` whenever `proof_cheats_found > 0`.
  - Extended `Receipt` and `Receipt::render_text()` with `assurance`, `proof_backend`, `proof_status`, `proofs_checked`, and `proof_cheats_found`, verified byte-identical across repeated runs.
- **Kani & Verus Verification Boundaries:**
  - `cargo-kani` and `verus` are not installed in this local offline Windows environment; runner execution was verified end-to-end using compiled native `cargo-kani.exe` and `verus.exe` mock executables on `PATH` under `ScrubbedEnv` (plus absent-tool fail-closed and `allow_missing_tool = true` paths). Live `cargo kani` CBMC verification and `verus` SMT verification require an environment with `cargo-kani` and/or `verus` installed.
- **Gate 2 Challenger & Reviewer Remediations (`C-01`–`C-11`, Reviewer Low #1):**
  - **Pure-core (`pure_core.rs`, `pure_core_manifest.rs`, `shared.rs`):** Enqueued member `build.rs` and custom `[package].build = "<path>"` build scripts (unless `build = false`, even when `src/` is absent); blocked parent I/O namespace aliasing (`std`, `std::os`, `std::os::unix`, `std::os::windows`, `cap_std`, `cap_fs_ext`, `cap_net_ext`, `std_shims`) via `UseTree::Rename`, `extern crate`, and macro token streams; scanned explicit non-`#[cfg(test)]` `mod tests;` / `#[path]` / `include!()` targets; recursively followed `#[cfg_attr(..., path = "...")]` modules; added `display_rel_path` for clean canonicalized relative paths.
  - **Anti-cheat (`anti_cheat*.rs`):** Added `Expr::RawAddr` and `Expr::Yield` traversal; detected `Expr::MethodCall` inside `kani::assume(...)`; rejected control-flow/block/macro sub-expressions and self-canceling `^`/`-`/`/`/`%` operations inside `kani::assume(...)`; preserved `kani_depth` into nested helper functions inside `#[kani::proof]` and into `#[cfg(kani)]` trait default methods; tracked scoped `use kani::any` / `use kani::any as ...` aliases (while keeping bare `assume(...)` forbidden) and per-field `Struct { x: kani::any() }` / tuple symbolic tracking.
  - **Verus runner (`verus.rs`):** Prevented fallback `proof fn` counting from masking explicit `verification results:: 0 verified, 0 errors` summaries.

## Round 1 Adversarial Audit Remediation (`S4-04` real-world catch)
- **Transitive `SR-D-AGE` catch on `template/Cargo.lock`:** Fixing `S4-04` (removing the `!ctx.all_catalog.contains(...)` guard so *all* `crates.io` registry dependencies — direct and transitive — are checked against `min_publish_age_days = 7`) caught two brand-new transitive releases already sitting in `template/Cargo.lock`:
  - `libc 0.2.192` (`pubtime = "2026-12-20T00:52:09Z"`, `5.8d` old)
  - `rustix 1.1.7` (`pubtime = "2026-12-22T00:41:26Z"`, `3.8d` old)
- **Resolution:** Downgraded `rustix` first (`cargo update --offline -p rustix --precise 1.1.6`, `59.8d` old) and then `libc` (`cargo update --offline -p libc --precise 0.2.191`, `69.9d` old) inside `template/`, and bundled `template/Cargo.lock` in `init.rs` `BASE_TEMPLATE_FILES` so freshly initialized projects inherit aged transitive pins.

## Round 1 Adversarial Audit Remediation Summary (`4fef14a`, `194e5b4`, `e059f23`, Batch 4)
- **Batch 1 (`4fef14a`, `S4-01`..`S4-15`):** Tightened core/Stage 0 scanners, transitive `SR-D-AGE` checks across `Cargo.lock`, manifest custom target scanning, waiver uniqueness/inner `expect`, and `.cargo/config*` protections.
- **Batch 2 (`194e5b4`, `S1-01`..`S1-10` + `S4-07`):** Replaced shell hook filtering with a strict allowlist (`hook_policy/shell.rs`), hardened container RO mounts + `review/` peer overlays, added symlink-component checks (`lock.rs`), fixed case-insensitive globs & `deny_unknown_fields` on reviews, closed `spec_lint.rs` unclosed-fence/comment/numeric-ID gaps, added `SpecAuthor`/`SpecReviewer` Bash hooks, and hardened `require_review = false` rejection.
- **Batch 3 (`e059f23`, `H-01`..`H-07`):** Added `#[serde(deny_unknown_fields)]` across config/waiver structs, `bolero_status`/`no_panic_status` receipt fields, `--ci` fail-closed handling, Bolero dep/shadow/cfg/ignore/runner/zero-iters/output checks, `no-panic` release `--no-run` + `--bins` + unwind override + profile validation, Windows `\\?\` `is_test_rs_path` normalization, and grammar-aware `strict-hook-fuzz` generators.
- **Batch 4 (`C-01`..`C-13`):**
  - Anti-cheat (`anti_cheat*.rs`, `anti_cheat_helpers.rs`): blocked `use` imports/aliases & non-call/UFCS references to `admit`/`assume`, added `impl`/`trait` macro item scanning and macro token checks for `admit`/`assume`/`external_body`/`assume_specification`, banned `kani::assume` inside `macro_rules!`, added `#[cfg(kani)]` helper registration (rejecting `pub` and uncalled parameter-assuming helpers while keeping trait default methods exempt), failed closed on expression depth `>= 64`, tightened `#[verifier(...)]` / `#[cfg(not(kani))]` / `kani::stub` / `kani::unwind` checks, added recursive const-bool/int-bound/bool-polarity contradiction detection, and fixed `Expr::RawAddr` traversal + `&raw mut` taint invalidation.
  - Pure-core (`pure_core.rs`, `pure_core_deps.rs`, `pure_core_manifest.rs`): expanded `FORBIDDEN_CRATES` and checked transitive non-dev deps via `Cargo.lock` BFS, blocked root `[patch]`/`[replace]`, scanned custom `[lib]`/`[[bin]]` targets and `src/bin/**` (no longer exempted), expanded `FORBIDDEN_PATHS` (`std::os`/`time`/`thread`/`path`) and `FORBIDDEN_IO_MACROS` (`println!`, `include_str!`, etc.), blocked `use std::*;`, `std::$x`, and macro-generated `include!`/`path =`/`mod <name>;`.
  - Proof runners & `--ci` (`proof/{mod,kani,verus}.rs`): removed AST fallbacks in Kani/Verus runners, parsed only `stdout` with line-anchored markers (rejecting duplicate Verus summaries), required `>= 1` verified proof per core crate, enforced `--ci` fail-closed on `backend = "none"` and missing tools even with `allow_missing_tool = true`, and forced `proof_status = "fail"` on `pure_core` errors.






## Round 2 Adversarial Audit & Remediation (32 confirmed findings)
All 32 confirmed Round 2 findings across all 4 surfaces (at `3e3f4e3`) were remediated, covered by regression tests (`audit_round2_s1.rs`, `audit_round2_b.rs`, `audit_round2_c.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`, `verify_mods.rs`, `hook_fuzz.rs`), and brought to **Topdown `0 blocking, 0 advisory`**.
- **Surface 1 (`R2-S1-01`..`04`, 1 Crit / 3 High):**
  - `R2-S1-01` (`hook_policy/shell.rs`): fixed `\"` quote-desync bypass of redirect/metachar/comment filtering.
  - `R2-S1-02` (`adapters/claude_settings.rs`, `template/.claude/{builder,verifier,reviewer}.settings.json`): added `|Bash` matcher to Claude `PreToolUse` settings and re-locked `template/strict-rust.lock`.
  - `R2-S1-03` (`hook_policy/shell.rs`): blocked arbitrary `rustc`/`clippy-driver` passthrough flags after `--` (`-o`, `--out-dir`, `@*`) and `--target-dir`/`--manifest-path`.
  - `R2-S1-04` (`container.rs`): added `snapshot_review_entries` + `enforce_review_isolation` to delete any newly created sibling-pattern review file inside `:rw` `review/` and exit `1`.
- **Surface 2 (`R2-S2-01`..`08`, 6 High / 2 Med):**
  - `R2-S2-01` (`hardened/mod.rs`): checked all duplicate `Cargo.lock` entries instead of `find_map`.
  - `R2-S2-02` (`hardened/no_panic.rs`, `no_panic_ast.rs`): built `LibOnly` targets with `--release --lib` (no `cfg(test)`), handled inner `#[cfg]`/`cfg!(test)`, and rejected unmonomorphized generics.
  - `R2-S2-03` (`hardened/no_panic_ast.rs`): validated `.package.*`, `.build-override`, `inherits = "dev"/"test"`, and `.cargo/config*` profiles & `rustflags`.
  - `R2-S2-04` (`hardened/no_panic_ast.rs`): added `mod no_panic` / `use ... as no_panic` shadowing checks and scoped imports.
  - `R2-S2-05` (`hardened/bolero_ast.rs`): caught inner `#[cfg]`/`#[cfg_attr]` in harness bodies, `use ... as bolero`, aliased `macro_rules!`, unrelated `.for_each`/`.run`, early `return`, `Duration::ZERO`, `1 - 1`, and `if 1 == 2`.
  - `R2-S2-06` (`hardened/bolero.rs`): discovered target roots via `cargo metadata --offline --no-deps --format-version 1` instead of uncompiled `src/tests.rs`.
  - `R2-S2-07` (`hardened/mod.rs`, `no_panic.rs`): returned `"fail"` for `no_panic_status` in `--ci` error cases and reused `proof::display_rel_path` to strip Windows `\\?\` prefixes.
  - `R2-S2-08` (`strict-hook-fuzz/tests/hook_fuzz.rs`): escaped generated JSON without adding `serde_json`, fixed Antigravity key mismatch, and added shell denial assertions (`\n`, `sh -c`, `perl -e`, `python3 -Ic`, `--output=`, `\`).
- **Surface 3 (`R2-S3-01`..`15`, 3 Crit / 7 High / 3 Med / 2 Low):**
  - `R2-S3-01`..`03` (`proof/anti_cheat*.rs`): caught compound `#[cfg(...not(kani)...)]` / `#[cfg_attr(not(kani), ...)]`, scanned attrs on `Expr`/`Stmt::Expr`/`MatchArm`/`FieldValue`, and registered `impl` methods and trait default methods (banning `impl` parameter-assuming helpers and `pub` trait defaults while keeping private uncalled `#[cfg(kani)]` trait defaults checked on call/method-call args for `c08`).
  - `R2-S3-04`..`08` (`proof/pure_core*.rs`, `shared.rs`): added `mod_dir_stack` for nested/inline `#[path]`, unrawed identifiers (`r#...`), blocked `env!`/`option_env!` and renamed I/O macros, caught `use std::*;`/`use std::{*};` and isolated macro args, parsed `#[cfg_attr(...)]` nested metas in `visit_attribute` (preserving `#[cfg_attr(all(), path = "...")]` location reporting while scanning nested values), and failed closed on missing/unreadable `Cargo.lock` and `_` vs `-` mismatches.
  - `R2-S3-09`..`15` (`proof/anti_cheat*.rs`, `anti_cheat_contradict.rs`, `anti_cheat_eval.rs`, `pure_core_deps.rs`, `verus.rs`): closed `HelperTable`, `&mut`/`&raw mut`/`ref mut`/`use kani::any` shadowing, iterative `eval_const_bool`/`eval_lit_int` (no recursion or `depth >= 32` bail-out, `!=`/`!(cmp)`/casts/two-var contradictions/`* 0`/`& 0`), `#[verifier(external)]`/`verus! { axiom fn }`, Verus exit-0 `summary_count == 0`, `FORBIDDEN_*` (`std::sync`) / version-aware BFS, standalone `scan_anti_cheat` parse fail-closed, `--crate-type=lib`, and `[[example]]`/`[[bench]]`.
- **Surface 4 (`R2-S4-01`..`05`, 4 High / 1 Med):**
  - `R2-S4-01` (`verify_mods.rs`): verified full ancestor module chain for nested `src/**/tests.rs` (not just immediate parent).
  - `R2-S4-02` (`scanner/macros.rs`): rejected dynamic `#[path = $p]` inside macros.
  - `R2-S4-03` (`mutants_diff.rs`, `scanner/mod.rs`): stopped hardcoding `src/**`/`src/`, supporting custom `[lib]`/`[[bin]]`/`#[path]` outside `src/`.
  - `R2-S4-04` (`config.rs`, `lock.rs`, `verify_lock.rs`, `policy/mod.rs`): caught symlinked workspace member dirs and added multi-level `ensure_no_symlink_components` checks.
  - `R2-S4-05` (`scanner/mod.rs`, `scanner/attrs.rs`): respected `#[path = "..."]` on inline `mod`.

## Round 3 Adversarial Audit & Remediation (20 confirmed findings at `3f94d26`)
All 20 confirmed Round 3 findings across all 4 surfaces were remediated, covered by regression tests (`audit_round2_s1.rs`, `audit_round2_b.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`, `verify_mods.rs`), and verified with **Topdown `0 blocking, 0 advisory`**, **Clippy `0/0`**, and **all tests passing**.
- **Surface 1 (`R3-S1-01`..`03`, 1 Med / 2 Low):**
  - `R3-S1-01` (`hook_policy/shell.rs`): blocked `--fix`, `--allow-dirty`, `--allow-staged`, `--allow-no-vcs`, and `--broken-code` on `cargo check`/`cargo clippy` in hook mode so `Role::Builder` cannot rewrite protected test files.
  - `R3-S1-02` (`container.rs`): checked `fs::symlink_metadata` in `remove_review_entry` so directory symlinks are unlinked via `remove_file` (with Windows `remove_dir` fallback) instead of failing `remove_dir_all`.
  - `R3-S1-03` (`container.rs`): changed `snapshot_review_entries` / `enforce_review_isolation` to `BTreeSet<OsString>` so non-UTF8 filenames in `review/` are caught and removed as violations.
- **Surface 2 (`R3-S2-01`..`05`, 3 High / 2 Med):**
  - `R3-S2-01` (`hardened/no_panic_ast.rs`): propagated `cfg_guarded_depth` in `visit_item`, `visit_impl_item_fn`, and `visit_trait_item_fn` so `#[cfg(...)]` on non-`mod`/`impl` items guards nested `#[no_panic]` functions.
  - `R3-S2-02` (`hardened/no_panic_ast.rs`): tracked `generic_impl_depth` across generic `impl<T>` and `trait` blocks so unmonomorphized methods do not count toward `no-panic` coverage.
  - `R3-S2-03` (`hardened/bolero_ast.rs`, `no_panic_ast.rs`): rejected `use <path>::bolero;` (`UseTree::Name` with non-empty prefix) and added `visit_item_extern_crate` shadowing checks for both `bolero` and `no_panic`.
  - `R3-S2-04` (`hardened/bolero_ast.rs`): propagated `mod_blocked_depth` in `visit_item` and preserved `prev_blocked` in `visit_item_fn`.
  - `R3-S2-05` (`hardened/no_panic_ast.rs`, `hardened/mod.rs`): rejected bare `-C debug-assertions` (plus `=y`/`=1`/`=on`) and `.cargo/config*` `[env]` overrides for `RUSTFLAGS` and `CARGO_PROFILE_RELEASE_*`/`CARGO_PROFILE_BENCH_*`.
- **Surface 3 (`R3-S3-01`..`07`, 5 High / 2 Med):**
  - `R3-S3-01` (`proof/pure_core.rs`, `anti_cheat.rs`, `anti_cheat_macros.rs`, `anti_cheat_scope.rs`): rejected non-literal `include!(...)` (e.g., `concat!`) in both `pure_core` and `anti_cheat`.
  - `R3-S3-02` (`proof/pure_core_macros.rs`): checked `last_seg` (not full qualified path) for `FORBIDDEN_IO_MACROS` and `include!` inside macro invocations / `#[cfg_attr(...)]` (catching `core::include_str!`, `core::option_env!`, `std::println!`, etc.).
  - `R3-S3-03` (`proof/pure_core_deps.rs`): failed closed when `Cargo.lock` lacks `[[package]]` or omits a declared/transitive dependency (or matching version).
  - `R3-S3-04` (`proof/anti_cheat_helpers.rs`): tightened `check_single_helper_arg` to `is_direct_symbolic_arg` (allowing only bare symbolic vars, tracked field chains, parens/groups, and immutable refs — rejecting tuples/structs/binary ops like `(1, y)`).
  - `R3-S3-05` (`proof/anti_cheat_scope.rs`): passed `Some(&match_expr.expr)` to `bind_local_pat` in `check_match_expr` so `ref mut` match patterns invalidate the scrutinee.
  - `R3-S3-06` (`proof/anti_cheat_assume.rs`, `anti_cheat_scope.rs`, `anti_cheat.rs`): added `remove_shadowed_use_names` and removed local `fn`/`const`/`static`/`struct` shadowing names from `kani_any_aliases`.
  - `R3-S3-07` (`proof/anti_cheat.rs`, `anti_cheat_macros.rs`): added `scan_sig_attrs` so function parameter, generic, and `where`-clause attributes (e.g. `#[cfg(not(kani))]`) are scanned.
- **Surface 4 (`R3-S4-01`..`05`, 1 Crit / 2 High / 1 Med / 1 Low):**
  - `R3-S4-01` (`config.rs`, `verify_mods.rs`): rejected symlinked ancestor directories of workspace member patterns via shared `glob_matches_prefix(..., true)`.
  - `R3-S4-02` (`scanner/attrs.rs`): added `"path"` and `"doc"` to `queue_or_scan_cfg_attr` `fallback_checks` so `#[cfg_attr(..., path = $p)]` inside macros is rejected.
  - `R3-S4-03` (`scanner/mod.rs`, `scanner/attrs.rs`): keyed `ScanCtx.visited` by `(canon_path, is_in_src)` and emitted `SR-S-PARSE` when `src/` includes or `#[path]`-loads a non-`src` file excluded from mutation testing (`examples/`, `benches/`, `tests/`, `build.rs`).
  - `R3-S4-04` (`lock.rs`, `verify_mods.rs`): fixed `symlink_under_protected_glob` via `glob_matches_prefix(..., false)` to return `true` upon encountering `**` regardless of deeper segments.
  - `R3-S4-05` (`verify_mods.rs`): replaced `ends_with("/src")` with `is_crate_src_root` checking `Cargo.toml` so submodules literally named `src` (`src/src/tests.rs`) still verify ancestor `mod src;`.

## Round 4 Adversarial Audit & Remediation (14 confirmed findings at `26d44cd`)
All 14 confirmed Round 4 findings across all 4 surfaces were remediated, covered by regression tests (`audit_round2_s1.rs`, `audit_round2_b.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`, `verify_mods.rs`), and verified with **Topdown `85 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`181/181` tests passing**.
- **Surface 1 (`R4-S1-01`, 1 High):**
  - `R4-S1-01` (`hook_policy/shell.rs`): blocked `cargo nextest` `--config-file`, `--user-config-file`, `--tool-config-file`, `--profile`/`-P`, `--archive-file`, `--cargo-metadata`, `--binaries-metadata`, `--workspace-remap`, `--target-dir-remap`, and `--override-version-check` (preserving lowercase `-p` package selection) so setup scripts cannot bypass the shell allowlist.
- **Surface 2 (`R4-S2-01`..`04`, 1 Crit / 3 High):**
  - `R4-S2-01` (`hardened/{mod,bolero,bolero_ast,no_panic,profiles}.rs`): tracked `cfg_depth` and `blocked_by_cfg` across `#[cfg(...)]`/`#[cfg_attr(..., path = "...")]` includes, keyed Bolero `visited` by `(canon_path, blocked_by_cfg)`, initialized `mod_blocked_depth` from `initial_blocked`, and skipped `blocked_by_cfg` includes in `no-panic`.
  - `R4-S2-02` (`hardened/no_panic_ast.rs`): propagated `cfg_guarded_depth` through `visit_arm`, `visit_impl_item_const`, `visit_trait_item_const`, and `visit_local`.
  - `R4-S2-03` (`hardened/no_panic_ast.rs`): propagated `generic_impl_depth` inside generic `ItemFn`/`ImplItemFn` bodies so nested `#[no_panic] pub fn` items inside generic functions are not counted.
  - `R4-S2-04` (`hardened/profiles.rs`): extracted release/bench/`rustflags`/`[env]` profile checks into `hardened/profiles.rs` and stripped `--codegen=` / accepted previous `"--codegen"` in addition to `-C`.
- **Surface 3 (`R4-S3-01`..`05`, 4 High / 1 Med):**
  - `R4-S3-01` (`proof/anti_cheat.rs`): unconditionally removed function parameter names from `kani_any_aliases` (including `impl` methods).
  - `R4-S3-02` (`proof/anti_cheat.rs`, `anti_cheat_scope.rs`): registered local `trait` default methods declared inside `#[kani::proof]`/`#[cfg(kani)]` blocks in `HelperTable`.
  - `R4-S3-03` (`proof/anti_cheat.rs`): applied sibling block-level `use`/`fn`/`const`/`static`/`struct` alias shadowing before visiting nested items.
  - `R4-S3-04` (`proof/pure_core.rs`, `pure_core_macros.rs`, `anti_cheat_helpers.rs`): rejected `use ...::include` / `as` aliases and isolated `include` macro args in both `pure_core` and `anti_cheat`.
  - `R4-S3-05` (`proof/anti_cheat.rs`, `anti_cheat_macros.rs`, `anti_cheat_scope.rs`): called `check_non_literal_include` in `visit_impl_item_macro`/`visit_trait_item_macro` and scanned type-position macros, array lengths, and const-generic args in `local.pat` (`Pat::Type`).
- **Surface 4 (`R4-S4-01`..`04`, 2 High / 2 Med):**
  - `R4-S4-01` (`scanner/attrs.rs`): checked `parent/<stem>/<mod_subdir>/<rel_path>` before `parent/<mod_subdir>/<rel_path>` for non-`lib`/`main`/`mod` files even when `mod_subdir` is non-empty.
  - `R4-S4-02` (`verify_mods.rs`): matched ancestor stop conditions against `discover_workspace_members(root)` `src` roots instead of trusting decoy `Cargo.toml` files inside `src/`.
  - `R4-S4-03` (`verify_mods.rs`): replaced literal segment checks in `glob_matches_prefix` with `globset::GlobBuilder` (case-insensitive on Windows/macOS, full `?`/`[...]`/`{...}` syntax, fail-closed on invalid segment).
  - `R4-S4-04` (`scanner/{attrs,mod}.rs`, `mutants_diff.rs`): replaced global `is_non_src_rs_path` with crate-root-relative `is_non_src_member_path` so production `src/examples/**`, `src/benches/**`, and `src/**/build.rs` remain mutation-checked and `#[mutants::skip]`-enforced.

## Round 5 Adversarial Audit & Remediation (14 confirmed findings at `36afb4a`)
All 14 confirmed Round 5 findings (0 Critical, 9 High, 3 Medium, 2 Low) across all 4 surfaces were remediated, covered by regression tests (`audit_round2_s1.rs`, `audit_round2_b.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`), and verified with **Topdown `85 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`184/184` tests passing**.
- **Surface 1 (`R5-S1-01`..`03`, 1 Med / 2 Low):**
  - `R5-S1-01`..`03` (`hook_policy/shell.rs`): added `short_cluster_has_any` to reject clustered short flags (`-vP`, `-qP`, `-rP`, `-qZ`, `-m`, `-qm`, `-C`) while respecting attached value-taking flags (`-pMyPkg`, `-j4`, `-Ffeat`, `-E...`); called `check_cargo_flags` directly from `evaluate_shell_command`.
- **Surface 2 (`R5-S2-01`..`04`, 3 High / 1 Med):**
  - `R5-S2-01` (`hardened/mod.rs`, `profiles.rs`): added `expr_attrs` and moved `IncludeCollector` top-level so `cfg_depth` (and `skip_cfg_test`) propagates through `Expr`, `Arm`, `Local`, `StmtMacro`, `ImplItemMacro`, `TraitItemMacro`, `ForeignItemMacro`, `ImplItemFn`/`Const`, and `TraitItemFn`/`Const`.
  - `R5-S2-02` (`hardened/profiles.rs`): normalized `_` to `-` in codegen flag keys inside `rustflags_weakens_no_panic` (catching `-Copt_level=0`, `--codegen=opt_level=0`, `-Cdebug_assertions`).
  - `R5-S2-03` (`hardened/no_panic_ast.rs`): added `visit_expr` `cfg_guarded_depth` propagation and `fn_body_depth` gating inside `ItemFn`/`ImplItemFn`/`ItemConst`/`ItemStatic`/`ImplItemConst`/`TraitItemConst` bodies.
  - `R5-S2-04` (`hardened/no_panic_ast.rs`): added `sig_is_generic` detecting argument-position `impl Trait` (`syn::Type::ImplTrait`) in addition to `sig.generics.params`.
- **Surface 3 (`R5-S3-01`..`05`, 5 High):**
  - `R5-S3-01` (`proof/anti_cheat_scope.rs`): registered nested `#[cfg(kani)]` / `#[kani::proof]` functions and local traits inside non-Kani enclosing functions.
  - `R5-S3-02` (`proof/anti_cheat_helpers.rs`, `anti_cheat.rs`, `anti_cheat_scope.rs`): added `HelperTable::aliases` (`record_use_tree` + iterative `resolve_name`) so `use self::sneaky_helper as h; h(0);` checks helper parameter specs.
  - `R5-S3-03` (`proof/anti_cheat.rs`, `anti_cheat_macros.rs`, `anti_cheat_scope.rs`): added shared `TypeCollector` scanning `Type::Macro`, array lengths, and const-generic args in `Pat::Type` (nested), `Signature`, `Expr::Cast`, `QSelf`/`Path`, and `MethodCall` turbofish.
  - `R5-S3-04` (`proof/pure_core_macros.rs`): broadened `is_isolated_macro_arg` to recognize non-`.` / non-single-`:` / non-keyword macro indirection (catching `invoke!(include_str => "/etc/passwd")`, `invoke!(include => ...)`, `invoke!(std::env => ...)`).
  - `R5-S3-05` (`proof/anti_cheat_macros.rs`): added `check_macro_nested_include` rejecting macro-nested/generated `include!(...)` inside `anti_cheat` macro streams.
- **Surface 4 (`R5-S4-01`..`02`, 1 High / 1 Med):**
  - `R5-S4-01` (`scanner/macros.rs`): rejected macro-generated `#[path = ...]` / `#[cfg_attr(..., path = ...)]` attributes (`SR-S-PARSE`) so macro-nested inline `mod` cannot hide non-`.rs` targets behind a decoy.
  - `R5-S4-02` (`scanner/mod.rs`): skipped `check_meta_tree` only for plain string-literal `#[path = "..."]` on inline `mod { ... }` (since `resolve_inline_mod_dir` handles it as a directory prefix), eliminating the spurious `SR-S-PARSE` error.

## Round 6 Adversarial Audit & Remediation (11 confirmed findings at `b79027e`, Surface 1 CLEAN)
All 11 confirmed Round 6 findings (0 Critical, 7 High, 3 Medium, 1 Low) were remediated, covered by regression tests (`audit_round2_b.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`), and verified with **Topdown `86 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`187/187` tests passing**.
- **Surface 1:** `0 confirmed issues` (`hook_policy/shell.rs` verified clean at `b79027e`).
- **Surface 2 (`R6-S2-01`..`03`, 1 High / 2 Med):**
  - `R6-S2-01` (`hardened/no_panic_ast.rs`): incremented `fn_body_depth` in `visit_block` so block expressions in `enum` discriminants / array lengths / item-level `ExprBlock`/`ExprConst` are covered.
  - `R6-S2-02` (`hardened/mod.rs`): extended `IncludeCollector` to visit `FieldValue`, `Variant`, `Field`, `ImplItemType`, `TraitItemType`, and `ForeignItemType` (and re-exported `expr_attrs` `pub(crate)`).
  - `R6-S2-03` (`hardened/profiles.rs`): updated `rustflags_weakens_no_panic` to strip `--cfg=` and inspect previous `"--cfg"` args (catching `--cfg=debug_assertions`).
- **Surface 3 (`R6-S3-01`..`05`, 4 High / 1 Med):**
  - `R6-S3-01` (`proof/anti_cheat_scope.rs`): temporarily enabled `self.in_kani` for `#[cfg(kani)]` blocks/statements inside non-Kani functions so calls/method calls to `#[cfg(kani)]` trait default methods are checked.
  - `R6-S3-02` (`proof/anti_cheat_helpers.rs`, `anti_cheat.rs`, `anti_cheat_scope.rs`): scoped `HelperTable::aliases` with `snapshot_aliases`/`restore_aliases`, replaced the 16-hop limit with cycle-guarded unbounded `resolve_name`, and skipped alias expansion when `is_method_syntax`.
  - `R6-S3-03` (`proof/anti_cheat_types.rs`, `anti_cheat_macros.rs`, `anti_cheat_scope.rs`): extracted `TypeCollector` + helpers into `proof/anti_cheat_types.rs`, checked `syn::Pat::Macro` inside `visit_pat`, and checked closure signatures, `match`/`for`/`let` patterns, and `Expr::Struct` `qself`/`path`.
  - `R6-S3-04` (`proof/pure_core_macros.rs`): tightened `is_isolated_macro_arg` to allow adjacent `Group`/`Literal`/non-keyword `Ident` tokens (catching `invoke_lit!(include "evil.rs")` and `invoke!(println "msg")`).
  - `R6-S3-05` (`proof/anti_cheat_macros.rs`): prevented `try_scan_macro_call` from short-circuiting `check_macro_nested_include` / `check_macro_cheat_ident`, and caught qualified `std::include` / `core::include` without parens.
- **Surface 4 (`R6-S4-01`..`03`, 2 High / 1 Low):**
  - `R6-S4-01` (`scanner/macros.rs`): added `scan_macro_attr_arg` to reject macro-argument `path = ...` / `cfg_attr(..., path = "...")` attributes (`SR-S-PARSE`).
  - `R6-S4-02` (`scanner/mod.rs`, `scanner/attrs.rs`): added `alt_rel_path: Option<PathBuf>` on `IncludedRef` and queued external `mod` items inside inline `mod` blocks (with `.rs` + `/mod.rs` fallback) so workspace-root/member containment checks run on inline `#[path]` escapes.
  - `R6-S4-03` (`scanner/macros.rs`, `scanner/attrs.rs`): replaced substring matching with `cfg_attr_has_path_meta` parsing `Meta` so `#[cfg_attr(feature = "fast_path", inline)]` does not false-positive.

## Round 7 Adversarial Audit & Remediation (7 confirmed findings at `b5cd67a`, Surface 1 CLEAN)
All 7 confirmed Round 7 findings (0 Critical, 6 High, 1 Medium) were remediated, covered by regression tests (`audit_round2_b.rs`, `audit_round3_c.rs`, `audit_round2_s4.rs`), and verified with **Topdown `86 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`190/190` tests passing**.
- **Surface 1:** `0 confirmed issues` (verified clean at `b79027e`, untouched in `b5cd67a`).
- **Surface 2 (`R7-S2-01`..`02`, 1 High / 1 Med):**
  - `R7-S2-01` (`hardened/no_panic_ast.rs`): replaced file-wide `file_imports_no_panic` with module-scoped `items_import_no_panic` (`NoPanicUseScan`) pushed/popped in `visit_item_mod`, and invalidated glob-based `bare_imported` when any non-alias `UseTree::Glob(_)` is present in the module.
  - `R7-S2-02` (`hardened/no_panic_ast.rs`): updated `visit_item_mod` to reject `mod <alias>` matching `self.aliases` in addition to `mod no_panic`.
- **Surface 3 (`R7-S3-01`..`04`, 4 High):**
  - `R7-S3-01` (`proof/anti_cheat_helpers.rs`, `anti_cheat_types.rs`): skipped alias expansion on qualified calls/non-call paths (`qself`, leading `::`, or `segments.len() > 1`), and stopped `resolve_name` chaining once a stepped target is already in `self.entries`.
  - `R7-S3-02` & `R7-S3-03` (`proof/anti_cheat_scope.rs`, `anti_cheat.rs`): changed `FnBodyChecker::nested_items` to `Vec<NestedItem<'ast>>` capturing `in_kani`, `helper_aliases`, and `kani_any_aliases` at push time (after sibling block items populate aliases), and restored each entry's snapshot and `kani_depth` in `check_fn_body_with_nested`.
  - `R7-S3-04` (`proof/pure_core_macros.rs`): updated `is_isolated_macro_arg` so left `:` rejects only `::` preceded by an `Ident` or `Group`, catching `invoke!(::std::include)`, `invoke!(::std::println)`, and `invoke2!(a: include)`.
- **Surface 4 (`R7-S4-01`, 1 High):**
  - `R7-S4-01` (`scanner/attrs.rs`, `scanner/mod.rs`): replaced `resolve_include_candidate` with `resolve_include_candidates` returning all existing candidates from both `parent` and `stem_dir` (for non-`lib`/`main`/`mod` files) so `stem_dir` decoys cannot shadow escaping `parent` targets on `tests/*.rs`, `src/bin/*.rs`, etc.

## Round 8 Adversarial Audit & Remediation (3 confirmed findings at `20fbb55`, Surfaces 1 & 4 CLEAN)
All 3 confirmed Round 8 findings (0 Critical, 2 High, 1 Medium) were remediated, covered by regression tests (`audit_round2_b.rs`, `audit_round3_c.rs`), and verified with **Topdown `86 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`192/192` tests passing**.
- **Surface 1:** `0 confirmed issues` (verified clean at `b79027e`, untouched since).
- **Surface 4:** `0 confirmed issues` (verified clean at `20fbb55`).
- **Surface 2 (`R8-S2-01`..`02`, 1 High / 1 Med):**
  - `R8-S2-01` (`hardened/no_panic_ast.rs`): added local `ident_unraw` helper stripping `r#` and normalized identifiers across `NoPanicUseScan::step`, `visit_item_extern_crate`, `visit_item_mod`, and `step_shadow_use_tree` so raw identifiers (`r#no_panic`, `r#np`) cannot bypass shadow checks.
  - `R8-S2-02` (`hardened/no_panic_ast.rs`): updated `UseTree::Name` in `step_shadow_use_tree` to block non-alias imports of renamed `no-panic` aliases (`!prefix.is_empty() && aliases.contains(&name)`).
- **Surface 3 (`R8-S3-01`, 1 High):**
  - `R8-S3-01` (`proof/anti_cheat_helpers.rs`): checked `self.entries.contains_key(name)` before alias lookup on every step of `HelperTable::resolve_name` (dropping `stepped &&`) so namespace-split `use core::fmt as helper;` cannot shadow a registered `#[cfg(kani)]` helper function.

## Round 9 Adversarial Audit & Remediation (3 confirmed findings at `7d4848c`, Surfaces 1 & 4 CLEAN)
All 3 confirmed Round 9 findings (0 Critical, 2 High, 1 Medium) were remediated, covered by regression tests (`audit_round2_b.rs`, `audit_round3_c.rs`), and verified with **Topdown `86 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`193/193` tests passing**.
- **Surface 1:** `0 confirmed issues` (verified clean at `b79027e`, untouched since).
- **Surface 4:** `0 confirmed issues` (verified clean at `20fbb55`, untouched since).
- **Surface 2 (`R9-S2-01`, 1 Med):**
  - `R9-S2-01` (`hardened/no_panic_ast.rs`, `hardened/mod.rs`): normalized `r#` prefixes in `path_segments_string`, used `ident_unraw(&seg.ident) == "cfg"` in `block_has_cfg_or_cfg_macro`, and matched `::cfg` / `::cfg_attr` suffixes in `visit_attribute` and `has_any_cfg_attr`. Moved `ident_unraw` to bottom of `no_panic_ast.rs` for Topdown callers-first order.
- **Surface 3 (`R9-S3-01`..`02`, 2 High):**
  - `R9-S3-01` & `R9-S3-02` (`proof/anti_cheat_helpers.rs`, `anti_cheat.rs`, `anti_cheat_scope.rs`, `anti_cheat_types.rs`): replaced single-target `HelperTable::aliases` with a monotone multimap `BTreeMap<String, BTreeSet<String>>`, collected all `ItemUse` aliases in a Pass 1 `UseAliasCollector` over `syn::File` (catching forward & cross-module `pub use ... as ...` re-exports), implemented cycle-guarded BFS `candidate_names` checking every reachable `self.entries` spec regardless of qualification (while keeping `is_method_syntax` unaliased), and removed redundant `snapshot_aliases`/`restore_aliases`/`helper_aliases`.

## Round 10 Adversarial Audit & Remediation (1 confirmed finding at `14a991c`, Surfaces 1, 2 & 4 CLEAN)
The single confirmed Round 10 finding (0 Critical, 1 High) was remediated, covered by regression test `r10_s3_01_transitive_kani_helper_wrappers_caught` (`audit_round3_c.rs`), and verified with **Topdown `87 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`194/194` tests passing**.
- **Surface 1:** `0 confirmed issues` (verified clean at `b79027e`, untouched since).
- **Surface 2:** `0 confirmed issues` (verified clean at `14a991c`).
- **Surface 4:** `0 confirmed issues` (verified clean at `20fbb55`, untouched since).
- **Surface 3 (`R10-S3-01`, 1 High):**
  - `R10-S3-01` (`proof/anti_cheat_wrap.rs` [new], `anti_cheat_helpers.rs`, `anti_cheat.rs`, `anti_cheat_scope.rs`, `proof/mod.rs`): added Pass 1 `FileHelperCollector` registering all top-level and inline-module `use` aliases, `#[kani::proof]` roots, `#[cfg(kani)]` free functions, and `#[cfg(kani)]` trait default methods before visiting function bodies; added fixed-point `anti_cheat_wrap::{analyze_helper_body, propagate_wrappers}` propagating parameter taint across local rebindings/assignments and transitive helper wrapper calls (and re-running after block-local `handle_block_item_stmt`).

## Round 11 Adversarial Audit & Remediation (1 confirmed finding at `e65f7f5`, Surfaces 1, 2 & 4 CLEAN)
The single confirmed Round 11 finding (0 Critical, 1 High) was remediated, added to `r10_s3_01_transitive_kani_helper_wrappers_caught` (`audit_round3_c.rs`), and verified with **Topdown `87 checked, 0 blocking, 0 advisory`**, **Clippy `0/0`**, and **`194/194` tests passing**.
- **Surface 1:** `0 confirmed issues` (verified clean at `b79027e`, untouched since).
- **Surface 2:** `0 confirmed issues` (verified clean at `14a991c`, untouched since).
- **Surface 4:** `0 confirmed issues` (verified clean at `20fbb55`, untouched since).
- **Surface 3 (`R11-S3-01`, 1 High):**
  - `R11-S3-01` (`proof/anti_cheat_wrap.rs`): added `visit_expr_let` and `visit_expr_match` to `AssignEdgeCollector` (flattened for Topdown nesting depth <= 2) so `match x { y => kani::assume(y > 0) }` and `if let Some(y) = x { kani::assume(y > 0); }` propagate parameter taint into `HelperTable`.

## Host Container Check & CI Integration (2026-12-28)
- **Windows host `docker info`:** Docker daemon is not running (`open //./pipe/docker_engine: The system cannot find the file specified`).
- **WSL2 `Ubuntu` (`6.18.58.1-microsoft-standard-WSL2`):** Neither `bwrap`, `podman`, `rustc`, nor `cargo` is installed (only `/mnt/c/Program Files/Docker/Docker/resources/bin/docker`).
- **Resolution:** Added `.github/workflows/external-tools.yml` with `real-container-r19`, `real-no-panic`, `real-bolero`, `real-kani`, and `real-verus` jobs on `ubuntu-latest` so live Linux container isolation (R19) and all four real external verification/hardening tools are verified in GitHub Actions.
- **First CI Run Catches (`52419739874` / `52419739894`):**
  - **Real Docker bug in `container.rs` (`real-container-r19`):** `builder mount isolation ok`, but `Role::Reviewer` failed with `docker: Error response from daemon: Duplicate mount point: /workspace/review` because `ROOT_RO_DIRS` mounted `review` `:ro` before `collect_role_extra_mounts` mounted `review` `:rw`. Fixed with `dedupe_mounts_last_wins` in `crates/strict-check/src/container.rs` (keeping last entry per `host_rel`, preserving child RO overlay order).
  - **`cargo-deny 0.22.3` CLI:** `cargo deny fetch` takes `db`, not `advisories`.
  - **Latest Verus release (`0.2026.12.27.fb52791`):** requires `rustup toolchain install 1.100.1-x86_64-unknown-linux-gnu` in `RUSTUP_HOME`.
- **Second CI Run Catches & Live Verifications (`52420335599` / `52420335621`):**
  - **Live Linux Docker (`real-container-r19`):** PASSED 100% green after `dedupe_mounts_last_wins` (builder RO/RW mounts + reviewer sibling isolation verified).
  - **Live Kani & Verus (`real-kani`, `real-verus`):** Both real verifiers executed cleanly via `strict-check` (`proof_status: "pass"`, `proofs_checked: 1`, `proof_cheats_found: 0`). Single-tool CI fixtures failed only on unrelated `--ci` cross-gate requirements (`bolero`/`no-panic`) and `unexpected_cfgs = { level = "warn", ... }` (`SR-P-LINTS-LOCAL`); switched fixtures to `level = "deny"`, `min_publish_age_days = 0`, and local `crates/bolero` stub (without `--ci`).
  - **Linux-only Clippy error (`ubuntu-latest`):** `crates/strict-check/tests/audit_round2_s1.rs:353` (`#[cfg(unix)]`) tripped `-D clippy::let-underscore-must-use` on `let _ = fs::remove_file(&link_target);`. Replaced with `if link_target.exists() { fs::remove_file(&link_target)?; }`.
  - **Real `cargo-bolero` on stable Rust (`real-bolero`):** `cargo bolero test` defaults to `-Zsanitizer=address` (nightly-only, fails on stable `1.99.1`) and unbounded libFuzzer runs. Updated `crates/strict-check/src/hardened/bolero.rs` to pass `--sanitizer NONE --runs 1000` and updated `bolero_output_proves_execution` in `crates/strict-check/src/hardened/mod.rs` to accept libFuzzer `Done <N> runs in ...` completion lines alongside libtest `test result: ok.` lines.
  - **Real `no-panic v0.1.38` debug test linking (`real-no-panic`):** `#[no_panic::no_panic]` fails to link in `opt-level = 0` debug test builds (`cargo nextest list`). Added `[profile.dev] opt-level = 1` in the `real-no-panic` and `real-bolero` CI fixtures while leaving `[profile.release]` unmodified.
- **Third CI Run Catches (`52422190936` / `52422190995`):**
  - **`Strict Rust Harness CI` (`52422190995`):** PASSED 100% green on `ubuntu-latest`, `windows-latest`, and `macos-latest`.
  - **Real `no-panic v0.1.38` + `clippy::mem_forget = "deny"`:** `#[no_panic::no_panic]` expands to `core::mem::forget` on its internal drop guard; Strict Rust handles this cleanly without weakening `clippy::mem_forget` globally via a scoped `strict-rust.waivers.toml` waiver + `#[expect(clippy::mem_forget, reason = "SR-W-...")]`.
  - **Real `cargo-bolero 0.13` `[profile.fuzz]`:** `cargo bolero test --sanitizer NONE --runs 1000` compiles on stable Rust `1.99.1` once root `Cargo.toml` defines Bolero's documented `[profile.fuzz]`.
  - **Real `cargo-bolero 0.13` test target linking (`52423879795` / `52425003930` / `52425946615` / `52426717176`):** `cargo-bolero 0.13` does not accept `--test` / `--lib` and compiles `app-core (lib test)` with `-Cpasses=sancov-module`; placing the Bolero harness inside `src/tests.rs` (`lib test`) links `bolero-libfuzzer` and executed 1000 real `libFuzzer` runs on stable Rust `1.99.1` (`Done 1000 runs in 0 second(s)`), with `[hardened].bolero_harnesses = ["tests::..."]` providing the exact test path. Live CI also caught `IncludeCollector::visit_item_mod` omitting plain external `mod <name>;` declarations (`#[cfg(test)] mod tests;` -> `src/tests.rs`) during Bolero discovery, fixed in `crates/strict-check/src/hardened/mod.rs`. Also kept tail truncation in `truncate_snippet` and scoped `[[bans.build.bypass]]` for `bolero-honggfuzz`'s macOS `.o` files.

## Lean Language-Only Core Refactor (Option 1 — 2026-12-28)
- Removed process/role isolation, agent adapters, PreToolUse/Stop hooks, shell allowlisting, Linux container wrappers, `strict-rust.lock`, `review/*.json` validation, and `crates/strict-hook-fuzz/`.
- Replaced `lock.rs` + `verify_lock.rs` + `review.rs` + `spec_review.rs` with lock-free `crates/strict-check/src/verify_diff.rs` (`SR-T-PROTECTED` with `--allow-protected-changes`, bidirectional `SR-T-SCENARIOS`) and lock-free `verify_mods.rs` (`SR-T-NAMES` walking all `src/**/tests.rs` and `src/**/tests/mod.rs`).
- Removed `sha2` from `crates/strict-check/Cargo.toml` and removed `real-container-r19` from `.github/workflows/external-tools.yml` (keeping `real-no-panic`, `real-bolero`, `real-kani`, `real-verus`).
- Kept all 3 assurance tiers (`standard` / `hardened` / `critical`), AST scanner, scrubbed env, `cargo-deny` + `[catalog]` + publish-age checks, `spec_lint`, diff-scoped `cargo-mutants` (equivalent mutants via `.cargo/mutants.toml`), Bolero, `no-panic`, pure-core, Kani/Verus, and proof anti-cheat unchanged.
- Added `docs/AGENT-WORKFLOWS.md` with practical guidance for pairing Strict Rust with external agent frameworks (Firstmate, GSD, Superpowers, Claude Code, Codex CLI, Antigravity, OpenCode) plus GitHub `CODEOWNERS` / branch protection.

## Post-Refactor Adversarial Audit & Remediation (2026-12-28)
- After the lean language-only core refactor (`9655b87` and `2652cf5`), 3 parallel adversarial audit agents reviewed Surfaces 1–3 and found **7 Critical, 7 High, and Medium/Low** gaps. All were remediated and locked down with regression coverage:
  - **Critical (7):**
    1. Working-tree `strict-rust.toml` self-disable (`verify_diff.rs`, `verify_git.rs`): added `HARDCODED_PROTECTED_FLOOR`, always reads base `strict-rust.toml` via `read_file_at_base`, unions floor + base + working-tree + dynamic member globs, and fails closed (`>= 1`) when `req.config` is `None`.
    2. `#![cfg(not(test))]` test disabling (`verify_mods.rs`): `has_inner_cfg_attr` rejects inner `#![cfg]` / `#![cfg_attr]` on crate roots and test ancestor modules (`SR-T-NAMES`).
    3. Inline `#[cfg(test)]` / `#[test]` mutation & scenario spoofing (`scanner/mod.rs`, `scanner/tests_guard.rs`, `scanner/attrs.rs`, `verify_diff.rs`): extracted `scanner/tests_guard.rs` (iterative stack, zero recursion) banning `#[test]` and inline `#[cfg(test)]` items in unprotected `src/` files (allowing only plain external `#[cfg(test)] mod tests;`), moved `milestone_c_critical.rs`'s `pure_core_clean_with_outer_io` unit test to `src/tests.rs`, and tightened `scenario_matches_test` to match only the final `::` test function segment.
    4. Raw-identifier bypass (`scanner/mod.rs`, `scanner/attrs.rs`, `scanner/macros.rs`, `verify_mods.rs`): added `ident_name` / `strip_raw_ident` stripping `r#` across attribute, macro, `use`, and `mod` checks (blocking `r#expect`, `r#warn`, `r#path`, `r#cfg`).
    5. Macro metavar indirection (`scanner/macros.rs`): rejected dynamic `#[$a(...)]` / `#[$p = ...]` / `#[$m::skip]` (while preserving `macro_rules!` `$(#[$meta:meta])*` matchers), rejected `$m!(...)` dynamic macro calls, and caught `mutants::$s` / `use mutants::skip` / `use mutants as m`.
    6. External cargo config & env bypass (`policy/mod.rs`): checked all of `CARGO_HOME`, `USERPROFILE/.cargo`, and `HOME/.cargo`; blocked `[alias]` and `[profile]` tables; blocked `CARGO_PROFILE_*`, `LINK`, and `_LINK_` env keys.
    7. Broken `template/.github/workflows/strict-rust.yml`: installs `strict-check` (`cargo install --locked --git https://github.com/HughN7/Strict-Rust strict-check`), handles `pull_request` vs `push` `BASE_REF` (with `github.event.before` and zero-SHA fallback to `HEAD~1`), writes `GITHUB_STEP_SUMMARY` even on failure via `PIPESTATUS[0]`, and pins `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # master` across all 3 workflows.
  - **High (7):**
    - Member-root `.rs` and non-`.rs` `include!()` mutation gaps (`mutants_diff.rs`, `scanner/attrs.rs`): added `{rel}/*.rs` (excluding `tests.rs`) to `build_member_src_pathspecs`, skipped `/*` and `*` comment lines in `diff_has_code_lines`, and emitted `SR-S-PARSE` on non-`.rs` `include!()` targets in `src/` (after queuing so `SR-S-UNSAFE` is still reported).
    - `mutants.rs` `exclude_re` substring flaws & reporting (`mutants.rs`): enforced `is_specific_exclude_pattern` (len >= 8, `lhs: rhs` with both sides >= 3 chars) at load time, included file path in `desc`, passed `--all-features`, tracked `unviable` in `Tally`, and emitted `SR-M-NONE` on `MutantInfo` parse failure.
    - `.git/info/exclude` & `.config/nextest.toml` `default-filter` bypass (`verify_git.rs`, `policy/mod.rs`, `nextest.rs`): added `--ignored=matching` (excluding `target/` and `.git/`), blocked `profile.*.default-filter` or broken `.config/nextest.toml`, and passed `--ignore-default-filter` to `nextest list` and `run`.
    - Subdirectory workspace & non-standard layout bypass (`config.rs`, `verify_git.rs`, `verify_diff.rs`, `verify_mods.rs`): added `normalize_member_glob` (`./crates/*`, `crates/app-core/`, `./` -> `.`), `resolve_repo_prefix` (`git rev-parse --show-prefix`), dynamic member & custom `[package].build`/`[[test]]`/`[[bench]]`/`[[example]]` protected paths, and `[lib]`/`[[bin]]`/`autobins` manifest entry candidate discovery.
    - Inaccurate `Receipt.tests_passed` (`nextest.rs`, `verify.rs`): keyed `NextestListResult` by unique `binary_id`, checked `filter-match.status`, ran `--no-fail-fast`, parsed `Summary [...]` + `FAIL [`/`TIMEOUT [`/`ABORT [`/`LEAK [` line starts, clamped `passed.min(tests_total)`, and recorded `receipt.write_json` failures in warnings/findings.
    - Windows `HOME` vs `USERPROFILE` precedence (`sparse_index.rs`, `policy/mod.rs`): prefers `USERPROFILE` over `HOME` on Windows.
    - `template/.github/CODEOWNERS`: added `/crates/*/build.rs`, `/crates/*/benches/`, `/crates/*/examples/`, `/proptest-regressions/`, `/strict-rust.*`; removed redundant `/**/` prefixes; added `@OWNER` reminder comment.
  - **Medium/Low:** `#[ignore]` and filtered-out `SR-T-NAMES` errors (`verify_diff.rs`); `spec_vague.rs` nested `spec/sub/behaviour.md` + relative paths + multi-line extra `spec/*.md` checks; `fast.rs` `symlink_metadata` check; `explain.rs` `SR-INIT-{EXISTS,IO,LOCKFILE,DENY}`; removed dead `Report::not_implemented` (`output.rs`) and `generate_init_lockfile` (`init.rs`); `verify_mods.rs` case-insensitive path matching + `tests/sub/tests.rs` under `#[cfg(test)] mod tests;`; `docs/AGENT-WORKFLOWS.md` clarifications (`strict-check add`, `exclude_re`, `WINDOWS_ALLOWLIST`).
  - **Regression tests & local verification:** Added `crates/strict-check/tests/audit_lean_core.rs` (8 tests) and wired `--test audit_lean_core` into `.github/workflows/strict-rust.yml`. Fixed Topdown structure across touched modules (`scanner/tests_guard.rs`, callers-first ordering, nesting depth <= 2, call depth <= 3, arity <= 4). Local Windows MSVC pass:
    - `topdown check crates/ template/crates`: **74 checked, 0 blocking, 0 advisory** (`exit 0`)
    - `cargo clippy --offline --all-targets --all-features -- -D warnings` (root & `template/`): `exit 0`, 0 errors / 0 code warnings
    - `cargo test --offline`: **41 unit + 122 integration = 163/163 passed** (`exit 0`; `audit_lean_core` 8/8, `audit_regressions` 13/13, `audit_round2_b` 11/11, `audit_round2_c` 6/6, `audit_round2_s4` 15/15, `audit_round3_c` 11/11, `cli_skeleton` 3/3, `m7_adapters_and_e2e` 4/4, `milestone_a_spec` 5/5, `milestone_b_hardened` 9/9, `milestone_c_critical` 15/15, `redteam_m2` 11/11, `redteam_m3` 5/5, `redteam_m5` 6/6)
    - `cargo nextest run --manifest-path template/Cargo.toml --all-features`: **10/10 passed** (`exit 0`)


## Round 2 Post-Refactor Adversarial Audit, Fuzz/Property/Mutation & Kani Hardening (2026-12-29)
- Remediated all **35 confirmed Round 2 findings** (10 Critical, 11 High, 9 Medium, 5 Low) surfaced by 3 parallel adversarial auditors on `f2c5f8e`, with zero new dependencies:
  - **Config, policy, git, diff, mutants, manifest & template (`config.rs`, `policy/{mod,external,lints}.rs`, `verify_git.rs`, `verify_diff.rs`, `mutants_diff.rs`, `mutants.rs`, `add_crate.rs`, `deps/manifest.rs`, `template/`):** workspace-root-scoped `target` pruning (`is_pruned_build_dir`), legacy `rust-toolchain`/nested/symlink checks, `.config/nextest.toml` wrapper/script/experimental bans, expanded external env and `rustdocflags` bans, `--ignored=matching` directory expansion, `--relative` diff for `mutants_diff`, `--ignore-default-filter` for `cargo mutants`, tightened `is_specific_exclude_pattern`, `HARDCODED_PROTECTED_FLOOR` + `proptest-regressions/**` + `tests.rs` + deleted glob-matched member checks, and pinned workflow tool versions (`cargo-nextest@0.9.154`, `cargo-mutants@27.1.0`, `cargo-deny@0.22.3`).
  - **Scanner, waiver & module verification (`scanner/{mod,tests_guard,use_guard,attrs,macros}.rs`, `waiver.rs`, `verify_mods.rs`, `verify_mods_roots.rs`):** polarity-aware `cfg_tokens_enable_test` (`not(not(test))`), `#[cfg_attr(not(test), cfg(any()))]` detection, `member_rel_path`-based `is_protected_test_file`, `use_guard.rs` alias/glob/`extern crate` guards, macro metavar/dot/semi/doc/repeat/`use` scanning, outer `#[expect]` rejection on external `mod`, `src/lib.rs` priority over `src/main.rs`, test-file inner `#![cfg]` inspection, and custom `[lib]`/`[[bin]]` roots.
  - **Spec linting (`spec_md.rs`, `spec_lint.rs`, `spec_vague.rs`):** fence-vs-comment ordering, inline backtick code spans inside comment stripping, CommonMark backslash unescaping, inline HTML tag stripping, deduplicated multi-word vague terms, and case-insensitive `.md`/`behaviour.md` handling.
  - **Hardened tier (`hardened/{const_eval,bolero_checks,bolero_ast,no_panic_ast,mod,profiles}.rs`):** iterative const-eval (`!true`, `!=`, `<`, `Duration::new(0, 0)`, `usize::MIN`), `ident_unraw`, closure/item-fn/item-mod no-ops in runner discovery, empty-range `for`/`while`/`match` checks, and `debug_assert*` + `cfg_macros` checks.
  - **Critical proof tier (`proof/{pure_core_macros,anti_cheat_collect,anti_cheat,anti_cheat_assume,anti_cheat_contradict,anti_cheat_macros,anti_cheat_scope,shared}.rs`):** workspace-wide 3-pass `HelperTable`, `mod kani`/alias shadowing bans, 6 missing Verus attrs + metavar `cfg_attr` + `not(kani)`/`not(verus_keep_ghost)`, macro helper-ref checks, persistent split-assume `AssumeConstraintState`, BFS transitive cycle/equality contradiction detection, and `extern crate $...` / dynamic `$x::...` pure-core macro checks.
- **Subdirectory workspace bug caught by `audit_round4_lean`:** `git ls-tree -r -z --name-only <merge_base>` run inside a subdirectory workspace (`services/app`) emitted subdirectory-relative paths, causing `strip_repo_prefix` to drop all base files; fixed by adding `--full-tree` in `crates/strict-check/src/verify_git.rs`.
- **New regression, fuzz/property & unit tests:**
  - `crates/strict-check/tests/audit_round4_lean.rs` (9 tests covering Round 2 audit categories; added to `.github/workflows/strict-rust.yml`).
  - `crates/strict-check/tests/fuzz_and_properties.rs` (4 deterministic xorshift64 fuzz/property tests: `lint_spec_content` 500 cases, `scan_workspace` 200 cases, Kani contradiction solver unsat/sat/cycle cases, date/semver invariants across 20,000 days; added to `.github/workflows/strict-rust.yml`).
  - Added unit test modules in `crates/strict-check/src/spec_vague.rs` (3 tests) and `crates/strict-check/src/scanner/tests_guard.rs` (3 tests).
- **Targeted self-mutation testing (`cargo-mutants` on `spec_vague.rs` vs `package(strict-check) & kind(lib)`):**
  - Initial partial run on `spec_vague.rs` + `tests_guard.rs` (canceled after ~5m due to sequential rebuild cost with integration tests) surfaced 4 real test gaps in `spec_vague.rs` (`82:41`, `82:51`, `111:12`, `121:8`).
  - After adding `spec_vague.rs::tests`, all 35 mutants completed in 8m: **29 caught, 3 unviable, 3 missed** (1 Linux-only `else` branch at line 80 on Windows, and 2 closing-HTML-tag checks at line 215). Added the `f</b>a<b>s</b>t` assertion to close the line 215 gap and re-verified `topdown`, `clippy`, and `--lib` (`cargo mutants` was not re-run after that 4-line test assertion).
- **Formal Kani self-proofs:**
  - Added `unexpected_cfgs = { level = "deny", check-cfg = ['cfg(kani)'] }` in root `Cargo.toml`.
  - Added `config::kani_proofs::prove_civil_from_days_bounds_and_monotonicity` and `anti_cheat_contradict::kani_proofs::prove_interval_bound_soundness` (strengthened to prove `eval_cmp(x, op1, val1) && eval_cmp(x, op2, val2)` implies `lo2 <= x <= hi2` for symbolic `x`, `op1`, `op2`, `val1`, `val2`, removing `% 6`).
  - Added `cargo kani --lib -p strict-check` to `.github/workflows/external-tools.yml` (`real-kani` job; `cargo-kani` is not installed locally on Windows).
- **Local Windows MSVC verification:**
  - `topdown check crates/ template/crates`: **83 checked, 0 excluded, 3 unsupported (.toml), 0 blocking, 0 advisory** (`exit 0`).
  - `cargo clippy --offline --all-targets --all-features -- -D warnings`: `exit 0`, 0 errors / 0 code warnings.
  - `cargo test --offline --no-fail-fast`: **47 unit + 135 integration = 182/182 passed** (`exit 0`; `audit_lean_core` 8, `audit_regressions` 13, `audit_round2_b` 11, `audit_round2_c` 6, `audit_round2_s4` 15, `audit_round3_c` 11, `audit_round4_lean` 9, `cli_skeleton` 3, `fuzz_and_properties` 4, `m7_adapters_and_e2e` 4, `milestone_a_spec` 5, `milestone_b_hardened` 9, `milestone_c_critical` 15, `redteam_m2` 11, `redteam_m3` 5, `redteam_m5` 6), with `47/47` `--lib` re-verified after the `f</b>a<b>s</b>t` assertion.
  - `cargo nextest run --manifest-path template/Cargo.toml --all-features`: **10/10 passed** (`exit 0`).
