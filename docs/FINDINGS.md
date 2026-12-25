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
