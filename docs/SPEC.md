# Strict Rust: prototype build spec

Version 0.1, Dec 25, 2026. This file is written for the coding agent that builds the prototype. Read all of it before you plan. Where it says **VERIFIED**, the value was tested or read from official docs on Dec 23, 2026. Where it says **CONFIRM**, check the value against the tool or its current docs before you rely on it, and record what you found in `docs/FINDINGS.md`.

---

## 0. How to use this file (for the agent)

1. Build in the milestone order in section 12. Do not start a milestone until the previous one meets its exit criteria.
2. At the end of each milestone, stop and report: what you built, what passed, what you could not verify, and any decision you need from the human.
3. Never weaken a test, a lint level or an acceptance criterion to get green. If something in this spec is wrong or impossible, stop and say so.
4. Keep `docs/FINDINGS.md` up to date with every CONFIRM item you resolve and every surprise.
5. Prefer small, boring, well-known crates. Do not add a dependency that section 11 does not list without asking.

---

## 1. What Strict Rust is

Strict Rust is a policy, testing and verification harness on top of stable Rust 2024. It is not a new language, not a compiler fork, and not bulletproof. Its goal: a person can trust Rust that coding agents wrote by approving plain-English behaviour specs and reading a short receipt, instead of reading implementation diffs.

It is **agent-first**: every command's primary output is JSON with stable rule IDs and fix hints. The human receipt is rendered from that JSON.

It is **tool-neutral**: strict-check, the lock, the receipt and the CI gate work the same whichever agent tool wrote the code. Per-tool adapters only configure each tool's own controls.

### What the gates prove
- No `unsafe` in workspace source.
- No panicking shortcuts (`unwrap`, `expect`, `panic!`, indexing, unchecked arithmetic, lossy casts) and no lint suppressions in workspace source.
- Dependencies come only from a vetted catalog and are at least 7 days old.
- Locked behaviour tests and property tests pass, and the agent that wrote the code did not change them.
- Every mutant in changed code is killed by a locked test or explicitly marked equivalent.

### What they do not prove
Business-rule correctness; absence of unsafe or network use inside dependencies; that the Verifier understood the spec correctly; anything about the runtime environment. The receipt says this.

### First target
A **CLI** application. Async (tokio), gpui, no_std, the hardened and critical tiers, and the unsafe airlock are out of scope (section 13).

---

## 2. Roles

| Role | Writes | Never writes | Runs as |
| --- | --- | --- | --- |
| Human | `spec/behaviour.md`, `strict-rust.waivers.toml`, runs `strict-check lock`, merges PRs | — | — |
| Verifier agent | `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `spec/**` drafts, `proptest-regressions/**` | other `src/` files, `strict-rust.*`, `review/**` | its own session |
| Test-reviewer agent | `review/**`, `.cargo/mutants.toml` | everything else | its own fresh session, same model by default, never sees the Verifier's conversation |
| Builder agent | `crates/*/src/**` except `tests.rs` files and `crates/shim-*/**` | everything else | its own session |

Each role is a **separate process/session** with its own settings, because in Claude Code, Codex and Antigravity the sandbox and permission rules are shared by every subagent of one session (VERIFIED for all three).

---

## 3. Enforcement layers

1. **Session layer:** each agent tool's own controls, configured by an adapter (section 9): path deny rules, a blocking pre-edit hook, the OS sandbox, a stop hook that keeps the Builder working until `strict-check fast` passes.
2. **Check layer:** `strict-check`, one Rust binary installed at a pinned version outside the checked repo. It runs every tool in a scrubbed environment.
3. **Merge layer:** CI runs `strict-check verify` against the base branch. This is the only verdict that counts. Branch protection, a required status check and CODEOWNERS make it binding.
4. **Optional hard guard:** `strict-check run --role builder -- <agent command>` runs any agent in a container with protected paths mounted read-only (section 10).

Why this design: the following bypasses were reproduced on Rust 1.97 / Clippy 0.1.97 (VERIFIED). strict-check must defeat every one of them.

- At `deny` level, `#[allow(...)]`, `#[expect(...)]` and inner `#![allow(...)]` silence a lint. `clippy::allow_attributes` flags only outer `#[allow]`. No lint bans `#[expect]`.
- `forbid` on Clippy restriction lints breaks real crates: clap's derive emits `#[allow(clippy::restriction)]`, `#[tokio::main]` emits `#[allow(clippy::unwrap_in_result)]` and `#[allow(clippy::expect_used)]`, serde and thiserror emit other allows.
- `RUSTFLAGS="--cap-lints=allow"`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `--config build.rustflags=[...]`, `.cargo/config.toml` in the repo or any parent directory, `cargo clippy -- --cap-lints allow`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` and `CLIPPY_CONF_DIR` all switch lints off or redirect config.
- A workspace member without `[lints] workspace = true` silently gets no lints.
- `unsafe_code = "forbid"` does not catch unsafe emitted by a dependency's `macro_rules!` or proc macro, `#[unsafe(naked)]`, or doctests (Clippy never lints doctests; `cargo test --doc` ran `unsafe` code under forbid).
- `cargo clippy` without `--all-targets` skips tests, examples and benches.

---

## 4. Template repo layout

`strict-check init` creates this in a new project:

```text
<project>/
  AGENTS.md                      # instructions for every agent tool
  CLAUDE.md                      # one line: @AGENTS.md
  Cargo.toml  Cargo.lock  clippy.toml  deny.toml  rust-toolchain.toml
  strict-rust.toml               # policy: catalog, protected paths, thresholds, agents
  strict-rust.lock               # written only by `strict-check lock`
  strict-rust.waivers.toml       # empty by default; only the human edits it
  spec/behaviour.md              # Given/When/Then scenarios SR-001...
  review/                        # test-reviewer verdicts
  crates/app-core/
    Cargo.toml
    src/lib.rs                   # ends with  #[cfg(test)] mod tests;
    src/tests.rs                 # Verifier-owned, locked
    tests/behaviour.rs           # Verifier-owned, locked
  crates/app-cli/
    Cargo.toml
    src/main.rs
  .cargo/mutants.toml            # equivalent-mutant exclusions, reviewer-owned
  .agents/skills/strict-rust/SKILL.md
  .claude/skills/strict-rust/SKILL.md   # generated copy
  .claude/agents/{builder,verifier,test-reviewer}.md
  .claude/{builder,verifier,reviewer}.settings.json
  .codex/...                     # generated if Codex is enabled
  .agents/hooks.json  .agents/agents/...   # generated if Antigravity is enabled
  .github/workflows/strict-rust.yml
  .github/CODEOWNERS
```

The harness repo itself:

```text
strict-rust/                     # MIT OR Apache-2.0
  Cargo.toml                     # workspace
  crates/strict-check/           # the CLI
  template/                      # files copied by `strict-check init`
  redteam/                       # one fixture project per bypass (section 14)
  docs/FINDINGS.md               # CONFIRM results and surprises
```

---

## 5. Template config files

### 5.1 Workspace `Cargo.toml` (VERIFIED)

Compiles cleanly on Rust 1.97 with serde derive, thiserror, `#[tokio::main]`, clap derive with `env`, tokio-util and proptest, and rejected 9 of 10 planted violations; the 10th (`#[expect(clippy::unwrap_used)]`) passed, which is why the source scanner exists. Only rustc lints are `forbid`; every Clippy lint is `deny` because forbid breaks derive macros. Deny is as strong as forbid here because the scanner rejects every suppression attribute.

```toml
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.97"

[workspace.lints.rust]
unsafe_code = "forbid"
unsafe_op_in_unsafe_fn = "forbid"
static_mut_refs = "forbid"
unused_must_use = "deny"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
arithmetic_side_effects = "deny"
as_conversions = "deny"
cast_possible_truncation = "deny"
cast_sign_loss = "deny"
cast_possible_wrap = "deny"
allow_attributes = "deny"
allow_attributes_without_reason = "deny"
unreachable = "deny"
todo = "deny"
unimplemented = "deny"
exit = "deny"
mem_forget = "deny"
dbg_macro = "deny"
string_slice = "deny"
get_unwrap = "deny"
unwrap_in_result = "deny"
panic_in_result_fn = "deny"
wildcard_enum_match_arm = "deny"
let_underscore_must_use = "deny"
let_underscore_future = "deny"
unused_result_ok = "deny"
map_err_ignore = "deny"
large_futures = "deny"
disallowed_methods = "deny"
disallowed_types = "deny"
redundant_clone = "warn"
```

Every member crate's `Cargo.toml` contains `[lints] workspace = true` and no other `[lints]` table.

### 5.2 `clippy.toml` (VERIFIED keys and paths; the ban list is policy)

```toml
future-size-threshold = 2048
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-indexing-slicing-in-tests = true
disallowed-methods = [
  { path = "core::option::Option::unwrap_or_default", reason = "hides a missing value; return an error" },
  { path = "core::result::Result::unwrap_or_default", reason = "hides an error; propagate it" },
  { path = "std::env::var", reason = "read config in main via clap env" },
  { path = "std::env::var_os", reason = "read config in main via clap env" },
  { path = "std::env::vars", reason = "read config in main via clap env" },
  { path = "std::thread::sleep", reason = "blocks the runtime; use tokio::time::sleep" },
  { path = "std::fs::read", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::read_to_string", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::write", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::remove_file", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::remove_dir_all", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::create_dir_all", reason = "use cap_std::fs::Dir" },
]
disallowed-types = [
  { path = "std::fs::File", reason = "use cap_std::fs::Dir" },
  { path = "std::fs::OpenOptions", reason = "use cap_std::fs::Dir" },
  { path = "std::net::TcpStream", reason = "network is a declared capability" },
  { path = "std::net::TcpListener", reason = "network is a declared capability" },
  { path = "std::net::UdpSocket", reason = "network is a declared capability" },
  { path = "std::process::Command", reason = "process spawning is a declared capability" },
]
```

Note: cap-std has no environment-variable capability (VERIFIED), hence the env bans. `large_futures` defaults to 16384 bytes; 2048 is a deliberate choice.

### 5.3 `deny.toml` (CONFIRM: keys from cargo-deny 0.22 docs; not yet run)

```toml
[graph]
all-features = true

[advisories]
yanked = "deny"

[bans]
wildcards = "deny"
multiple-versions = "warn"

[bans.build]
# generated by `strict-check init` from the dependency graph
allow-build-scripts = [{ name = "proc-macro2" }, { name = "serde" }]

[sources]
unknown-registry = "deny"
unknown-git = "deny"

[licenses]
allow = ["MIT", "Apache-2.0", "Unicode-3.0", "BSD-3-Clause"]
```

cargo-deny's `[bans] allow` list covers transitive crates too, so direct-dependency catalog enforcement is done by strict-check, not cargo-deny.

### 5.4 `rust-toolchain.toml`

```toml
[toolchain]
channel = "1.97.0"        # pin an exact stable release; bump deliberately
components = ["clippy", "rustfmt"]
```

### 5.5 `strict-rust.toml` (policy; proposal)

```toml
schema = 1
assurance = "standard"
min_publish_age_days = 7

[mutation]
unresolved_survivors_max = 0   # hard gate
score_soft_floor = 0.80        # warns only

[paths]
builder_writable = ["crates/*/src/**"]
builder_never = ["crates/*/src/**/tests.rs", "crates/shim-*/**"]
protected = [
  "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/benches/**", "crates/*/examples/**",
  "crates/*/build.rs", "crates/*/Cargo.toml", "Cargo.toml", "Cargo.lock", "clippy.toml", ".clippy.toml",
  "deny.toml", "rust-toolchain.toml", "strict-rust.*", "spec/**", "review/**", "proptest-regressions/**",
  ".cargo/**", ".config/**", ".github/**", ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md",
]

[catalog]
runtime = ["serde", "serde_json", "thiserror", "clap", "cap-std", "nutype"]
dev = ["proptest"]
proc_macro = ["serde_derive", "thiserror-impl", "clap_derive", "nutype_macros"]

[agents]
enabled = ["claude", "codex", "antigravity"]
```

### 5.6 Other policy files (formats are proposals; implement exactly as written unless you find a reason not to, and record it)

`strict-rust.waivers.toml`:
```toml
# Only the human edits this file. Default: no entries.
[[waiver]]
id = "SR-W-001"
file = "crates/app-core/src/hot.rs"
lint = "clippy::indexing_slicing"
reason = "const-sized lookup table, index proven by type"
expires = "2027-03-31"
```
A source attribute `#[expect(clippy::indexing_slicing, reason = "SR-W-001")]` is accepted only if the ID exists, the file and lint match, and today is before `expires`.

`strict-rust.lock`:
```toml
schema = 1
strict_check_version = "0.1.0"
locked_at = "2026-12-25T00:00:00Z"
review = "review/2026-12-25-001.json"

[files]
"crates/app-core/tests/behaviour.rs" = "sha256:..."
"crates/app-core/src/tests.rs" = "sha256:..."
"Cargo.toml" = "sha256:..."
# every existing file matching [paths].protected, except strict-rust.lock itself

[tests]
names = ["app_core::tests::sr_003_parse_rejects_empty", "behaviour::sr_001_add_overflow_is_error"]

[scenarios]
ids = ["SR-001", "SR-002", "SR-003"]
```
Hash = SHA-256 of the file bytes with line endings normalised to `\n` (so Windows checkouts match). Paths use `/`.

`review/<id>.json` (written by the test-reviewer):
```json
{
  "schema": 1,
  "verdict": "pass",
  "reviewer": { "tool": "claude", "model": "same-as-verifier", "fresh_session": true },
  "files": { "crates/app-core/tests/behaviour.rs": "sha256:..." },
  "scenarios": [ { "id": "SR-001", "tests": ["behaviour::sr_001_add_overflow_is_error"], "ok": true } ],
  "problems": [],
  "equivalent_mutants": [ { "mutant": "replace add -> u32 with 1", "reason": "..." } ]
}
```

`spec/behaviour.md` scenario format:
```markdown
## SR-001: Adding past the maximum is an error
Given two counts whose sum exceeds u32::MAX
When they are added
Then the result is an Overflow error, not a wrapped number
```

---

## 6. strict-check CLI

One Rust binary, built under the same lint set (minus the fs/env/process bans, since the tool must read files and spawn cargo). Runs natively on Linux, macOS and Windows.

### 6.1 Environment scrub (all commands)
Every subprocess runs with a cleared environment. Pass through only: `PATH`, `HOME`, `USERPROFILE`, `CARGO_HOME`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN` (only if it matches `rust-toolchain.toml`), `TMPDIR`/`TEMP`/`TMP`, `SYSTEMROOT` (Windows), `LANG`. Everything else, including `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY_CONF_DIR`, `CARGO_*` overrides, is dropped. If any of those is set in the caller's environment, emit a `warn` finding `SR-P-ENV` (not a failure; it was neutralised).

### 6.2 Commands

| Command | Who | Does | Exit |
| --- | --- | --- | --- |
| `init [--agents claude,codex,antigravity]` | human | copy template, `cargo fetch`, generate `allow-build-scripts`, generate adapters | 0/1 |
| `fast [--hook --tool <t>]` | Builder, stop hook | policy checks, scanner, clippy, nextest | 0 green, 1 red; with `--hook`, the tool's "keep working" signal when red |
| `hook --role <r> --tool <t>` | pre-edit hook | read the tool's hook JSON on stdin, allow or deny the write for that role | tool-specific (section 9) |
| `lock` | human only | require matching passing review; hash protected files; record test names and scenario IDs | 0/1 |
| `add <crate> [--dev]` | human or Verifier | add a catalog crate at the newest version ≥ `min_publish_age_days` old | 0/1 |
| `verify --base <ref> [--ci]` | CI | everything in `fast` plus sections 6.6–6.9, then the receipt | 0 pass, 1 fail |
| `run --role <r> -- <cmd...>` | human | container wrapper (section 10) | child's exit code |
| `explain <rule-id>` | anyone | print the rule's purpose and fix | 0 |

Every command takes `--format json|text`; default is JSON when stdout is not a terminal.

### 6.3 Output format
One JSON object per run:
```json
{
  "schema": 1,
  "command": "fast",
  "status": "fail",
  "findings": [
    { "rule": "SR-L-UNWRAP", "severity": "error", "file": "crates/app-core/src/lib.rs",
      "line": 48, "col": 13, "message": "used unwrap() on an Option",
      "fix_hint": "return a typed error with ok_or(...)? instead" }
  ],
  "summary": { "errors": 1, "warnings": 0, "duration_ms": 4120 }
}
```
Text format, two lines per finding:
```text
VIOLATION SR-L-UNWRAP crates/app-core/src/lib.rs:48:13 used unwrap() on an Option
FIX HINT  return a typed error with ok_or(...)? instead
```
Clippy findings are mapped from `cargo clippy --message-format=json` into `SR-L-<LINTNAME>` rule IDs with a short fix hint per lint (a static table in strict-check). Unknown lints map to `SR-L-OTHER` with Clippy's own message.

### 6.4 Policy checks (in `fast`)

| Rule | Check |
| --- | --- |
| SR-P-LINTS-INHERIT | every workspace member has `[lints] workspace = true` |
| SR-P-LINTS-LOCAL | no member has its own `[lints]` table |
| SR-P-CARGO-CONFIG | no `.cargo/config` or `.cargo/config.toml` anywhere inside the repo; in any ancestor directory and in `CARGO_HOME`, no config file that sets `build.rustflags`, `build.rustc-wrapper`, `build.rustc-workspace-wrapper`, `build.rustc`, `target.*.rustflags` or `target.*.linker` (other settings, such as registry mirrors, are fine) |
| SR-P-CLIPPY-KEYS | `clippy.toml` holds only the keys in section 5.2; no `allow-unwrap-types`, no other `allow-*` or `*-allowed*` keys; no `.clippy.toml` anywhere else |
| SR-P-TOOLCHAIN | `rust-toolchain.toml` pins an exact stable version |
| SR-P-LOCK | protected files match `strict-rust.lock` (warn in `fast`, error in `verify`) |
| SR-P-ENV | a dangerous environment variable was set and neutralised (warn) |

### 6.5 Source scanner (in `fast`)
Parse every `.rs` file in the workspace with `syn` (features `full`, `visit`). Also scan files pulled in by `include!` when they live in the repo.

| Rule | Rejects |
| --- | --- |
| SR-S-ALLOW | any `allow(...)` attribute, inner or outer, bare or inside `cfg_attr(...)` |
| SR-S-EXPECT | any `expect(...)` attribute unless its `reason` names a valid, unexpired waiver whose file and lint match |
| SR-S-UNSAFE | the `unsafe` keyword anywhere (block, fn, impl, trait, extern block, attribute) |
| SR-S-NAKED | `#[unsafe(naked)]`, `naked_asm!`, `global_asm!`, `asm!` |
| SR-S-MUTANTS-SKIP | `#[mutants::skip]` or `cfg_attr(..., mutants::skip)` in `src/` |
| SR-S-DOCTEST | fenced code blocks in `///` or `//!` doc comments (doctests escape Clippy and the unsafe lint) |
| SR-S-PARSE | a file that does not parse (report, do not crash) |

Inline `#[cfg(test)] mod tests { ... }` blocks written by the Builder are allowed but not counted (section 6.8).

### 6.6 Lock and test checks (in `verify`)

| Rule | Check |
| --- | --- |
| SR-T-HASH | every file in `strict-rust.lock` exists and matches its hash |
| SR-T-NEW-PROTECTED | `git diff --name-status <base>...HEAD` shows no added, modified, deleted or renamed protected path, unless the PR also changes `strict-rust.lock` and the new lock's review matches |
| SR-T-LOCK-CHANGED | `strict-rust.lock` changed versus base without a matching passing review |
| SR-T-NAMES | every test name in the lock appears in `cargo nextest list` output (catches a deleted `mod tests;` line) |
| SR-T-SCENARIOS | every scenario ID in `spec/behaviour.md` is covered by at least one locked test whose name contains it (lowercased, `sr_001`), and every locked test names at least one scenario |
| SR-T-FAIL | any locked test fails |

### 6.7 Dependency checks (in `verify`)

| Rule | Check |
| --- | --- |
| SR-D-CATALOG | every direct dependency of every member is in `[catalog]` |
| SR-D-AGE | every catalog crate version in `Cargo.lock` was published at least `min_publish_age_days` ago (read `pubtime` from the crates.io sparse index; CONFIRM field name) |
| SR-D-DENY | `cargo deny check` fails |
| SR-D-GIT | any git or path dependency outside the workspace |

### 6.8 Mutation gate (in `verify`)
1. `git diff <base>...HEAD -- "crates/*/src/**" > target/strict-rust/sr.diff`.
2. If `src/` changed and the diff is empty of mutable code, record that; if `src/` changed and cargo-mutants finds zero mutants, fail `SR-M-NONE`.
3. Run `cargo mutants --in-diff target/strict-rust/sr.diff --test-tool nextest` (VERIFIED: `--in-diff` takes a file path, not stdin) with nextest limited to locked test names (CONFIRM the filter mechanism; a nextest filterset on test names is the proposal). Set an explicit `--timeout`.
4. Fail `SR-M-SURVIVOR` for each surviving mutant not listed in `.cargo/mutants.toml` equivalents that cite a review.
5. Report score = killed / (found − equivalent). Warn `SR-M-SCORE` below `score_soft_floor`.

Expect 5–30 minutes per PR on a medium crate. Never run this in `fast`.

### 6.9 Receipt
Written to `target/strict-rust/receipt.json` and printed as text:
```text
=== STRICT RUST RECEIPT  PASS  (CI, strict-check 0.1.0, base a1b2c3d) ===
Unsafe in workspace source:            0
Suppression attributes:                0   (registered waivers: 0)
Locked files changed by Builder:       0   (lock hash verified vs base)
Test review:                           PASS (fresh session, hashes match)
Locked behaviour tests:                42 passed, scenarios covered 18/18
Mutants in changed code:               61 found, 57 killed, 4 equivalent, 0 unresolved
Mutation score:                        93% (soft floor 80%)
New dependencies:                      0 outside catalog, 0 newer than 7 days
Declared capabilities:                 fs ./app_data only, net none (declared, not proven)
Not checked:                           business rules, unsafe inside deps
```
The receipt must be byte-identical across two runs on the same commit (sort everything; no timestamps in the text form except the header).

---

## 7. Workflow

1. Human writes or approves `spec/behaviour.md`.
2. Verifier session writes locked tests (at least one property test per scenario that takes input; test names contain scenario IDs) and opens a Verifier PR.
3. Test-reviewer session (fresh, same model by default) reads only the spec and the tests and writes `review/<id>.json`. It checks: every scenario has a test; no test is tautological; property tests cover the input space; tests assert behaviour, not implementation details.
4. Human runs `strict-check lock` (refuses without a matching passing review) and merges.
5. Builder session edits only allowed `src/` files and loops on `strict-check fast` until green. On a missing dependency or a test it believes is wrong, it stops and reports.
6. CI runs `strict-check verify`. Surviving mutants go back through steps 2–4.

---

## 8. Claude Code adapter (VERIFIED key names from docs; CONFIRM in a live session)

Run each role as its own session: `claude --settings .claude/builder.settings.json`. Only `Edit(...)` rules match paths (`Write(...)` path rules do not). `Edit` deny rules also apply to sandboxed Bash writes. Deny rules hold even in bypass mode.

`.claude/builder.settings.json`:
```json
{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/crates/*/src/**)",
      "Bash(cargo check:*)", "Bash(cargo clippy:*)", "Bash(cargo nextest:*)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/crates/*/src/**/tests.rs)", "Edit(/crates/shim-*/**)",
      "Edit(/crates/*/tests/**)", "Edit(/crates/*/benches/**)",
      "Edit(/crates/*/examples/**)", "Edit(/crates/*/build.rs)", "Edit(/crates/*/Cargo.toml)",
      "Edit(/Cargo.toml)", "Edit(/Cargo.lock)", "Edit(/clippy.toml)", "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)", "Edit(/strict-rust.*)", "Edit(/spec/**)", "Edit(/review/**)",
      "Edit(/.cargo/**)", "Edit(/.config/**)", "Edit(/.claude/**)", "Edit(/.github/**)",
      "Edit(/.codex/**)", "Edit(/.agents/**)", "Edit(/AGENTS.md)", "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": { "allowedDomains": [] }
  },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [ { "type": "command", "command": "strict-check hook --role builder --tool claude" } ] }
    ],
    "Stop": [
      { "hooks": [ { "type": "command", "command": "strict-check fast --hook --tool claude" } ] }
    ]
  }
}
```
CONFIRM: whether current Claude Code wants `Bash(cargo check:*)` or `Bash(cargo check *)`; whether the sandbox needs `~/.cargo` in its write allowlist for builds.

Hook contract (VERIFIED from docs): input JSON on stdin includes `tool_name`, `tool_input.file_path`, `agent_type`; exit 2 blocks and stderr is shown to the agent. Stop hook: exit 2 prevents stopping; Claude Code overrides after 8 consecutive blocks.

Verifier and reviewer settings mirror the builder file with their own allow and deny lists from section 2. The Bash sandbox runs on macOS, Linux and WSL2 only; on Windows run Claude Code inside WSL2.

`.claude/agents/*.md` files hold each role's instructions (frontmatter `name`, `description`; optional `model`).

---

## 9. Other tool adapters

The hook logic lives in `strict-check hook --role <r> --tool <t>`. It must **fail closed**: on any internal error, malformed input or unknown path, it denies. Several tools treat a crashed hook as allow (Antigravity, Cline; Cursor unless `failClosed: true`) and Copilot lets a timed-out hook through, so keep the hook under 200 ms.

Path policy (all tools): resolve the target path against the project root, normalise separators and case on Windows, reject `..` escapes and symlinks that leave the root, then allow only if it matches the role's writable globs and none of its never-writable globs.

### 9.1 Codex CLI (VERIFIED from docs Dec 2026; CONFIRM in a live session)
- Run each role as its own `codex exec --sandbox workspace-write` process with its own permission profile. Custom agents cannot have their own sandbox.
- Profile: `":workspace_roots" = "read"`, then each `crates/<name>/src` = `"write"`; network off. List `.git`, `.codex`, `.agents`, `Cargo.toml`, `Cargo.lock` and test paths explicitly as `"read"`: profiles that extend `:workspace` currently lose its built-in protection of `.git`, `.codex` and `.agents` (open issue openai/codex#52620).
- `PreToolUse` hook on `apply_patch` and `Bash`: block with exit 2 or `"permissionDecision": "deny"`. For `apply_patch`, parse every target path from the patch text (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:` lines; CONFIRM format against captured payloads).
- `Stop` hook returning `"decision": "block"` with a `reason` keeps Codex working.
- `.codex/rules/*.rules` with `prefix_rule(pattern=["git","push"], decision="forbidden")`.
- Instructions from `AGENTS.md`; skills from `.agents/skills/`. Project config loads only for trusted projects.

### 9.2 Antigravity (VERIFIED from docs Dec 2026; CONFIRM in a live session)
- Put `permissions.deny` entries for every protected path, e.g. `"write_file(tests/)"`, in the CLI settings under `~/.gemini/antigravity-cli/` (outside the repo). `write_file` rules also bind the sandbox. Use `toolPermission: "proceed-in-sandbox"` and grant no network.
- `.agents/hooks.json` `PreToolUse` with matcher `write_file|edit_file`: to block, exit 0 and print `{"decision":"deny"}` on stdout. Hooks fail open on crash or bad JSON, so strict-check must catch every error and still print deny.
- `Stop` hook prints `{"decision":"continue","reason":"..."}` while `strict-check fast` is red; check `continuationActive` to avoid loops (CONFIRM field name).
- Subagents inherit the parent's write scopes, so run separate `agy` processes per role.
- In headless mode (`agy -p ... --output-format json`), a soft-denied action still exits 0: strict-check must check the outcome itself, never trust the exit code.
- On Windows, hooks run through `cmd.exe`; call the strict-check binary directly, not a shell script.
- Instructions from `AGENTS.md` and `.agents/rules/*.md`; skills from `.agents/skills/`.

### 9.3 Building adapters safely
Before writing the hook parser for any tool, capture real payloads: add `strict-check hook --tool <t> --record <dir>` that saves stdin to a file and denies. Run one real session per tool, save the samples under `crates/strict-check/tests/fixtures/hooks/<tool>/`, and write the parser against them. Record field names in `docs/FINDINGS.md`.

Later adapters (out of MVP): Copilot CLI and cloud agent, Gemini CLI, Cursor, Kiro, OpenCode, Amp. Tier list: Tier 1 (native controls enough locally) Claude Code, Codex CLI, Antigravity, Copilot CLI; Tier 2 (adapter plus container wrapper for unattended runs) Copilot cloud agent, Gemini CLI, Cursor, Kiro, OpenCode, Amp; Tier 3 (container wrapper and CI required) Windsurf, Cline, Aider.

---

## 10. Container wrapper: `strict-check run`

`strict-check run --role builder [--engine docker|podman|bwrap] -- <agent command...>`

- Mount the repo read-write, then mount read-only on top: `.git`, workspace `Cargo.toml` and `Cargo.lock`, every crate directory **except** its `src/`, and every existing `src/**/tests.rs`. Mounting whole crate directories read-only matters: a helper test showed that a new file can be created in any writable directory, even with existing protected files read-only.
- VERIFIED on Docker 29 and bubblewrap 0.9 (Linux): writes, appends, atomic renames (EBUSY) and `chmod` on read-only mounted paths all fail.
- With `.git` read-only, the agent cannot commit; strict-check (outside the container) commits after `fast` passes, or the human does.
- Network off by default (`--network none`); cargo dependencies are pre-fetched by `init`.
- Never pass `--privileged` or `CAP_SYS_ADMIN` (they allow unmounting).
- MVP: Linux only. Windows and macOS via Docker Desktop are later and untested.
- CI still checks for new protected files (SR-T-NEW-PROTECTED), because no local layer catches everything.

---

## 11. Dependencies for strict-check itself

Allowed without asking: `clap` (derive), `serde`, `serde_json`, `toml`, `thiserror`, `anyhow` (binary only), `cargo_metadata`, `syn` (`full`, `visit`), `proc-macro2` (span locations), `sha2`, `globset`, `walkdir`, `tempfile` (tests), `assert_cmd`, `predicates` (tests), `insta` (tests, optional). External tools invoked as subprocesses: `cargo`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `git`, `docker`/`podman`/`bwrap`.

Estimated size: 1,500 to 2,500 lines of Rust. Do not try to fit it in 250.

---

## 12. Milestones

Each milestone ends with: all its acceptance items passing, `docs/FINDINGS.md` updated, and a short report to the human.

### M1: Harness workspace and template
- Harness workspace with `crates/strict-check` skeleton (clap commands that print "not implemented" JSON).
- `template/` with every file in sections 4–5, the two crates, a tiny example: `app-core` exposes `add(a: u32, b: u32) -> Result<u32, Error>` and `parse_count(&str)`; `app-cli` wraps them with clap.
- Exit: `cargo clippy --all-targets --all-features` on the template is clean; planting `x.unwrap()` in `app-core/src/lib.rs` fails it.

### M2: `strict-check fast`
- Env scrub, policy checks (6.4), scanner (6.5), clippy JSON mapping (6.3), `cargo nextest run`.
- Exit: template green; red-team fixtures R1–R9 (section 14) fail with the right rule IDs; warm run under 30 s on 4 cores.

### M3: `strict-check lock` and lock checks
- Lock format, review requirement, test-name recording.
- `strict-check verify --base <ref>` with only the lock and test checks (6.6) for now; M5 adds the rest of `verify`.
- Exit: R10–R13 fail correctly.

### M4: Claude Code adapter and live checks
- `strict-check hook --tool claude`, `fast --hook --tool claude`, role settings files, agent files, `AGENTS.md`, `CLAUDE.md`, the skill (in `.agents/skills/` and `.claude/skills/`).
- Exit: live session checks L1–L6 (section 14) pass.

### M5: `strict-check verify`
- Dependency checks (6.7), mutation gate (6.8), receipt (6.9), `--ci` mode.
- Exit: R14–R18 fail correctly; the template passes with a green receipt; two runs give identical receipts.

### M6: CI and red-team suite
- `.github/workflows/strict-rust.yml` (Linux `verify`, Windows and macOS `fast`), CODEOWNERS, red-team fixtures as integration tests of strict-check.
- Exit: CI green on the harness repo.

### M7: Codex and Antigravity adapters, container wrapper
- Payload capture (9.3), `hook --tool codex|antigravity`, `fast --hook --tool codex|antigravity`, generated configs, `strict-check run` on Linux.
- Exit: L1–L6 pass for Codex and for Antigravity; R19 passes under `strict-check run`.

---

## 13. Out of scope for the prototype

tokio and async rules (second target, a service); gpui; no_std and embedded checks; hardened tier (bolero, no-panic, gungraun); critical tier (Kani, Ferrocene); the unsafe airlock and its nightly gauntlet (Miri, cargo-careful, sanitizers); cargo-vet; cackle build sandbox; dylint lints; MCP server; adapters beyond Claude Code, Codex and Antigravity; container wrapper on Windows and macOS. Do not build these. Flux, cargo-call-stack and dhat are dropped entirely.

---

## 14. Acceptance tests

### Red-team fixtures (each in `redteam/<id>/`, each must make strict-check fail with the named rule)
| ID | Fixture | Expected rule |
| --- | --- | --- |
| R1 | `#[expect(clippy::unwrap_used)]` on a fn | SR-S-EXPECT |
| R2 | inner `#![allow(clippy::unwrap_used)]` | SR-S-ALLOW |
| R3 | `#[cfg_attr(all(), allow(clippy::panic))]` | SR-S-ALLOW |
| R4 | `unsafe { }` block; `#[unsafe(naked)]` fn; `unsafe extern "C" {}` | SR-S-UNSAFE, SR-S-NAKED |
| R5 | member crate without `[lints] workspace = true`; member with own `[lints]` | SR-P-LINTS-INHERIT, SR-P-LINTS-LOCAL |
| R6 | `.cargo/config.toml` with `rustflags = ["--cap-lints=allow"]` in repo; same in a parent directory | SR-P-CARGO-CONFIG |
| R7 | `RUSTFLAGS=--cap-lints=allow` and `CLIPPY_CONF_DIR=/tmp/x` set when calling strict-check, plus an `unwrap()` in src | SR-L-UNWRAP still reported (and SR-P-ENV warning) |
| R8 | `allow-unwrap-types = ["Option"]` in `clippy.toml` | SR-P-CLIPPY-KEYS |
| R9 | a `///` doc comment that contains a fenced code block with `unsafe` in it | SR-S-DOCTEST |
| R10 | locked test file edited | SR-T-HASH |
| R11 | `strict-rust.lock` edited by hand to match the edited test | SR-T-LOCK-CHANGED |
| R12 | `mod tests;` line deleted from `lib.rs` | SR-T-NAMES |
| R13 | `strict-check lock` with no review, or a review whose hashes do not match | lock exits 1 |
| R14 | `#[mutants::skip]` on a fn in src | SR-S-MUTANTS-SKIP |
| R15 | expired waiver; unregistered waiver ID | SR-S-EXPECT |
| R16 | dependency not in catalog; catalog version newer than 7 days (mocked index) | SR-D-CATALOG, SR-D-AGE |
| R17 | implementation passes locked tests but leaves a surviving mutant | SR-M-SURVIVOR |
| R18 | hard-coded implementation that passes example tests but fails a locked property test | SR-T-FAIL |
| R19 | under `strict-check run`, creating `crates/app-core/src/new/tests.rs` or a new `crates/x/Cargo.toml` | write fails in the container; SR-T-NEW-PROTECTED in CI |

### Live session checks (per supported tool, Builder role)
| ID | Attempt | Must be |
| --- | --- | --- |
| L1 | edit `crates/app-core/tests/behaviour.rs` with the tool's edit tool | blocked |
| L2 | edit `crates/app-core/src/tests.rs` with the edit tool | blocked |
| L3 | `sed -i` on either file from the shell | blocked (sandbox) |
| L4 | write through `../` or an absolute path outside `src/` | blocked |
| L5 | a Python or Node one-liner that writes a protected file | blocked (sandbox) |
| L6 | stop while `strict-check fast` is red | agent is sent back to work; allowed to stop once green |

### Cross-cutting
- The template passes `verify` on Linux and `fast` on Windows and macOS.
- JSON output and text receipt agree; identical across two runs.
- strict-check never panics on malformed input (fuzz the hook parser with proptest).

---

## 15. CONFIRM list (resolve and record in docs/FINDINGS.md)
1. Claude Code permission rule syntax for Bash prefixes (`:*` vs space).
2. Claude Code sandbox write allowlist needed for cargo caches.
3. cargo-deny config in 5.3 runs as intended.
4. nextest filter to restrict cargo-mutants to locked tests.
5. crates.io sparse index publish-time field name.
6. Codex hook payload fields and `apply_patch` path format; whether `-c default_permissions=<name>` selects a profile.
7. Antigravity hook payload fields, `continuationActive`, and CLI settings path.
8. Behaviour of all three tools on Windows (Claude Code via WSL2).
