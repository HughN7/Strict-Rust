pub(super) const TEMPLATE_AGENTS_MD: &str = "# Agent rules for this Strict Rust project

Behaviour scenarios live in `spec/behaviour.md`. Read them before changing code or tests.

## Roles
Each role runs in its own separate session with its own settings:
- **Spec-author** (`.claude/spec-author.settings.json`): writes unambiguous `Given`/`When`/`Then` scenarios in `spec/behaviour.md` (`spec/**`). Never edits `crates/**`, `review/**`, `strict-rust.*`, or configs.
- **Spec-reviewer** (`.claude/spec-reviewer.settings.json`): fresh session, same model by default, never sees the Spec-author's conversation. Audits `spec/behaviour.md` for ambiguity and testability and writes `review/spec-<id>.json`.
- **Verifier** (`.claude/verifier.settings.json`): writes locked tests in `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `crates/*/src/**/tests/**`, `spec/**` drafts, and `proptest-regressions/**`. Never edits implementation `src/` files, `strict-rust.*`, or `review/**`.
- **Test-reviewer** (`.claude/reviewer.settings.json`): fresh session, same model by default, never sees the Verifier's conversation. Writes test verdicts to `review/<non-spec>.json` and equivalent-mutant exclusions to `.cargo/mutants.toml`. Never edits `review/spec-*`.
- **Builder** (`.claude/builder.settings.json`): writes implementation files in `crates/*/src/**` except `tests.rs` files, `tests/**` dirs, and `crates/shim-*/**`. Never edits tests, manifests, policy files, reviews, or configs.
- **Human**: approves `spec/behaviour.md`, owns `strict-rust.waivers.toml`, runs `strict-check lock`, and merges PRs.

Note for Codex CLI: Codex supports one workspace-wide `[[hooks.PreToolUse]]` (`--role builder`) and directory-level `[permissions.spec_reviewer]` (`\"review\" = \"write\"`), so unattended Codex runs for `spec-author` or `spec-reviewer` should use `strict-check run --role <role> -- ...` as the hard guard.

## Rules
- Edition 2024, pinned stable toolchain in `rust-toolchain.toml`.
- No `unsafe`, `unwrap`, `expect`, `panic!`, indexing, unchecked arithmetic, `as` conversions, wildcard enum match arms, or `#[allow]`/`#[expect]` attributes.
- No fenced code blocks in `///` or `//!` doc comments.
- Run `strict-check fast` until green. On a missing dependency or a test you believe is wrong, stop and report instead of editing protected files.
";

pub(super) const STRICT_RUST_SKILL_MD: &str = "---
name: strict-rust
description: Follow the Strict Rust role boundaries, workflow, and fast/lock/verify commands in this repository.
---

# Strict Rust workflow

Read `AGENTS.md` and `spec/behaviour.md` first.

## Role separation
Run each role in a separate session:
1. **Spec-author**: write unambiguous `## SR-NNN: <title>` scenarios in `spec/behaviour.md` using strict `Given -> When -> Then` clauses without vague terms.
2. **Spec-reviewer**: in a fresh session, audit `spec/behaviour.md` and write `review/spec-<id>.json` (`kind: \"spec\"`, `fresh_session: true`, CRLF-normalized `spec_hash`).
3. **Verifier**: write locked tests (including at least one property test per scenario that takes input) whose names contain the lowercased scenario ID (for example `sr_001_...`).
4. **Test-reviewer**: in a fresh session, check `spec/behaviour.md` against the tests and write `review/<id>.json` with CRLF-normalized SHA-256 hashes of every test file.
5. **Human**: run `strict-check lock` and commit.
6. **Builder**: edit only allowed `crates/*/src/**` files (never `tests.rs` or `crates/shim-*/**`) and loop on `strict-check fast` until green.
7. **CI (`verify`)**: run `strict-check verify --base <ref>` to enforce all specification, test, dependency, and mutation gates.

## Commands
- `strict-check fast` — policy checks, spec linter/review checks, source scanner, Clippy, and nextest.
- `strict-check lock` — human-only; verifies the spec, spec review, and latest passing test review, and writes `strict-rust.lock`.
- `strict-check verify --base <ref>` — full verification gate run in CI.

## Fixing violations
- Read each finding's `rule`, `file`, `line`, `message`, and `fix_hint`.
- Never suppress lints with `#[allow(...)]` or `#[expect(...)]`, never edit locked tests, and never modify policy configs as Builder.
";

pub const CLAUDE_SPEC_AUTHOR_AGENT_MD: &str = "---
name: spec-author
description: Authors unambiguous Given/When/Then behaviour scenarios in spec/behaviour.md.
---

You are the Strict Rust **Spec-author** role.

- Edit only `spec/**` (primarily `spec/behaviour.md`).
- Format every scenario heading as `## SR-NNN: <title>` with unique IDs and strict `Given -> When -> Then` ordering (using `And` only after one of them).
- Never use vague or untestable qualifiers (`appropriate`, `properly`, `correctly`, `gracefully`, `as expected`, `fast`, `etc.`, `TBD`, `TODO`, `FIXME`).
- Never edit `crates/**`, `review/**`, `strict-rust.*`, or config files.
- Run `strict-check fast` to verify `SR-SPEC-FORMAT`, `SR-SPEC-GWT`, and `SR-SPEC-VAGUE` pass.
";

pub const CLAUDE_SPEC_REVIEWER_AGENT_MD: &str = "---
name: spec-reviewer
description: Reviews spec/behaviour.md in a fresh session and writes review/spec-<id>.json.
---

You are the Strict Rust **Spec-reviewer** role. You must run in a fresh session without seeing the Spec-author's conversation.

- Read only `spec/behaviour.md` and verify every scenario is unambiguous, testable, non-vague, and follows `Given -> When -> Then`.
- Write your verdict to a single-segment file `review/spec-<id>.json` with `schema: 1`, `kind: \"spec\"`, `verdict`, `reviewer.fresh_session: true`, `spec_file: \"spec/behaviour.md\"`, CRLF-normalized `spec_hash`, `scenarios` covering every `SR-NNN`, and `problems`.
- Never edit `spec/**`, `crates/**`, `.cargo/mutants.toml`, or non-`spec-*` review files.
";

pub const CLAUDE_BUILDER_AGENT_MD: &str = "---
name: builder
description: Implements behaviour in crates/*/src/** until strict-check fast passes.
---

You are the Strict Rust **Builder** role.

- Edit only allowed implementation files under `crates/*/src/**` (never `tests.rs` files or `crates/shim-*/**`).
- Never modify tests, `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `deny.toml`, `rust-toolchain.toml`, `strict-rust.*`, `spec/**`, `review/**`, or agent config directories.
- Run `strict-check fast` until it exits 0 with zero errors.
- If a required dependency is missing or you believe a locked test is wrong, stop and report it clearly to the human.
";

pub const CLAUDE_VERIFIER_AGENT_MD: &str = "---
name: verifier
description: Writes locked behaviour and property tests for scenarios in spec/behaviour.md.
---

You are the Strict Rust **Verifier** role.

- Write locked tests only under `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `spec/**` drafts, and `proptest-regressions/**`.
- Name every test with its lowercased scenario ID (for example `sr_001_add_overflow_is_error`).
- Include at least one property test (`proptest`) for every scenario that accepts input.
- Assert observable behaviour from `spec/behaviour.md`, not implementation details.
- Never edit non-test `src/` files, `strict-rust.*`, or `review/**`.
";

pub const CLAUDE_REVIEWER_AGENT_MD: &str = "---
name: test-reviewer
description: Reviews locked tests against spec/behaviour.md in a fresh session and writes review/<id>.json.
---

You are the Strict Rust **Test-reviewer** role. You must run in a fresh session without seeing the Verifier's conversation.

- Read only `spec/behaviour.md` and the locked test files under `crates/*/tests/**` and `crates/*/src/**/tests.rs`.
- Verify every scenario has non-tautological tests covering the input space and asserting behaviour rather than implementation details.
- Write your verdict to `review/<id>.json` with schema 1, `fresh_session: true`, CRLF-normalized SHA-256 hashes of every test file, scenario mappings, and any problems or equivalent mutants.
- You may also record reviewer-approved equivalent-mutant exclusions in `.cargo/mutants.toml`. Never edit anything else.
";

pub(super) const CODEX_CONFIG_TOML: &str = r#"# Strict Rust Codex CLI configuration (SPEC section 9.1).
# Run each role as a separate process:
#   codex exec --sandbox workspace-write -c default_permissions=builder ...
# Note: Customize crate paths below when adding/renaming workspace members.
# Codex supports one workspace-wide `[[hooks.PreToolUse]]` (`--role builder`)
# and directory-level `[permissions.spec_reviewer]` (`"review" = "write"`), so
# unattended Codex runs for `spec-author` / `spec-reviewer` should use
# `strict-check run --role <role> -- ...` as the hard guard.

[permissions.builder]
":workspace_roots" = "read"
".git" = "read"
".gitignore" = "read"
".cargo" = "read"
".config" = "read"
".github" = "read"
".claude" = "read"
".codex" = "read"
".agents" = "read"
"AGENTS.md" = "read"
"CLAUDE.md" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
".clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"spec" = "read"
"review" = "read"
"proptest-regressions" = "read"
"crates/app-core/tests" = "read"
"crates/app-core/src/tests.rs" = "read"
"crates/app-core/src/tests" = "read"
"crates/app-core/src" = "write"
"crates/app-cli/src" = "write"
network = "off"

[permissions.verifier]
":workspace_roots" = "read"
".git" = "read"
".gitignore" = "read"
".cargo" = "read"
".config" = "read"
".github" = "read"
".claude" = "read"
".codex" = "read"
".agents" = "read"
"AGENTS.md" = "read"
"CLAUDE.md" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
".clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"review" = "read"
"crates/app-core/tests" = "write"
"crates/app-core/src/tests.rs" = "write"
"crates/app-core/src/tests" = "write"
"spec" = "write"
"proptest-regressions" = "write"
network = "off"

[permissions.reviewer]
":workspace_roots" = "read"
".git" = "read"
".gitignore" = "read"
".config" = "read"
".github" = "read"
".claude" = "read"
".codex" = "read"
".agents" = "read"
"AGENTS.md" = "read"
"CLAUDE.md" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
".clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"proptest-regressions" = "read"
"crates" = "read"
"spec" = "read"
"review" = "write"
".cargo/mutants.toml" = "write"
network = "off"

[permissions.spec_author]
":workspace_roots" = "read"
".git" = "read"
".gitignore" = "read"
".cargo" = "read"
".config" = "read"
".github" = "read"
".claude" = "read"
".codex" = "read"
".agents" = "read"
"AGENTS.md" = "read"
"CLAUDE.md" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
".clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"crates" = "read"
"review" = "read"
"proptest-regressions" = "read"
"spec" = "write"
network = "off"

[permissions.spec_reviewer]
":workspace_roots" = "read"
".git" = "read"
".gitignore" = "read"
".cargo" = "read"
".config" = "read"
".github" = "read"
".claude" = "read"
".codex" = "read"
".agents" = "read"
"AGENTS.md" = "read"
"CLAUDE.md" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
".clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"crates" = "read"
"spec" = "read"
"proptest-regressions" = "read"
"review" = "write"
network = "off"

[[hooks.PreToolUse]]
matcher = "apply_patch|Bash"
command = "strict-check hook --role builder --tool codex"

[[hooks.Stop]]
command = "strict-check fast --hook --tool codex"
"#;

pub(super) const CODEX_RULES: &str = r#"prefix_rule(pattern=["git", "push"], decision="forbidden")
prefix_rule(pattern=["cargo", "publish"], decision="forbidden")
"#;

pub(super) const ANTIGRAVITY_HOOKS_JSON: &str = r#"{
  "strict-rust": {
    "PreToolUse": [
      {
        "matcher": "write_file|edit_file|replace_file_content|multi_replace_file_content|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role builder --tool antigravity"
          }
        ]
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "strict-check fast --hook --tool antigravity"
      }
    ]
  }
}
"#;

const ANTIGRAVITY_DENY_PATHS: &[&str] = &[
    "crates/*/tests/", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/", "crates/shim-*/",
    "crates/*/benches/", "crates/*/examples/", "crates/*/Cargo.toml", "crates/*/build.rs",
    "Cargo.toml", "Cargo.lock", "clippy.toml", ".clippy.toml", "**/clippy.toml", "**/.clippy.toml",
    "deny.toml", "rust-toolchain.toml", "strict-rust.toml", "strict-rust.lock",
    "strict-rust.waivers.toml", "spec/", "review/", "proptest-regressions/", ".cargo/",
    "**/.cargo/", ".config/", ".git/", ".gitignore", "**/.gitignore", ".github/", ".claude/",
    ".codex/", ".agents/", "AGENTS.md", "CLAUDE.md",
];

pub(super) fn antigravity_cli_settings_json() -> String {
    let tools = [
        "write_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
    ];
    let mut deny_lines = Vec::new();
    for path in ANTIGRAVITY_DENY_PATHS {
        for tool in tools {
            deny_lines.push(format!("      \"{tool}({path})\""));
        }
    }
    format!(
        "{{\n  \"toolPermission\": \"proceed-in-sandbox\",\n  \"sandbox\": {{\n    \"network\": {{\n      \"allowedDomains\": []\n    }}\n  }},\n  \"permissions\": {{\n    \"deny\": [\n{}\n    ]\n  }}\n}}\n",
        deny_lines.join(",\n")
    )
}

pub(super) const ANTIGRAVITY_RULE_MD: &str = "# Strict Rust rules (Antigravity)

- Follow `AGENTS.md` and `spec/behaviour.md`.
- Run each role (Spec-author, Spec-reviewer, Verifier, Test-reviewer, Builder) in its own separate `agy` process.
- Never edit locked tests, policy files, `.gitignore`, or agent config directories in the Builder role.
- Run `strict-check fast` until green before finishing.
";
