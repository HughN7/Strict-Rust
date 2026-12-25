use std::collections::BTreeMap;

#[must_use]
pub fn claude_adapter_files() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        String::from(".claude/builder.settings.json"),
        String::from(claude_builder_settings_json()),
    );
    files.insert(
        String::from(".claude/verifier.settings.json"),
        String::from(claude_verifier_settings_json()),
    );
    files.insert(
        String::from(".claude/reviewer.settings.json"),
        String::from(claude_reviewer_settings_json()),
    );
    files.insert(
        String::from(".claude/agents/builder.md"),
        String::from(claude_builder_agent_md()),
    );
    files.insert(
        String::from(".claude/agents/verifier.md"),
        String::from(claude_verifier_agent_md()),
    );
    files.insert(
        String::from(".claude/agents/test-reviewer.md"),
        String::from(claude_reviewer_agent_md()),
    );
    files.insert(
        String::from(".agents/skills/strict-rust/SKILL.md"),
        String::from(strict_rust_skill_md()),
    );
    files.insert(
        String::from(".claude/skills/strict-rust/SKILL.md"),
        String::from(strict_rust_skill_md()),
    );
    files
}

#[must_use]
pub fn codex_adapter_files() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        String::from(".codex/config.toml"),
        String::from(CODEX_CONFIG_TOML),
    );
    files.insert(
        String::from(".codex/rules/strict-rust.rules"),
        String::from(CODEX_RULES),
    );
    files.insert(
        String::from(".agents/skills/strict-rust/SKILL.md"),
        String::from(strict_rust_skill_md()),
    );
    files
}

#[must_use]
pub fn antigravity_adapter_files() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        String::from(".agents/hooks.json"),
        String::from(ANTIGRAVITY_HOOKS_JSON),
    );
    files.insert(
        String::from(".agents/rules/strict-rust.md"),
        String::from(ANTIGRAVITY_RULE_MD),
    );
    files.insert(
        String::from(".agents/cli-settings.example.json"),
        String::from(ANTIGRAVITY_CLI_SETTINGS_JSON),
    );
    files.insert(
        String::from(".agents/agents/builder.md"),
        String::from(claude_builder_agent_md()),
    );
    files.insert(
        String::from(".agents/agents/verifier.md"),
        String::from(claude_verifier_agent_md()),
    );
    files.insert(
        String::from(".agents/agents/test-reviewer.md"),
        String::from(claude_reviewer_agent_md()),
    );
    files.insert(
        String::from(".agents/skills/strict-rust/SKILL.md"),
        String::from(strict_rust_skill_md()),
    );
    files
}

#[must_use]
pub fn ci_files() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        String::from(".github/workflows/strict-rust.yml"),
        String::from(include_str!(
            "../../../template/.github/workflows/strict-rust.yml"
        )),
    );
    files.insert(
        String::from(".github/CODEOWNERS"),
        String::from(include_str!("../../../template/.github/CODEOWNERS")),
    );
    files
}

#[must_use]
pub fn template_agents_md() -> &'static str {
    TEMPLATE_AGENTS_MD
}

#[must_use]
pub fn strict_rust_skill_md() -> &'static str {
    STRICT_RUST_SKILL_MD
}

#[must_use]
pub fn claude_builder_settings_json() -> &'static str {
    CLAUDE_BUILDER_SETTINGS_JSON
}

#[must_use]
pub fn claude_verifier_settings_json() -> &'static str {
    CLAUDE_VERIFIER_SETTINGS_JSON
}

#[must_use]
pub fn claude_reviewer_settings_json() -> &'static str {
    CLAUDE_REVIEWER_SETTINGS_JSON
}

#[must_use]
pub fn claude_builder_agent_md() -> &'static str {
    CLAUDE_BUILDER_AGENT_MD
}

#[must_use]
pub fn claude_verifier_agent_md() -> &'static str {
    CLAUDE_VERIFIER_AGENT_MD
}

#[must_use]
pub fn claude_reviewer_agent_md() -> &'static str {
    CLAUDE_REVIEWER_AGENT_MD
}

const TEMPLATE_AGENTS_MD: &str = "# Agent rules for this Strict Rust project

Behaviour scenarios live in `spec/behaviour.md`. Read them before changing code or tests.

## Roles
Each role runs in its own separate session with its own settings:
- **Verifier** (`.claude/verifier.settings.json`): writes locked tests in `crates/*/tests/**`, `crates/*/src/**/tests.rs`, `spec/**` drafts, and `proptest-regressions/**`. Never edits implementation `src/` files, `strict-rust.*`, or `review/**`.
- **Test-reviewer** (`.claude/reviewer.settings.json`): fresh session, same model by default, never sees the Verifier's conversation. Writes verdicts to `review/` and equivalent-mutant exclusions to `.cargo/mutants.toml`.
- **Builder** (`.claude/builder.settings.json`): writes implementation files in `crates/*/src/**` except `tests.rs` files and `crates/shim-*/**`. Never edits tests, manifests, policy files, reviews, or configs.
- **Human**: approves `spec/behaviour.md`, owns `strict-rust.waivers.toml`, runs `strict-check lock`, and merges PRs.

## Rules
- Edition 2024, pinned stable toolchain in `rust-toolchain.toml`.
- No `unsafe`, `unwrap`, `expect`, `panic!`, indexing, unchecked arithmetic, `as` conversions, wildcard enum match arms, or `#[allow]`/`#[expect]` attributes.
- No fenced code blocks in `///` or `//!` doc comments.
- Run `strict-check fast` until green. On a missing dependency or a test you believe is wrong, stop and report instead of editing protected files.
";

const STRICT_RUST_SKILL_MD: &str = "---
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
";

const CLAUDE_BUILDER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/crates/*/src/**)",
      "Bash(cargo check:*)",
      "Bash(cargo clippy:*)",
      "Bash(cargo nextest:*)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/crates/*/src/**/tests.rs)",
      "Edit(/crates/shim-*/**)",
      "Edit(/crates/*/tests/**)",
      "Edit(/crates/*/benches/**)",
      "Edit(/crates/*/examples/**)",
      "Edit(/crates/*/build.rs)",
      "Edit(/crates/*/Cargo.toml)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/strict-rust.*)",
      "Edit(/spec/**)",
      "Edit(/review/**)",
      "Edit(/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.claude/**)",
      "Edit(/.github/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role builder --tool claude"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "strict-check fast --hook --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

const CLAUDE_VERIFIER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/crates/*/tests/**)",
      "Edit(/crates/*/src/**/tests.rs)",
      "Edit(/spec/**)",
      "Edit(/proptest-regressions/**)",
      "Bash(cargo check:*)",
      "Bash(cargo clippy:*)",
      "Bash(cargo nextest:*)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/review/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/crates/*/Cargo.toml)",
      "Edit(/crates/*/build.rs)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.claude/**)",
      "Edit(/.github/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role verifier --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

const CLAUDE_REVIEWER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/review/**)",
      "Edit(/.cargo/mutants.toml)",
      "Bash(cargo nextest list:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/crates/**)",
      "Edit(/spec/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.github/**)",
      "Edit(/.claude/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role reviewer --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

const CLAUDE_BUILDER_AGENT_MD: &str = "---
name: builder
description: Implements behaviour in crates/*/src/** until strict-check fast passes.
---

You are the Strict Rust **Builder** role.

- Edit only allowed implementation files under `crates/*/src/**` (never `tests.rs` files or `crates/shim-*/**`).
- Never modify tests, `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `deny.toml`, `rust-toolchain.toml`, `strict-rust.*`, `spec/**`, `review/**`, or agent config directories.
- Run `strict-check fast` until it exits 0 with zero errors.
- If a required dependency is missing or you believe a locked test is wrong, stop and report it clearly to the human.
";

const CLAUDE_VERIFIER_AGENT_MD: &str = "---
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

const CLAUDE_REVIEWER_AGENT_MD: &str = "---
name: test-reviewer
description: Reviews locked tests against spec/behaviour.md in a fresh session and writes review/<id>.json.
---

You are the Strict Rust **Test-reviewer** role. You must run in a fresh session without seeing the Verifier's conversation.

- Read only `spec/behaviour.md` and the locked test files under `crates/*/tests/**` and `crates/*/src/**/tests.rs`.
- Verify every scenario has non-tautological tests covering the input space and asserting behaviour rather than implementation details.
- Write your verdict to `review/<id>.json` with schema 1, `fresh_session: true`, CRLF-normalized SHA-256 hashes of every test file, scenario mappings, and any problems or equivalent mutants.
- You may also record reviewer-approved equivalent-mutant exclusions in `.cargo/mutants.toml`. Never edit anything else.
";

const CODEX_CONFIG_TOML: &str = r#"# Strict Rust Codex CLI configuration (SPEC section 9.1).
# Run each role as a separate process:
#   codex exec --sandbox workspace-write -c default_permissions=builder ...

[permissions.builder]
":workspace_roots" = "read"
".git" = "read"
".codex" = "read"
".agents" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"clippy.toml" = "read"
"deny.toml" = "read"
"rust-toolchain.toml" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"strict-rust.waivers.toml" = "read"
"spec" = "read"
"review" = "read"
"crates/app-core/tests" = "read"
"crates/app-core/src/tests.rs" = "read"
"crates/app-core/src" = "write"
"crates/app-cli/src" = "write"
network = "off"

[permissions.verifier]
":workspace_roots" = "read"
".git" = "read"
".codex" = "read"
".agents" = "read"
"Cargo.toml" = "read"
"Cargo.lock" = "read"
"strict-rust.toml" = "read"
"strict-rust.lock" = "read"
"review" = "read"
"crates/app-core/tests" = "write"
"crates/app-core/src/tests.rs" = "write"
"spec" = "write"
"proptest-regressions" = "write"
network = "off"

[permissions.reviewer]
":workspace_roots" = "read"
".git" = "read"
".codex" = "read"
".agents" = "read"
"crates" = "read"
"spec" = "read"
"review" = "write"
".cargo/mutants.toml" = "write"
network = "off"

[[hooks.PreToolUse]]
matcher = "apply_patch|Bash"
command = "strict-check hook --role builder --tool codex"

[[hooks.Stop]]
command = "strict-check fast --hook --tool codex"
"#;

const CODEX_RULES: &str = r#"prefix_rule(pattern=["git", "push"], decision="forbidden")
prefix_rule(pattern=["cargo", "publish"], decision="forbidden")
"#;

const ANTIGRAVITY_HOOKS_JSON: &str = r#"{
  "strict-rust": {
    "PreToolUse": [
      {
        "matcher": "write_file|edit_file",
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

const ANTIGRAVITY_CLI_SETTINGS_JSON: &str = r#"{
  "toolPermission": "proceed-in-sandbox",
  "sandbox": {
    "network": {
      "allowedDomains": []
    }
  },
  "permissions": {
    "deny": [
      "write_file(crates/*/tests/)",
      "write_file(crates/*/src/**/tests.rs)",
      "write_file(crates/shim-*/)",
      "write_file(crates/*/Cargo.toml)",
      "write_file(crates/*/build.rs)",
      "write_file(Cargo.toml)",
      "write_file(Cargo.lock)",
      "write_file(clippy.toml)",
      "write_file(deny.toml)",
      "write_file(rust-toolchain.toml)",
      "write_file(strict-rust.toml)",
      "write_file(strict-rust.lock)",
      "write_file(strict-rust.waivers.toml)",
      "write_file(spec/)",
      "write_file(review/)",
      "write_file(.cargo/)",
      "write_file(.github/)",
      "write_file(.claude/)",
      "write_file(.codex/)",
      "write_file(.agents/)",
      "write_file(AGENTS.md)",
      "write_file(CLAUDE.md)"
    ]
  }
}
"#;

const ANTIGRAVITY_RULE_MD: &str = "# Strict Rust rules (Antigravity)

- Follow `AGENTS.md` and `spec/behaviour.md`.
- Run each role (Builder, Verifier, Test-reviewer) in its own separate `agy` process.
- Never edit locked tests, policy files, or agent config directories in the Builder role.
- Run `strict-check fast` until green before finishing.
";
