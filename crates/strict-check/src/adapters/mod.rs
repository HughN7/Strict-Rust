mod claude_settings;
mod templates;

use std::collections::BTreeMap;

pub use claude_settings::{
    CLAUDE_BUILDER_SETTINGS_JSON, CLAUDE_REVIEWER_SETTINGS_JSON,
    CLAUDE_SPEC_AUTHOR_SETTINGS_JSON, CLAUDE_SPEC_REVIEWER_SETTINGS_JSON,
    CLAUDE_VERIFIER_SETTINGS_JSON,
};
pub use templates::{
    CLAUDE_BUILDER_AGENT_MD, CLAUDE_REVIEWER_AGENT_MD, CLAUDE_SPEC_AUTHOR_AGENT_MD,
    CLAUDE_SPEC_REVIEWER_AGENT_MD, CLAUDE_VERIFIER_AGENT_MD,
};

#[must_use]
pub fn claude_adapter_files() -> BTreeMap<String, String> {
    build_file_map(&[
        (".claude/builder.settings.json", claude_builder_settings_json()),
        (".claude/verifier.settings.json", claude_verifier_settings_json()),
        (".claude/reviewer.settings.json", claude_reviewer_settings_json()),
        (".claude/spec-author.settings.json", claude_spec_author_settings_json()),
        (".claude/spec-reviewer.settings.json", claude_spec_reviewer_settings_json()),
        (".claude/agents/builder.md", claude_builder_agent_md()),
        (".claude/agents/verifier.md", claude_verifier_agent_md()),
        (".claude/agents/test-reviewer.md", claude_reviewer_agent_md()),
        (".claude/agents/spec-author.md", claude_spec_author_agent_md()),
        (".claude/agents/spec-reviewer.md", claude_spec_reviewer_agent_md()),
        (".agents/skills/strict-rust/SKILL.md", strict_rust_skill_md()),
        (".claude/skills/strict-rust/SKILL.md", strict_rust_skill_md()),
    ])
}

#[must_use]
pub fn codex_adapter_files() -> BTreeMap<String, String> {
    build_file_map(&[
        (".codex/config.toml", templates::CODEX_CONFIG_TOML),
        (".codex/rules/strict-rust.rules", templates::CODEX_RULES),
        (".agents/skills/strict-rust/SKILL.md", strict_rust_skill_md()),
    ])
}

#[must_use]
pub fn antigravity_adapter_files() -> BTreeMap<String, String> {
    let mut files = build_file_map(&[
        (".agents/hooks.json", templates::ANTIGRAVITY_HOOKS_JSON),
        (".agents/rules/strict-rust.md", templates::ANTIGRAVITY_RULE_MD),
        (".agents/agents/builder.md", claude_builder_agent_md()),
        (".agents/agents/verifier.md", claude_verifier_agent_md()),
        (".agents/agents/test-reviewer.md", claude_reviewer_agent_md()),
        (".agents/agents/spec-author.md", claude_spec_author_agent_md()),
        (".agents/agents/spec-reviewer.md", claude_spec_reviewer_agent_md()),
        (".agents/skills/strict-rust/SKILL.md", strict_rust_skill_md()),
    ]);
    files.insert(
        String::from(".agents/cli-settings.example.json"),
        templates::antigravity_cli_settings_json(),
    );
    files
}

#[must_use]
pub fn ci_files() -> BTreeMap<String, String> {
    build_file_map(&[
        (
            ".github/workflows/strict-rust.yml",
            include_str!("../../../../template/.github/workflows/strict-rust.yml"),
        ),
        (
            ".github/CODEOWNERS",
            include_str!("../../../../template/.github/CODEOWNERS"),
        ),
    ])
}

fn build_file_map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, body)| (String::from(*path), String::from(*body)))
        .collect()
}

#[must_use]
pub fn template_agents_md() -> &'static str {
    templates::TEMPLATE_AGENTS_MD
}

#[must_use]
pub fn strict_rust_skill_md() -> &'static str {
    templates::STRICT_RUST_SKILL_MD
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

#[must_use]
pub fn claude_spec_author_settings_json() -> &'static str {
    CLAUDE_SPEC_AUTHOR_SETTINGS_JSON
}

#[must_use]
pub fn claude_spec_reviewer_settings_json() -> &'static str {
    CLAUDE_SPEC_REVIEWER_SETTINGS_JSON
}

#[must_use]
pub fn claude_spec_author_agent_md() -> &'static str {
    CLAUDE_SPEC_AUTHOR_AGENT_MD
}

#[must_use]
pub fn claude_spec_reviewer_agent_md() -> &'static str {
    CLAUDE_SPEC_REVIEWER_AGENT_MD
}
