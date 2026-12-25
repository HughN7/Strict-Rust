use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use cargo_metadata::Metadata;

use crate::adapters;
use crate::cli::AgentTool;
use crate::config::load_toolchain_channel;
use crate::env_scrub;
use crate::output::{Finding, Report};

const BASE_TEMPLATE_FILES: &[(&str, &str)] = &[
    ("Cargo.toml", include_str!("../../../template/Cargo.toml")),
    ("Cargo.lock", include_str!("../../../template/Cargo.lock")),
    ("clippy.toml", include_str!("../../../template/clippy.toml")),
    ("deny.toml", include_str!("../../../template/deny.toml")),
    (
        "rust-toolchain.toml",
        include_str!("../../../template/rust-toolchain.toml"),
    ),
    (
        "strict-rust.toml",
        include_str!("../../../template/strict-rust.toml"),
    ),
    (
        "strict-rust.lock",
        "# Populated only by `strict-check lock`.\nschema = 1\nstrict_check_version = \"0.1.0\"\nlocked_at = \"\"\nreview = \"\"\n\n[files]\n\n[tests]\nnames = []\n\n[scenarios]\nids = []\n",
    ),
    (
        "strict-rust.waivers.toml",
        include_str!("../../../template/strict-rust.waivers.toml"),
    ),
    (
        ".cargo/mutants.toml",
        include_str!("../../../template/.cargo/mutants.toml"),
    ),
    ("CLAUDE.md", include_str!("../../../template/CLAUDE.md")),
    (
        "spec/behaviour.md",
        include_str!("../../../template/spec/behaviour.md"),
    ),
    ("review/.gitkeep", ""),
    (
        "crates/app-core/Cargo.toml",
        include_str!("../../../template/crates/app-core/Cargo.toml"),
    ),
    (
        "crates/app-core/src/lib.rs",
        include_str!("../../../template/crates/app-core/src/lib.rs"),
    ),
    (
        "crates/app-core/src/tests.rs",
        include_str!("../../../template/crates/app-core/src/tests.rs"),
    ),
    (
        "crates/app-core/tests/behaviour.rs",
        include_str!("../../../template/crates/app-core/tests/behaviour.rs"),
    ),
    (
        "crates/app-cli/Cargo.toml",
        include_str!("../../../template/crates/app-cli/Cargo.toml"),
    ),
    (
        "crates/app-cli/src/main.rs",
        include_str!("../../../template/crates/app-cli/src/main.rs"),
    ),
];

#[must_use]
pub fn run_init(root: &Path, agents: Option<&[AgentTool]>) -> Report {
    let start = Instant::now();
    let mut findings = Vec::new();

    if root.join("Cargo.toml").exists() {
        findings.push(
            Finding::error(
                "SR-INIT-EXISTS",
                "target directory already contains Cargo.toml; refusing to overwrite",
                "run `strict-check init` inside a new empty directory",
            )
            .with_file("Cargo.toml"),
        );
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Report::from_findings("init", findings, duration_ms);
    }

    let files = collect_init_files(agents);
    write_init_files(root, files, &mut findings);

    if findings.is_empty() {
        let expected_toolchain = load_toolchain_channel(root);
        let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
        findings.extend(scrubbed.findings.clone());
        if !root.join("Cargo.lock").is_file() {
            generate_init_lockfile(root, &scrubbed, &mut findings);
        }
        sync_deny_build_scripts(root, &scrubbed, &mut findings);
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("init", findings, duration_ms)
}

fn collect_init_files(agents: Option<&[AgentTool]>) -> BTreeMap<String, String> {
    let selected: Vec<AgentTool> = match agents {
        Some(list) if !list.is_empty() => list.to_vec(),
        Some(_) | None => vec![
            AgentTool::Claude,
            AgentTool::Codex,
            AgentTool::Antigravity,
        ],
    };

    let mut files = base_template_files(&selected);
    files.extend(adapters::ci_files());

    for agent in selected {
        let adapter_files = match agent {
            AgentTool::Claude => adapters::claude_adapter_files(),
            AgentTool::Codex => adapters::codex_adapter_files(),
            AgentTool::Antigravity => adapters::antigravity_adapter_files(),
        };
        files.extend(adapter_files);
    }
    files
}

fn base_template_files(selected_agents: &[AgentTool]) -> BTreeMap<String, String> {
    let mut files: BTreeMap<String, String> = BASE_TEMPLATE_FILES
        .iter()
        .map(|(path, content)| (String::from(*path), String::from(*content)))
        .collect();
    if let Some(raw_toml) = files.get("strict-rust.toml").cloned() {
        files.insert(
            String::from("strict-rust.toml"),
            update_strict_rust_agents(&raw_toml, selected_agents),
        );
    }
    files.insert(
        String::from("AGENTS.md"),
        String::from(adapters::template_agents_md()),
    );
    files
}

fn update_strict_rust_agents(raw_toml: &str, selected: &[AgentTool]) -> String {
    let mut labels = Vec::new();
    for agent in selected {
        let quoted = match agent {
            AgentTool::Claude => "\"claude\"",
            AgentTool::Codex => "\"codex\"",
            AgentTool::Antigravity => "\"antigravity\"",
        };
        if !labels.contains(&quoted) {
            labels.push(quoted);
        }
    }
    let replacement = format!("enabled = [{}]", labels.join(", "));
    let target = "enabled = [\"claude\", \"codex\", \"antigravity\"]";
    if raw_toml.contains(target) {
        raw_toml.replacen(target, &replacement, 1)
    } else {
        raw_toml.to_owned()
    }
}

fn write_init_files(root: &Path, files: BTreeMap<String, String>, findings: &mut Vec<Finding>) {
    for (rel, content) in files {
        let target = root.join(&rel);
        if let Some(parent) = target.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            findings.push(
                Finding::error(
                    "SR-INIT-IO",
                    format!("failed to create directory: {err}"),
                    "check write permissions in the target directory",
                )
                .with_file(rel),
            );
            continue;
        }
        if let Err(err) = fs::write(&target, content) {
            findings.push(
                Finding::error(
                    "SR-INIT-IO",
                    format!("failed to write template file: {err}"),
                    "check write permissions in the target directory",
                )
                .with_file(rel),
            );
        }
    }
}

fn generate_init_lockfile(root: &Path, scrubbed: &env_scrub::ScrubbedEnv, findings: &mut Vec<Finding>) {
    let mut lock_cmd = Command::new("cargo");
    lock_cmd
        .current_dir(root)
        .args(["generate-lockfile", "--offline"]);
    scrubbed.apply_to_command(&mut lock_cmd);
    if lock_cmd.output().is_ok_and(|out| out.status.success()) {
        return;
    }

    let mut online_cmd = Command::new("cargo");
    online_cmd.current_dir(root).args(["generate-lockfile"]);
    scrubbed.apply_to_command(&mut online_cmd);
    match online_cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let snippet: String = stderr.trim().chars().take(400).collect();
            findings.push(
                Finding::warn(
                    "SR-INIT-LOCKFILE",
                    format!("could not generate Cargo.lock automatically: {snippet}"),
                    "run `cargo fetch` once network access is available",
                )
                .with_file("Cargo.lock"),
            );
        }
        Err(err) => {
            findings.push(
                Finding::warn(
                    "SR-INIT-LOCKFILE",
                    format!("failed to invoke cargo generate-lockfile: {err}"),
                    "ensure cargo is installed and on PATH",
                )
                .with_file("Cargo.lock"),
            );
        }
    }
}

fn sync_deny_build_scripts(root: &Path, scrubbed: &env_scrub::ScrubbedEnv, findings: &mut Vec<Finding>) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["metadata", "--format-version", "1", "--offline"]);
    scrubbed.apply_to_command(&mut cmd);
    let Ok(output) = cmd.output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let Ok(metadata) = serde_json::from_slice::<Metadata>(&output.stdout) else {
        return;
    };

    let mut build_crates = BTreeSet::new();
    let workspace_ids: BTreeSet<_> = metadata.workspace_members.iter().collect();
    for pkg in &metadata.packages {
        if workspace_ids.contains(&pkg.id) {
            continue;
        }
        let has_build_script = pkg
            .targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind.to_string() == "custom-build"));
        if has_build_script {
            build_crates.insert(pkg.name.clone());
        }
    }
    if build_crates.is_empty() {
        return;
    }

    let deny_path = root.join("deny.toml");
    if let Err(err) = fs::write(&deny_path, render_deny_toml(&build_crates)) {
        findings.push(
            Finding::warn(
                "SR-INIT-DENY",
                format!("failed to update deny.toml allow-build-scripts: {err}"),
                "update deny.toml manually",
            )
            .with_file("deny.toml"),
        );
    }
}

fn render_deny_toml(build_crates: &BTreeSet<String>) -> String {
    let mut allow_list = String::new();
    for name in build_crates {
        allow_list.push_str(&format!("  {{ name = \"{name}\" }},\n"));
    }
    format!(
        "[graph]\nall-features = true\n\n[advisories]\nyanked = \"deny\"\n\n[bans]\nwildcards = \"deny\"\nmultiple-versions = \"warn\"\n\n[bans.build]\nallow-build-scripts = [\n{allow_list}]\n\n[sources]\nunknown-registry = \"deny\"\nunknown-git = \"deny\"\n\n[licenses]\nallow = [\"MIT\", \"Apache-2.0\", \"Unicode-3.0\", \"BSD-3-Clause\"]\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_init_files_updates_enabled_agents_in_strict_rust_toml() {
        let claude_only = collect_init_files(Some(&[AgentTool::Claude, AgentTool::Claude]));
        let toml_text = claude_only.get("strict-rust.toml").map(String::as_str);
        assert!(toml_text.is_some_and(|text| text.contains("enabled = [\"claude\"]")));
        assert!(claude_only.contains_key(".claude/builder.settings.json"));
        assert!(!claude_only.contains_key(".codex/config.toml"));
        assert!(!claude_only.contains_key(".agents/hooks.json"));

        let all_default = collect_init_files(None);
        let default_toml = all_default.get("strict-rust.toml").map(String::as_str);
        assert!(
            default_toml
                .is_some_and(|text| text.contains("enabled = [\"claude\", \"codex\", \"antigravity\"]"))
        );
    }
}
