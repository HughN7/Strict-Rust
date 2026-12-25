use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use cargo_metadata::MetadataCommand;

use crate::adapters;
use crate::cli::AgentTool;
use crate::config::load_toolchain_channel;
use crate::env_scrub;
use crate::output::{Finding, Report};

#[must_use]
pub fn run_init(root: &Path, agents: Option<&[AgentTool]>) -> Report {
    let start = Instant::now();
    let mut findings = Vec::new();

    if root.join("Cargo.toml").exists() {
        findings.push(Finding::error(
            "SR-INIT-EXISTS",
            Some(String::from("Cargo.toml")),
            None,
            None,
            "target directory already contains Cargo.toml; refusing to overwrite",
            "run `strict-check init` inside a new empty directory",
        ));
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Report::from_findings("init", findings, duration_ms);
    }

    let mut files = base_template_files();
    for (rel, content) in adapters::ci_files() {
        files.insert(rel, content);
    }

    let selected: Vec<AgentTool> = match agents {
        Some(list) if !list.is_empty() => list.to_vec(),
        Some(_) | None => vec![
            AgentTool::Claude,
            AgentTool::Codex,
            AgentTool::Antigravity,
        ],
    };
    for agent in selected {
        let adapter_files = match agent {
            AgentTool::Claude => adapters::claude_adapter_files(),
            AgentTool::Codex => adapters::codex_adapter_files(),
            AgentTool::Antigravity => adapters::antigravity_adapter_files(),
        };
        for (rel, content) in adapter_files {
            files.insert(rel, content);
        }
    }

    for (rel, content) in files {
        let target = root.join(&rel);
        if let Some(parent) = target.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            findings.push(Finding::error(
                "SR-INIT-IO",
                Some(rel),
                None,
                None,
                format!("failed to create directory: {err}"),
                "check write permissions in the target directory",
            ));
            continue;
        }
        if let Err(err) = fs::write(&target, content) {
            findings.push(Finding::error(
                "SR-INIT-IO",
                Some(rel),
                None,
                None,
                format!("failed to write template file: {err}"),
                "check write permissions in the target directory",
            ));
        }
    }

    if findings.is_empty() {
        let expected_toolchain = load_toolchain_channel(root);
        let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
        findings.extend(scrubbed.findings.clone());

        let mut lock_cmd = Command::new("cargo");
        lock_cmd
            .current_dir(root)
            .args(["generate-lockfile", "--offline"]);
        scrubbed.apply_to_command(&mut lock_cmd);
        let offline_ok = lock_cmd.output().is_ok_and(|o| o.status.success());

        if !offline_ok {
            let mut online_cmd = Command::new("cargo");
            online_cmd.current_dir(root).args(["generate-lockfile"]);
            scrubbed.apply_to_command(&mut online_cmd);
            match online_cmd.output() {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let snippet: String = stderr.trim().chars().take(400).collect();
                    findings.push(Finding::warn(
                        "SR-INIT-LOCKFILE",
                        Some(String::from("Cargo.lock")),
                        None,
                        None,
                        format!("could not generate Cargo.lock automatically: {snippet}"),
                        "run `cargo fetch` once network access is available",
                    ));
                }
                Err(err) => {
                    findings.push(Finding::warn(
                        "SR-INIT-LOCKFILE",
                        Some(String::from("Cargo.lock")),
                        None,
                        None,
                        format!("failed to invoke cargo generate-lockfile: {err}"),
                        "ensure cargo is installed and on PATH",
                    ));
                }
            }
        }

        // Auto-populate [bans.build].allow-build-scripts from the resolved dependency graph.
        if let Ok(metadata) = MetadataCommand::new()
            .manifest_path(root.join("Cargo.toml"))
            .other_options(["--offline".to_owned()])
            .exec()
        {
            let mut build_crates = BTreeSet::new();
            let workspace_ids: BTreeSet<_> = metadata.workspace_members.iter().collect();
            for pkg in &metadata.packages {
                if workspace_ids.contains(&pkg.id) {
                    continue;
                }
                let has_build_script = pkg
                    .targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k.to_string() == "custom-build"));
                if has_build_script {
                    build_crates.insert(pkg.name.clone());
                }
            }
            if !build_crates.is_empty() {
                let deny_path = root.join("deny.toml");
                if let Err(err) = fs::write(&deny_path, render_deny_toml(&build_crates)) {
                    findings.push(Finding::warn(
                        "SR-INIT-DENY",
                        Some(String::from("deny.toml")),
                        None,
                        None,
                        format!("failed to update deny.toml allow-build-scripts: {err}"),
                        "update deny.toml manually",
                    ));
                }
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("init", findings, duration_ms)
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

fn base_template_files() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        String::from("Cargo.toml"),
        String::from(include_str!("../../../template/Cargo.toml")),
    );
    files.insert(
        String::from("clippy.toml"),
        String::from(include_str!("../../../template/clippy.toml")),
    );
    files.insert(
        String::from("deny.toml"),
        String::from(include_str!("../../../template/deny.toml")),
    );
    files.insert(
        String::from("rust-toolchain.toml"),
        String::from(include_str!("../../../template/rust-toolchain.toml")),
    );
    files.insert(
        String::from("strict-rust.toml"),
        String::from(include_str!("../../../template/strict-rust.toml")),
    );
    files.insert(
        String::from("strict-rust.lock"),
        String::from(
            "# Populated only by `strict-check lock`.\nschema = 1\nstrict_check_version = \"0.1.0\"\nlocked_at = \"\"\nreview = \"\"\n\n[files]\n\n[tests]\nnames = []\n\n[scenarios]\nids = []\n",
        ),
    );
    files.insert(
        String::from("strict-rust.waivers.toml"),
        String::from(include_str!("../../../template/strict-rust.waivers.toml")),
    );
    files.insert(
        String::from(".cargo/mutants.toml"),
        String::from(include_str!("../../../template/.cargo/mutants.toml")),
    );
    files.insert(
        String::from("AGENTS.md"),
        String::from(adapters::template_agents_md()),
    );
    files.insert(
        String::from("CLAUDE.md"),
        String::from(include_str!("../../../template/CLAUDE.md")),
    );
    files.insert(
        String::from("spec/behaviour.md"),
        String::from(include_str!("../../../template/spec/behaviour.md")),
    );
    files.insert(String::from("review/.gitkeep"), String::new());
    files.insert(
        String::from("crates/app-core/Cargo.toml"),
        String::from(include_str!("../../../template/crates/app-core/Cargo.toml")),
    );
    files.insert(
        String::from("crates/app-core/src/lib.rs"),
        String::from(include_str!("../../../template/crates/app-core/src/lib.rs")),
    );
    files.insert(
        String::from("crates/app-core/src/tests.rs"),
        String::from(include_str!("../../../template/crates/app-core/src/tests.rs")),
    );
    files.insert(
        String::from("crates/app-core/tests/behaviour.rs"),
        String::from(include_str!(
            "../../../template/crates/app-core/tests/behaviour.rs"
        )),
    );
    files.insert(
        String::from("crates/app-cli/Cargo.toml"),
        String::from(include_str!("../../../template/crates/app-cli/Cargo.toml")),
    );
    files.insert(
        String::from("crates/app-cli/src/main.rs"),
        String::from(include_str!("../../../template/crates/app-cli/src/main.rs")),
    );
    files
}
