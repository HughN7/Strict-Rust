use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use cargo_metadata::Metadata;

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
        "strict-rust.waivers.toml",
        include_str!("../../../template/strict-rust.waivers.toml"),
    ),
    (
        ".cargo/mutants.toml",
        include_str!("../../../template/.cargo/mutants.toml"),
    ),
    (
        ".github/CODEOWNERS",
        include_str!("../../../template/.github/CODEOWNERS"),
    ),
    (
        ".github/workflows/strict-rust.yml",
        include_str!("../../../template/.github/workflows/strict-rust.yml"),
    ),
    (
        "spec/behaviour.md",
        include_str!("../../../template/spec/behaviour.md"),
    ),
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
pub fn run_init(root: &Path) -> Report {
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

    let files = collect_init_files();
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

fn collect_init_files() -> BTreeMap<String, String> {
    BASE_TEMPLATE_FILES
        .iter()
        .map(|(path, content)| (String::from(*path), String::from(*content)))
        .collect()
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
    fn collect_init_files_contains_only_lean_language_template() {
        let files = collect_init_files();
        assert!(files.contains_key(".github/CODEOWNERS"));
        assert!(files.contains_key(".github/workflows/strict-rust.yml"));
        assert!(files.contains_key("spec/behaviour.md"));
        let toml_text = files.get("strict-rust.toml").map(String::as_str);
        assert!(toml_text.is_some_and(|text| !text.contains("[agents]")));
        assert!(toml_text.is_some_and(|text| !text.contains("builder_writable")));
        assert!(!files.contains_key("strict-rust.lock"));
        assert!(!files.contains_key("CLAUDE.md"));
        assert!(!files.contains_key("AGENTS.md"));
        assert!(!files.keys().any(|path| path.starts_with(".claude/")));
        assert!(!files.keys().any(|path| path.starts_with(".codex/")));
        assert!(!files.keys().any(|path| path.starts_with(".agents/")));
        assert!(!files.keys().any(|path| path.starts_with("review/")));
    }
}
