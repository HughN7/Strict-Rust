mod manifest;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

pub use crate::sparse_index::{
    IndexEntry, extract_pubtime_from_index_bytes, load_index_entries, lookup_pubtime_secs,
    parse_iso8601_utc_secs, resolve_cargo_home, sparse_index_rel_path,
};

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

pub struct DepsCheckRequest<'a> {
    pub root: &'a Path,
    pub config: &'a StrictRustConfig,
    pub env: &'a ScrubbedEnv,
    pub now_secs: u64,
    pub ci: bool,
}

#[derive(Debug, Clone)]
pub struct DepsSummary {
    pub findings: Vec<Finding>,
    pub outside_catalog: usize,
    pub too_new: usize,
}

#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<LockPackage>,
}

#[derive(Debug, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
}

struct CargoLockCheck<'a> {
    req: &'a DepsCheckRequest<'a>,
    has_manifest_external_deps: bool,
    findings: &'a mut Vec<Finding>,
    too_new: &'a mut usize,
}

#[must_use]
pub fn check_dependencies(req: &DepsCheckRequest<'_>) -> DepsSummary {
    let mut findings = Vec::new();
    let mut outside_catalog: usize = 0;
    let mut too_new: usize = 0;

    let catalog = manifest::build_catalog_sets(req.config);
    let canonical_root = match fs::canonicalize(req.root) {
        Ok(path) => path,
        Err(_) => req.root.to_path_buf(),
    };
    let has_manifest_external_deps = manifest::check_all_manifests(manifest::ManifestCheckInput {
        root: req.root,
        canonical_root: &canonical_root,
        catalog: &catalog,
        findings: &mut findings,
        outside_catalog: &mut outside_catalog,
    });

    let mut lock_ctx = CargoLockCheck {
        req,
        has_manifest_external_deps,
        findings: &mut findings,
        too_new: &mut too_new,
    };
    let has_lock_external_deps = check_cargo_lock_packages(&mut lock_ctx);

    let deny_toml = req.root.join("deny.toml");
    if deny_toml.is_file() {
        validate_deny_toml(&deny_toml, &mut findings);
        run_cargo_deny(req.root, req.env, req.ci, &mut findings);
    } else if has_lock_external_deps || has_manifest_external_deps {
        findings.push(
            Finding::error(
                "SR-D-DENY",
                "deny.toml is missing for a workspace with external dependencies",
                "restore the template deny.toml at the workspace root",
            )
            .with_file("deny.toml"),
        );
    }

    DepsSummary {
        findings,
        outside_catalog,
        too_new,
    }
}

fn check_cargo_lock_packages(ctx: &mut CargoLockCheck<'_>) -> bool {
    let lock_path = ctx.req.root.join("Cargo.lock");
    let lock_content = match fs::read_to_string(&lock_path) {
        Ok(text) => text,
        Err(err) => {
            if ctx.has_manifest_external_deps {
                ctx.findings.push(
                    Finding::error(
                        "SR-D-AGE",
                        format!("Cargo.lock is missing or unreadable for external dependencies: {err}"),
                        "generate Cargo.lock so external crate versions and publish ages can be verified",
                    )
                    .with_file("Cargo.lock"),
                );
            }
            return false;
        }
    };
    let cargo_lock: CargoLock = match toml::from_str(&lock_content) {
        Ok(parsed) => parsed,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-D-DENY",
                    format!("failed to parse Cargo.lock: {err}"),
                    "regenerate Cargo.lock cleanly",
                )
                .with_file("Cargo.lock"),
            );
            return false;
        }
    };

    let min_age_secs = ctx.req.config.min_publish_age_days.saturating_mul(86_400);
    let cargo_home = resolve_cargo_home(ctx.req.env);
    let mut has_external_deps = false;

    for pkg in cargo_lock.package {
        if inspect_lock_package(&pkg, &cargo_home, min_age_secs, ctx) {
            has_external_deps = true;
        }
    }

    has_external_deps
}

fn inspect_lock_package(
    pkg: &LockPackage,
    cargo_home: &Option<PathBuf>,
    min_age_secs: u64,
    ctx: &mut CargoLockCheck<'_>,
) -> bool {
    let Some(ref source) = pkg.source else {
        return false;
    };
    if source.starts_with("git+") {
        ctx.findings.push(
            Finding::error(
                "SR-D-GIT",
                format!("git dependency `{} {}` is forbidden ({source})", pkg.name, pkg.version),
                "replace git dependencies with vetted crates.io releases from [catalog]",
            )
            .with_file("Cargo.lock"),
        );
        return true;
    }
    if source != CRATES_IO_SOURCE {
        ctx.findings.push(
            Finding::error(
                "SR-D-CATALOG",
                format!(
                    "dependency `{} {}` uses disallowed alternative registry ({source})",
                    pkg.name, pkg.version
                ),
                "use crates.io releases vetted in [catalog] and remove alternative registries",
            )
            .with_file("Cargo.lock"),
        );
        return true;
    }
    let pubtime = lookup_pubtime_secs(cargo_home, &pkg.name, &pkg.version);
    if let Some(finding) = check_pkg_publish_age(pkg, pubtime, ctx.req.now_secs, min_age_secs) {
        *ctx.too_new = ctx.too_new.saturating_add(1);
        ctx.findings.push(finding);
    }
    true
}

fn validate_deny_toml(deny_toml: &Path, findings: &mut Vec<Finding>) {
    let content = match fs::read_to_string(deny_toml) {
        Ok(text) => text,
        Err(err) => {
            findings.push(Finding::error("SR-D-DENY", format!("failed to read deny.toml: {err}"), "ensure deny.toml is readable").with_file("deny.toml"));
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(Finding::error("SR-D-DENY", format!("failed to parse deny.toml: {err}"), "fix TOML syntax in deny.toml").with_file("deny.toml"));
            return;
        }
    };
    let required = [
        ("advisories", "yanked", "deny"),
        ("bans", "wildcards", "deny"),
        ("sources", "unknown-registry", "deny"),
        ("sources", "unknown-git", "deny"),
    ];
    for (section, key, expected) in required {
        let actual = value
            .get(section)
            .and_then(|sec| sec.get(key))
            .and_then(toml::Value::as_str);
        if actual != Some(expected) {
            findings.push(
                Finding::error(
                    "SR-D-DENY",
                    format!("deny.toml must set `[{section}].{key} = \"{expected}\"`"),
                    format!("restore `{key} = \"{expected}\"` in [{section}] of deny.toml"),
                )
                .with_file("deny.toml"),
            );
        }
    }
}

fn check_pkg_publish_age(
    pkg: &LockPackage,
    pubtime_secs: Option<u64>,
    now_secs: u64,
    min_age_secs: u64,
) -> Option<Finding> {
    let Some(published) = pubtime_secs else {
        return Some(
            Finding::error(
                "SR-D-AGE",
                format!(
                    "could not verify crates.io `pubtime` for catalog crate `{} {}`",
                    pkg.name, pkg.version
                ),
                "ensure the crates.io sparse index cache contains `pubtime` metadata for this crate version",
            )
            .with_file("Cargo.lock"),
        );
    };
    let age_secs = now_secs.saturating_sub(published);
    if age_secs >= min_age_secs {
        return None;
    }
    let age_days = age_secs / 86_400;
    let min_days = min_age_secs / 86_400;
    Some(
        Finding::error(
            "SR-D-AGE",
            format!(
                "catalog crate `{} {}` is only {age_days} day(s) old (minimum is {min_days} days)",
                pkg.name, pkg.version
            ),
            "pin an older release published at least min_publish_age_days ago",
        )
        .with_file("Cargo.lock"),
    )
}

fn run_cargo_deny(root: &Path, env: &ScrubbedEnv, ci: bool, findings: &mut Vec<Finding>) {
    let cargo_home = resolve_cargo_home(env);
    let has_advisory_db = cargo_home
        .as_ref()
        .is_some_and(|home| home.join("advisory-dbs").is_dir());

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root);
    if ci {
        cmd.args(["deny", "check", "--hide-inclusion-graph"]);
    } else if has_advisory_db {
        cmd.args(["deny", "--offline", "check", "--hide-inclusion-graph"]);
    } else {
        findings.push(
            Finding::warn(
                "SR-D-DENY",
                "local advisory database not cached in CARGO_HOME/advisory-dbs; checked bans, licenses, and sources offline",
                "run `cargo deny fetch advisories` or verify in CI (`--ci`) to include advisory checks",
            )
            .with_file("deny.toml"),
        );
        cmd.args([
            "deny",
            "--offline",
            "check",
            "--hide-inclusion-graph",
            "bans",
            "licenses",
            "sources",
        ]);
    }
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-D-DENY",
                    format!("failed to invoke cargo deny: {err}"),
                    "install cargo-deny: cargo install --locked cargo-deny",
                )
                .with_file("deny.toml"),
            );
            return;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let combined = format!("{stderr}\n{stdout}");
        let snippet: String = combined.trim().chars().take(600).collect();
        findings.push(
            Finding::error(
                "SR-D-DENY",
                format!("cargo deny check failed: {snippet}"),
                "resolve the cargo-deny error(s) in Cargo.toml, Cargo.lock, or deny.toml",
            )
            .with_file("deny.toml"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentsConfig, CatalogConfig, MutationConfig, PathsConfig};
    use crate::env_scrub::scrub_env_pairs;

    fn test_config() -> StrictRustConfig {
        StrictRustConfig {
            schema: 1,
            assurance: String::from("standard"),
            min_publish_age_days: 7,
            mutation: MutationConfig {
                unresolved_survivors_max: 0,
                score_soft_floor: 0.8,
            },
            paths: PathsConfig {
                builder_writable: Vec::new(),
                builder_never: Vec::new(),
                protected: Vec::new(),
            },
            catalog: CatalogConfig {
                runtime: vec![String::from("serde")],
                dev: vec![String::from("proptest")],
                proc_macro: Vec::new(),
            },
            agents: AgentsConfig {
                enabled: vec![String::from("claude")],
            },
            spec: crate::config::SpecConfig::default(),
            hardened: crate::config::HardenedConfig::default(),
            proof: crate::config::ProofConfig::default(),
        }
    }

    #[test]
    fn non_member_path_dep_and_patch_are_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir app");
        fs::create_dir_all(root.join("vendor/evil/src")).expect("mkdir evil");
        fs::write(
            root.join("vendor/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\n",
        )
        .expect("write evil manifest");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"vendor/*\"]\n\n[patch.crates-io]\nrogue = { path = \"vendor/evil\" }\n",
        )
        .expect("write root manifest");
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nevil = { path = \"../../vendor/evil\" }\n",
        )
        .expect("write member manifest");

        let cfg = test_config();
        let env = scrub_env_pairs(&[], None);
        let summary = check_dependencies(&DepsCheckRequest {
            root,
            config: &cfg,
            env: &env,
            now_secs: 1_800_000_000,
            ci: false,
        });
        assert!(summary.findings.iter().any(|finding| finding.rule == "SR-D-GIT"));
        assert!(summary.findings.iter().any(|finding| finding.rule == "SR-D-CATALOG"));
    }

    #[test]
    fn workspace_dependency_dev_catalog_leak_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir app");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\nproptest = \"1.12.0\"\n",
        )
        .expect("write root");
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nproptest = { workspace = true }\n",
        )
        .expect("write app");

        let cfg = test_config();
        let env = scrub_env_pairs(&[], None);
        let summary = check_dependencies(&DepsCheckRequest {
            root,
            config: &cfg,
            env: &env,
            now_secs: 1_800_000_000,
            ci: false,
        });
        assert!(
            summary
                .findings
                .iter()
                .any(|finding| finding.rule == "SR-D-CATALOG" && finding.message.contains("proptest"))
        );
        assert!(
            summary
                .findings
                .iter()
                .any(|finding| finding.rule == "SR-D-AGE" && finding.message.contains("Cargo.lock"))
        );
    }
}
