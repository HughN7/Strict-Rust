use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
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

struct CatalogSets<'a> {
    runtime_allowed: BTreeSet<&'a str>,
    dev_allowed: BTreeSet<&'a str>,
    all_catalog: BTreeSet<&'a str>,
}

struct DepCheckCtx<'a> {
    canonical_root: &'a Path,
    findings: &'a mut Vec<Finding>,
    outside_catalog: &'a mut usize,
}

struct DepTableCtx<'a> {
    manifest_dir: &'a Path,
    rel_manifest: &'a str,
    section: &'a str,
    allowed: &'a BTreeSet<&'a str>,
}

#[must_use]
pub fn check_dependencies(req: &DepsCheckRequest<'_>) -> DepsSummary {
    let mut findings = Vec::new();
    let mut outside_catalog: usize = 0;
    let mut too_new: usize = 0;

    let catalog = build_catalog_sets(req.config);

    let canonical_root = match fs::canonicalize(req.root) {
        Ok(path) => path,
        Err(_) => req.root.to_path_buf(),
    };
    let manifests = collect_manifests(req.root, &mut findings);

    let mut ctx = DepCheckCtx {
        canonical_root: &canonical_root,
        findings: &mut findings,
        outside_catalog: &mut outside_catalog,
    };
    for manifest in &manifests {
        let rel =
            normalize_rel_path(req.root, manifest).unwrap_or_else(|| String::from("Cargo.toml"));
        let manifest_dir = manifest.parent().unwrap_or(req.root);
        let tables = extract_manifest_dep_tables(manifest, &catalog);
        for (section, deps, allowed) in &tables {
            let table_ctx = DepTableCtx {
                manifest_dir,
                rel_manifest: &rel,
                section,
                allowed,
            };
            check_dep_table(&table_ctx, deps, &mut ctx);
        }
    }

    let has_external_deps =
        check_cargo_lock_packages(req, &catalog.all_catalog, &mut findings, &mut too_new);

    let deny_toml = req.root.join("deny.toml");
    if deny_toml.is_file() {
        run_cargo_deny(req.root, req.env, req.ci, &mut findings);
    } else if has_external_deps {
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

fn build_catalog_sets(config: &StrictRustConfig) -> CatalogSets<'_> {
    let runtime_allowed: BTreeSet<&str> = config
        .catalog
        .runtime
        .iter()
        .chain(config.catalog.proc_macro.iter())
        .map(String::as_str)
        .collect();
    let dev_allowed: BTreeSet<&str> = runtime_allowed
        .iter()
        .copied()
        .chain(config.catalog.dev.iter().map(String::as_str))
        .collect();
    CatalogSets {
        runtime_allowed,
        all_catalog: dev_allowed.clone(),
        dev_allowed,
    }
}

fn collect_manifests(root: &Path, findings: &mut Vec<Finding>) -> Vec<PathBuf> {
    let root_manifest = root.join("Cargo.toml");
    let members = match discover_workspace_members(root) {
        Ok(list) => list,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    format!("could not enumerate workspace members: {err}"),
                    "fix root Cargo.toml so dependencies can be verified",
                )
                .with_file("Cargo.toml"),
            );
            return vec![root_manifest];
        }
    };

    let mut manifests = vec![root_manifest.clone()];
    for member in members {
        let member_manifest = member.join("Cargo.toml");
        if member_manifest != root_manifest {
            manifests.push(member_manifest);
        }
    }
    manifests
}

type DepTableEntry<'a> = (String, toml::map::Map<String, toml::Value>, &'a BTreeSet<&'a str>);

fn extract_manifest_dep_tables<'a>(
    manifest: &Path,
    catalog: &'a CatalogSets<'a>,
) -> Vec<DepTableEntry<'a>> {
    let Ok(content) = fs::read_to_string(manifest) else {
        return Vec::new();
    };
    let Ok(value) = toml::from_str::<toml::Value>(&content) else {
        return Vec::new();
    };

    let mut tables = Vec::new();
    if let Some(ws_deps) = value
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        tables.push((
            String::from("workspace.dependencies"),
            ws_deps.clone(),
            &catalog.all_catalog,
        ));
    }

    let sections = [
        ("dependencies", &catalog.runtime_allowed),
        ("build-dependencies", &catalog.runtime_allowed),
        ("dev-dependencies", &catalog.dev_allowed),
    ];
    for (section, allowed) in sections {
        if let Some(deps) = value.get(section).and_then(toml::Value::as_table) {
            tables.push((String::from(section), deps.clone(), allowed));
        }
    }

    let Some(targets) = value.get("target").and_then(toml::Value::as_table) else {
        return tables;
    };
    for (triple, cfg) in targets {
        for (section, allowed) in sections {
            let Some(deps) = cfg.get(section).and_then(toml::Value::as_table) else {
                continue;
            };
            tables.push((format!("target.{triple}.{section}"), deps.clone(), allowed));
        }
    }
    tables
}

fn check_dep_table(
    table_ctx: &DepTableCtx<'_>,
    deps: &toml::map::Map<String, toml::Value>,
    ctx: &mut DepCheckCtx<'_>,
) {
    for (dep_key, spec) in deps {
        let Some(table) = spec.as_table() else {
            check_catalog_membership(table_ctx, dep_key, ctx);
            continue;
        };
        if table.contains_key("git") {
            ctx.findings.push(
                Finding::error(
                    "SR-D-GIT",
                    format!(
                        "git dependency `{dep_key}` in [{}] is forbidden",
                        table_ctx.section
                    ),
                    "replace git dependencies with vetted crates.io releases from [catalog]",
                )
                .with_file(table_ctx.rel_manifest),
            );
            continue;
        }
        let Some(path_str) = table.get("path").and_then(toml::Value::as_str) else {
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                continue;
            }
            let crate_name = table
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(dep_key.as_str());
            check_catalog_membership(table_ctx, crate_name, ctx);
            continue;
        };
        let candidate = table_ctx.manifest_dir.join(path_str);
        let canon_target = match fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(_) => candidate,
        };
        if !path_inside_root(ctx.canonical_root, &canon_target) {
            ctx.findings.push(
                Finding::error(
                    "SR-D-GIT",
                    format!(
                        "path dependency `{dep_key}` (`{path_str}`) in [{}] escapes the workspace",
                        table_ctx.section
                    ),
                    "move the crate inside the workspace or use a vetted crates.io release",
                )
                .with_file(table_ctx.rel_manifest),
            );
        }
    }
}

fn check_catalog_membership(
    table_ctx: &DepTableCtx<'_>,
    crate_name: &str,
    ctx: &mut DepCheckCtx<'_>,
) {
    if table_ctx.allowed.contains(crate_name) {
        return;
    }
    *ctx.outside_catalog = ctx.outside_catalog.saturating_add(1);
    ctx.findings.push(
        Finding::error(
            "SR-D-CATALOG",
            format!(
                "direct dependency `{crate_name}` in [{}] is not in [catalog]",
                table_ctx.section
            ),
            "remove the dependency or ask the human to vet and add it to strict-rust.toml [catalog]",
        )
        .with_file(table_ctx.rel_manifest),
    );
}

fn path_inside_root(canonical_root: &Path, candidate: &Path) -> bool {
    let strip = |path: &Path| {
        let raw = path.to_string_lossy();
        let trimmed = if cfg!(windows) {
            raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
        } else {
            &raw
        };
        let normalized = trimmed.replace('\\', "/");
        if cfg!(windows) {
            normalized.to_ascii_lowercase()
        } else {
            normalized
        }
    };
    let root_cmp = strip(canonical_root);
    let cand_cmp = strip(candidate);
    let root_trim = root_cmp.trim_end_matches('/');
    cand_cmp == root_trim || cand_cmp.starts_with(&format!("{root_trim}/"))
}

fn check_cargo_lock_packages(
    req: &DepsCheckRequest<'_>,
    all_catalog: &BTreeSet<&str>,
    findings: &mut Vec<Finding>,
    too_new: &mut usize,
) -> bool {
    let lock_path = req.root.join("Cargo.lock");
    let Ok(lock_content) = fs::read_to_string(&lock_path) else {
        return false;
    };
    let cargo_lock: CargoLock = match toml::from_str(&lock_content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(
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

    let min_age_secs = req.config.min_publish_age_days.saturating_mul(86_400);
    let cargo_home = resolve_cargo_home(req.env);
    let mut has_external_deps = false;

    for pkg in cargo_lock.package {
        let Some(ref source) = pkg.source else {
            continue;
        };
        has_external_deps = true;
        if source.starts_with("git+") {
            findings.push(
                Finding::error(
                    "SR-D-GIT",
                    format!(
                        "git dependency `{} {}` is forbidden ({source})",
                        pkg.name, pkg.version
                    ),
                    "replace git dependencies with vetted crates.io releases from [catalog]",
                )
                .with_file("Cargo.lock"),
            );
            continue;
        }
        if source != CRATES_IO_SOURCE || !all_catalog.contains(pkg.name.as_str()) {
            continue;
        }
        let pubtime = lookup_pubtime_secs(&cargo_home, &pkg.name, &pkg.version);
        if let Some(finding) =
            check_pkg_publish_age(&pkg, pubtime, req.now_secs, min_age_secs)
        {
            *too_new = too_new.saturating_add(1);
            findings.push(finding);
        }
    }

    has_external_deps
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
