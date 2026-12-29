use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

pub(super) struct CatalogSets<'a> {
    pub runtime_allowed: BTreeSet<&'a str>,
    pub dev_allowed: BTreeSet<&'a str>,
    pub all_catalog: BTreeSet<&'a str>,
}

#[derive(Debug, Clone)]
struct WorkspaceDepInfo {
    crate_name: String,
    is_external: bool,
    is_path: bool,
}

struct DepCheckCtx<'a> {
    canonical_root: &'a Path,
    member_keys: &'a BTreeSet<String>,
    ws_deps: &'a BTreeMap<String, WorkspaceDepInfo>,
    findings: &'a mut Vec<Finding>,
    outside_catalog: &'a mut usize,
    has_external_deps: bool,
}

struct DepTableCtx<'a> {
    manifest_dir: &'a Path,
    rel_manifest: &'a str,
    section: &'a str,
    allowed: &'a BTreeSet<&'a str>,
}

pub(super) fn build_catalog_sets(config: &StrictRustConfig) -> CatalogSets<'_> {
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

pub(super) struct ManifestCheckInput<'a> {
    pub root: &'a Path,
    pub canonical_root: &'a Path,
    pub catalog: &'a CatalogSets<'a>,
    pub findings: &'a mut Vec<Finding>,
    pub outside_catalog: &'a mut usize,
}

pub(super) fn check_all_manifests(input: ManifestCheckInput<'_>) -> bool {
    let (manifests, member_keys) = collect_manifests_and_members(input.root, input.findings);
    let parsed_manifests = load_parsed_manifests(input.root, &manifests, input.findings);
    let ws_deps = match parsed_manifests.first() {
        Some((_, value)) => extract_workspace_deps(value),
        None => BTreeMap::new(),
    };

    let mut ctx = DepCheckCtx {
        canonical_root: input.canonical_root,
        member_keys: &member_keys,
        ws_deps: &ws_deps,
        findings: input.findings,
        outside_catalog: input.outside_catalog,
        has_external_deps: false,
    };

    for (manifest, value) in &parsed_manifests {
        let rel = normalize_rel_path(input.root, manifest)
            .unwrap_or_else(|| String::from("Cargo.toml"));
        let manifest_dir = manifest.parent().unwrap_or(input.root);
        for (section, deps, allowed) in extract_manifest_dep_tables(value, input.catalog) {
            let table_ctx = DepTableCtx {
                manifest_dir,
                rel_manifest: &rel,
                section: &section,
                allowed,
            };
            check_dep_table(&table_ctx, deps, &mut ctx);
        }
        for (section, entries, is_replace) in extract_override_tables(value) {
            let table_ctx = DepTableCtx {
                manifest_dir,
                rel_manifest: &rel,
                section: &section,
                allowed: &input.catalog.all_catalog,
            };
            check_override_entries(&table_ctx, entries, is_replace, &mut ctx);
        }
    }

    ctx.has_external_deps
}

fn collect_manifests_and_members(
    root: &Path,
    findings: &mut Vec<Finding>,
) -> (Vec<PathBuf>, BTreeSet<String>) {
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
            return (vec![root_manifest], BTreeSet::new());
        }
    };

    let mut manifests = vec![root_manifest.clone()];
    let mut member_keys = BTreeSet::new();
    for member in members {
        let canon = match fs::canonicalize(&member) {
            Ok(path) => path,
            Err(_) => member.clone(),
        };
        member_keys.insert(canonical_path_key(&canon));
        let member_manifest = member.join("Cargo.toml");
        if member_manifest != root_manifest {
            manifests.push(member_manifest);
        }
    }
    (manifests, member_keys)
}

fn load_parsed_manifests(
    root: &Path,
    manifests: &[PathBuf],
    findings: &mut Vec<Finding>,
) -> Vec<(PathBuf, toml::Value)> {
    let mut parsed = Vec::new();
    for manifest in manifests {
        let rel = normalize_rel_path(root, manifest).unwrap_or_else(|| String::from("Cargo.toml"));
        let content = match fs::read_to_string(manifest) {
            Ok(text) => text,
            Err(err) => {
                findings.push(
                    Finding::error(
                        "SR-D-CATALOG",
                        format!("could not read manifest `{rel}`: {err}"),
                        "ensure every workspace Cargo.toml is readable",
                    )
                    .with_file(rel),
                );
                continue;
            }
        };
        match toml::from_str::<toml::Value>(&content) {
            Ok(value) => parsed.push((manifest.clone(), value)),
            Err(err) => {
                findings.push(
                    Finding::error(
                        "SR-D-CATALOG",
                        format!("could not parse manifest `{rel}`: {err}"),
                        "fix TOML syntax in the workspace manifest",
                    )
                    .with_file(rel),
                );
            }
        }
    }
    parsed
}

fn extract_workspace_deps(root_toml: &toml::Value) -> BTreeMap<String, WorkspaceDepInfo> {
    let mut out = BTreeMap::new();
    let Some(ws_deps) = root_toml
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return out;
    };
    for (dep_key, spec) in ws_deps {
        let dep_info = match spec.as_table() {
            Some(table) => {
                let crate_name = table
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(dep_key.as_str())
                    .to_owned();
                let is_path = table.contains_key("path");
                WorkspaceDepInfo {
                    crate_name,
                    is_external: !is_path,
                    is_path,
                }
            }
            None => WorkspaceDepInfo {
                crate_name: dep_key.clone(),
                is_external: true,
                is_path: false,
            },
        };
        out.insert(dep_key.clone(), dep_info);
    }
    out
}

type DepTableEntry<'a> = (String, &'a toml::map::Map<String, toml::Value>, &'a BTreeSet<&'a str>);

fn extract_manifest_dep_tables<'a>(
    value: &'a toml::Value,
    catalog: &'a CatalogSets<'a>,
) -> Vec<DepTableEntry<'a>> {
    let mut tables = Vec::new();
    if let Some(ws_deps) = value
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        tables.push((String::from("workspace.dependencies"), ws_deps, &catalog.all_catalog));
    }

    let sections = [
        ("dependencies", &catalog.runtime_allowed),
        ("build-dependencies", &catalog.runtime_allowed),
        ("build_dependencies", &catalog.runtime_allowed),
        ("dev-dependencies", &catalog.dev_allowed),
        ("dev_dependencies", &catalog.dev_allowed),
    ];
    for (section, allowed) in sections {
        if let Some(deps) = value.get(section).and_then(toml::Value::as_table) {
            tables.push((String::from(section), deps, allowed));
        }
    }

    let Some(targets) = value.get("target").and_then(toml::Value::as_table) else {
        return tables;
    };
    for (triple, cfg) in targets {
        let target_tables = sections.into_iter().filter_map(|(section, allowed)| {
            let deps = cfg.get(section).and_then(toml::Value::as_table)?;
            Some((format!("target.{triple}.{section}"), deps, allowed))
        });
        tables.extend(target_tables);
    }
    tables
}

fn extract_override_tables(
    value: &toml::Value,
) -> Vec<(String, &toml::map::Map<String, toml::Value>, bool)> {
    let mut out = Vec::new();
    if let Some(patch_table) = value.get("patch").and_then(toml::Value::as_table) {
        let entries = patch_table
            .iter()
            .filter_map(|(name, val)| Some((format!("patch.{name}"), val.as_table()?, false)));
        out.extend(entries);
    }
    if let Some(replace_table) = value.get("replace").and_then(toml::Value::as_table) {
        out.push((String::from("replace"), replace_table, true));
    }
    out
}

fn check_dep_table(
    table_ctx: &DepTableCtx<'_>,
    deps: &toml::map::Map<String, toml::Value>,
    ctx: &mut DepCheckCtx<'_>,
) {
    for (dep_key, spec) in deps {
        let Some(table) = spec.as_table() else {
            ctx.has_external_deps = true;
            check_catalog_membership(table_ctx, dep_key, ctx);
            continue;
        };
        if table.contains_key("registry") {
            ctx.has_external_deps = true;
            ctx.findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    format!("alternative registry dependency `{dep_key}` in [{}] is forbidden", table_ctx.section),
                    "remove `registry = ...` and use vetted crates.io releases from [catalog]",
                )
                .with_file(table_ctx.rel_manifest),
            );
            continue;
        }
        if table.contains_key("git") {
            ctx.has_external_deps = true;
            ctx.findings.push(
                Finding::error(
                    "SR-D-GIT",
                    format!("git dependency `{dep_key}` in [{}] is forbidden", table_ctx.section),
                    "replace git dependencies with vetted crates.io releases from [catalog]",
                )
                .with_file(table_ctx.rel_manifest),
            );
            continue;
        }
        if let Some(path_str) = table.get("path").and_then(toml::Value::as_str) {
            check_member_path_dep(table_ctx, dep_key, path_str, ctx);
            continue;
        }
        if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            check_workspace_inherited_dep(table_ctx, dep_key, ctx);
            continue;
        }
        ctx.has_external_deps = true;
        let crate_name = table
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key.as_str());
        check_catalog_membership(table_ctx, crate_name, ctx);
    }
}

fn check_workspace_inherited_dep(
    table_ctx: &DepTableCtx<'_>,
    dep_key: &str,
    ctx: &mut DepCheckCtx<'_>,
) {
    let Some(ws_info) = ctx.ws_deps.get(dep_key) else {
        *ctx.outside_catalog = ctx.outside_catalog.saturating_add(1);
        ctx.findings.push(
            Finding::error(
                "SR-D-CATALOG",
                format!(
                    "workspace dependency `{dep_key}` in [{}] is not defined in [workspace.dependencies]",
                    table_ctx.section
                ),
                "define the crate in [workspace.dependencies] and ensure it is in [catalog]",
            )
            .with_file(table_ctx.rel_manifest),
        );
        return;
    };
    if ws_info.is_external {
        ctx.has_external_deps = true;
    }
    if !ws_info.is_path {
        check_catalog_membership(table_ctx, &ws_info.crate_name, ctx);
    }
}

fn check_override_entries(
    table_ctx: &DepTableCtx<'_>,
    entries: &toml::map::Map<String, toml::Value>,
    parse_replace_key: bool,
    ctx: &mut DepCheckCtx<'_>,
) {
    for (entry_key, spec) in entries {
        let base_name = if parse_replace_key {
            extract_replace_crate_name(entry_key)
        } else {
            entry_key.as_str()
        };
        let Some(table) = spec.as_table() else {
            ctx.has_external_deps = true;
            check_catalog_membership(table_ctx, base_name, ctx);
            continue;
        };
        if table.contains_key("registry") {
            ctx.has_external_deps = true;
            ctx.findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    format!("alternative registry override `{entry_key}` in [{}] is forbidden", table_ctx.section),
                    "remove `registry = ...` overrides and use vetted crates.io releases",
                )
                .with_file(table_ctx.rel_manifest),
            );
            continue;
        }
        if table.contains_key("git") {
            ctx.has_external_deps = true;
            ctx.findings.push(
                Finding::error(
                    "SR-D-GIT",
                    format!("git override `{entry_key}` in [{}] is forbidden", table_ctx.section),
                    "remove [patch]/[replace] git overrides and use vetted crates.io releases",
                )
                .with_file(table_ctx.rel_manifest),
            );
            continue;
        }
        if let Some(path_str) = table.get("path").and_then(toml::Value::as_str) {
            check_member_path_dep(table_ctx, entry_key, path_str, ctx);
        } else {
            ctx.has_external_deps = true;
        }
        let crate_name = table
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(base_name);
        check_catalog_membership(table_ctx, crate_name, ctx);
    }
}

fn extract_replace_crate_name(raw_key: &str) -> &str {
    let after_hash = raw_key
        .rsplit_once('#')
        .map_or(raw_key, |(_, right)| right);
    after_hash
        .split_once(':')
        .map_or(after_hash, |(name, _)| name)
        .trim()
}

fn check_member_path_dep(
    table_ctx: &DepTableCtx<'_>,
    dep_key: &str,
    path_str: &str,
    ctx: &mut DepCheckCtx<'_>,
) {
    let candidate = table_ctx.manifest_dir.join(path_str);
    let Ok(canon_target) = fs::canonicalize(&candidate) else {
        ctx.findings.push(
            Finding::error(
                "SR-D-GIT",
                format!(
                    "path dependency `{dep_key}` (`{path_str}`) in [{}] could not be resolved",
                    table_ctx.section
                ),
                "point path dependencies only to existing workspace members or use a vetted crates.io release",
            )
            .with_file(table_ctx.rel_manifest),
        );
        return;
    };
    let root_cmp = canonical_path_key(ctx.canonical_root);
    let cand_cmp = canonical_path_key(&canon_target);
    let root_trim = root_cmp.trim_end_matches('/');
    let inside = cand_cmp == root_trim || cand_cmp.starts_with(&format!("{root_trim}/"));
    if !inside {
        ctx.findings.push(
            Finding::error(
                "SR-D-GIT",
                format!(
                    "path dependency `{dep_key}` (`{path_str}`) in [{}] escapes the workspace",
                    table_ctx.section
                ),
                "move the crate into workspace members or use a vetted crates.io release",
            )
            .with_file(table_ctx.rel_manifest),
        );
        return;
    }
    if !ctx.member_keys.contains(&cand_cmp) {
        ctx.findings.push(
            Finding::error(
                "SR-D-GIT",
                format!(
                    "path dependency `{dep_key}` (`{path_str}`) in [{}] is not a workspace member",
                    table_ctx.section
                ),
                "add the crate to [workspace].members so policy and scanner inspect it, or use a vetted crates.io release",
            )
            .with_file(table_ctx.rel_manifest),
        );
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

fn canonical_path_key(path: &Path) -> String {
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
}
