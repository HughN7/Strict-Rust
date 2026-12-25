use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::output::Finding;

use super::pure_core_manifest::{
    ManifestScanCtx, PureCoreMember, collect_non_dev_dep_tables, is_test_rs_path,
};
use super::shared::insert_canon;
use walkdir::WalkDir;

pub(super) const FORBIDDEN_CRATES: &[&str] = &[
    "cap-std",
    "cap-fs-ext",
    "cap-net-ext",
    "tokio",
    "async-std",
    "reqwest",
    "ureq",
    "std-shims",
    "libc",
    "rustix",
    "nix",
    "walkdir",
    "tempfile",
    "fs-err",
    "hyper",
    "smol",
    "mio",
    "socket2",
    "windows-sys",
    "winapi",
];

pub(super) fn check_root_patch_overrides(root: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join("Cargo.toml")) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    if parsed.get("patch").is_some() {
        findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                "root Cargo.toml contains `[patch]` overrides, which can redirect pure-core dependencies",
                "remove `[patch]` overrides in critical assurance workspaces",
            )
            .with_file("Cargo.toml"),
        );
    }
    if parsed.get("replace").is_some() {
        findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                "root Cargo.toml contains `[replace]` overrides, which can redirect pure-core dependencies",
                "remove `[replace]` overrides in critical assurance workspaces",
            )
            .with_file("Cargo.toml"),
        );
    }
}

pub(super) fn enqueue_member_src_files(
    member: &PureCoreMember,
    visited: &mut BTreeSet<PathBuf>,
    queue: &mut VecDeque<PathBuf>,
) {
    let src_dir = member.dir.join("src");
    if !src_dir.is_dir() {
        return;
    }
    let walker = WalkDir::new(&src_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
        .flatten();

    for entry in walker {
        let path = entry.path();
        if !entry.file_type().is_symlink()
            && entry.file_type().is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && !is_test_rs_path(&member.dir, path)
            && insert_canon(visited, path)
        {
            queue.push_back(path.to_path_buf());
        }
    }
}

pub(super) fn enqueue_manifest_targets(
    member: &PureCoreMember,
    visited: &mut BTreeSet<PathBuf>,
    queue: &mut VecDeque<PathBuf>,
) {
    let mut paths = Vec::new();
    if let Some(lib_path) = member
        .manifest
        .get("lib")
        .and_then(|tbl| tbl.get("path"))
        .and_then(toml::Value::as_str)
    {
        paths.push(member.dir.join(lib_path));
    }
    if let Some(bins) = member.manifest.get("bin").and_then(toml::Value::as_array) {
        paths.extend(
            bins.iter()
                .filter_map(|bin| bin.get("path").and_then(toml::Value::as_str))
                .map(|rel| member.dir.join(rel)),
        );
    }
    for candidate in paths {
        if fs::symlink_metadata(&candidate)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
            && insert_canon(visited, &candidate)
        {
            queue.push_back(candidate);
        }
    }
}

pub(super) fn enqueue_member_build_scripts(
    member: &PureCoreMember,
    visited: &mut BTreeSet<PathBuf>,
    queue: &mut VecDeque<PathBuf>,
) {
    let build_val = member.manifest.get("package").and_then(|pkg| pkg.get("build"));
    let candidate = match build_val {
        Some(toml::Value::Boolean(false)) => return,
        Some(toml::Value::String(rel)) => member.dir.join(rel),
        _ => member.dir.join("build.rs"),
    };
    if fs::symlink_metadata(&candidate)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        && insert_canon(visited, &candidate)
    {
        queue.push_back(candidate);
    }
}

pub(super) fn check_transitive_non_dev_deps(ctx: &mut ManifestScanCtx<'_>) {
    let lock_graph = parse_cargo_lock_graph(ctx.root);
    if lock_graph.is_empty() {
        return;
    }
    let seeds = collect_member_non_dev_seed_names(ctx);
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        if visited.insert(seed.clone()) {
            queue.push_back(seed);
        }
    }

    while let Some(pkg_name) = queue.pop_front() {
        let Some(nodes) = lock_graph.get(&pkg_name) else {
            continue;
        };
        for node in nodes {
            check_transitive_node(ctx, node);
            enqueue_node_deps(node, &mut visited, &mut queue);
        }
    }
}

struct LockPkgNode {
    name: String,
    is_workspace: bool,
    deps: Vec<String>,
}

fn parse_cargo_lock_graph(root: &Path) -> BTreeMap<String, Vec<LockPkgNode>> {
    let mut graph: BTreeMap<String, Vec<LockPkgNode>> = BTreeMap::new();
    let Ok(content) = fs::read_to_string(root.join("Cargo.lock")) else {
        return graph;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return graph;
    };
    let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) else {
        return graph;
    };
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let is_workspace = pkg.get("source").is_none();
        let deps = pkg
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .filter_map(toml::Value::as_str)
                    .filter_map(|raw| raw.split_whitespace().next())
                    .map(str::to_owned)
                    .collect()
            });
        graph.entry(name.to_owned()).or_default().push(LockPkgNode {
            name: name.to_owned(),
            is_workspace,
            deps,
        });
    }
    graph
}

fn collect_member_non_dev_seed_names(ctx: &ManifestScanCtx<'_>) -> Vec<String> {
    let mut seeds = Vec::new();
    for (_, table) in collect_non_dev_dep_tables(&ctx.member.manifest) {
        for (dep_key, spec) in table {
            let resolved = resolve_seed_pkg_name(ctx, dep_key, spec);
            seeds.push(resolved);
        }
    }
    seeds
}

fn resolve_seed_pkg_name(
    ctx: &ManifestScanCtx<'_>,
    dep_key: &str,
    spec: &toml::Value,
) -> String {
    let Some(table) = spec.as_table() else {
        return dep_key.to_owned();
    };
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(true)
        && let Some(ws_spec) = ctx.ws_deps.get(dep_key)
    {
        return ws_spec.package_name.clone();
    }
    table
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key)
        .to_owned()
}

fn check_transitive_node(ctx: &mut ManifestScanCtx<'_>, node: &LockPkgNode) {
    let norm = node.name.replace('_', "-");
    if FORBIDDEN_CRATES.contains(&node.name.as_str()) || FORBIDDEN_CRATES.contains(&norm.as_str()) {
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!(
                    "pure-core crate `{}` transitively depends on forbidden I/O/system crate `{}`",
                    ctx.member.pkg_name, node.name
                ),
                "remove the dependency chain introducing I/O/system crates into pure-core",
            )
            .with_file(ctx.member.rel_manifest.clone()),
        );
    }
    if node.is_workspace && !ctx.core_set.contains(node.name.as_str()) {
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!(
                    "pure-core crate `{}` transitively depends on non-core workspace crate `{}`",
                    ctx.member.pkg_name, node.name
                ),
                "keep transitive workspace dependencies of pure-core inside `[proof].core_crates`",
            )
            .with_file(ctx.member.rel_manifest.clone()),
        );
    }
}

fn enqueue_node_deps(
    node: &LockPkgNode,
    visited: &mut BTreeSet<String>,
    queue: &mut VecDeque<String>,
) {
    for dep in &node.deps {
        if visited.insert(dep.clone()) {
            queue.push_back(dep.clone());
        }
    }
}
