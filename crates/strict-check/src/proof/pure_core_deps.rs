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
    "windows",
    "windows-link",
    "async-io",
    "async-fs",
    "async-net",
    "async-process",
    "blocking",
    "polling",
    "io-uring",
    "memmap2",
    "libloading",
    "dlopen2",
    "getrandom",
    "curl",
    "syscalls",
    "fs2",
    "fs4",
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
    for section in ["example", "bench"] {
        if let Some(items) = member.manifest.get(section).and_then(toml::Value::as_array) {
            paths.extend(
                items
                    .iter()
                    .filter_map(|item| item.get("path").and_then(toml::Value::as_str))
                    .map(|rel| member.dir.join(rel)),
            );
        }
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
    let seeds = collect_member_non_dev_seed_names(ctx);
    if seeds.is_empty() {
        return;
    }
    let Some(lock_graph) = parse_cargo_lock_graph(ctx) else {
        return;
    };
    let norm_core: BTreeSet<String> = ctx
        .core_set
        .iter()
        .map(|name| name.replace('_', "-"))
        .collect();
    let ws_non_dev = load_workspace_member_non_dev_deps(ctx);
    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: VecDeque<(String, Option<String>)> = VecDeque::new();
    for seed in seeds {
        queue.push_back((seed, None));
    }

    while let Some((pkg_norm, opt_ver)) = queue.pop_front() {
        let Some(nodes) = lock_graph.get(&pkg_norm) else {
            emit_missing_lock_dep(ctx, &pkg_norm, None);
            continue;
        };
        if let Some(ver) = opt_ver.as_deref()
            && !nodes.iter().any(|node| node.version == ver)
        {
            emit_missing_lock_dep(ctx, &pkg_norm, Some(ver));
            continue;
        }
        let mut req = BfsStepCtx {
            ctx,
            norm_core: &norm_core,
            ws_non_dev: &ws_non_dev,
            visited: &mut visited,
            queue: &mut queue,
        };
        for node in nodes {
            step_bfs_node(&mut req, node, opt_ver.as_deref());
        }
    }
}

fn emit_missing_lock_dep(ctx: &mut ManifestScanCtx<'_>, pkg_norm: &str, ver: Option<&str>) {
    let label = match ver {
        Some(ver_str) => format!("{pkg_norm} {ver_str}"),
        None => pkg_norm.to_owned(),
    };
    ctx.findings.push(
        Finding::error(
            "SR-C-PURE-CORE",
            format!(
                "pure-core crate `{}` dependency `{label}` is missing from Cargo.lock",
                ctx.member.pkg_name
            ),
            "regenerate Cargo.lock so every transitive dependency can be verified",
        )
        .with_file("Cargo.lock"),
    );
}

struct BfsStepCtx<'a, 'b> {
    ctx: &'a mut ManifestScanCtx<'b>,
    norm_core: &'a BTreeSet<String>,
    ws_non_dev: &'a BTreeMap<String, Vec<String>>,
    visited: &'a mut BTreeSet<(String, String)>,
    queue: &'a mut VecDeque<(String, Option<String>)>,
}

fn step_bfs_node(req: &mut BfsStepCtx<'_, '_>, node: &LockPkgNode, opt_ver: Option<&str>) {
    if opt_ver.is_some_and(|ver| ver != node.version) {
        return;
    }
    if !req.visited.insert((node.norm_name.clone(), node.version.clone())) {
        return;
    }
    check_transitive_node(req.ctx, node, req.norm_core);
    enqueue_node_deps(node, req.ws_non_dev, req.queue);
}

struct LockPkgNode {
    name: String,
    norm_name: String,
    version: String,
    is_workspace: bool,
    deps: Vec<(String, Option<String>)>,
}

fn parse_cargo_lock_graph(
    ctx: &mut ManifestScanCtx<'_>,
) -> Option<BTreeMap<String, Vec<LockPkgNode>>> {
    let content = match fs::read_to_string(ctx.root.join("Cargo.lock")) {
        Ok(text) => text,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!(
                        "pure-core crate `{}` declares non-dev dependencies but Cargo.lock could not be read: {err}",
                        ctx.member.pkg_name
                    ),
                    "generate and commit a valid Cargo.lock so transitive pure-core deps can be verified",
                )
                .with_file("Cargo.lock"),
            );
            return None;
        }
    };
    let parsed = match toml::from_str::<toml::Value>(&content) {
        Ok(val) => val,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!("Cargo.lock could not be parsed for pure-core transitive check: {err}"),
                    "fix Cargo.lock syntax before running pure-core checks",
                )
                .with_file("Cargo.lock"),
            );
            return None;
        }
    };
    let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) else {
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!(
                    "Cargo.lock has no `[[package]]` entries for pure-core crate `{}` transitive check",
                    ctx.member.pkg_name
                ),
                "regenerate Cargo.lock with valid `[[package]]` entries before running pure-core checks",
            )
            .with_file("Cargo.lock"),
        );
        return None;
    };
    Some(build_lock_graph_from_packages(packages))
}

fn build_lock_graph_from_packages(packages: &[toml::Value]) -> BTreeMap<String, Vec<LockPkgNode>> {
    let mut graph: BTreeMap<String, Vec<LockPkgNode>> = BTreeMap::new();
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let norm_name = name.replace('_', "-");
        let version = pkg
            .get("version")
            .and_then(toml::Value::as_str)
            .map_or_else(String::new, str::to_owned);
        let is_workspace = pkg.get("source").is_none();
        let deps = pkg
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map_or_else(Vec::new, |arr| parse_lock_dep_entries(arr));
        graph.entry(norm_name.clone()).or_default().push(LockPkgNode {
            name: name.to_owned(),
            norm_name,
            version,
            is_workspace,
            deps,
        });
    }
    graph
}

fn parse_lock_dep_entries(arr: &[toml::Value]) -> Vec<(String, Option<String>)> {
    arr.iter()
        .filter_map(toml::Value::as_str)
        .filter_map(|raw| {
            let mut parts = raw.split_whitespace();
            let dep_name = parts.next()?.replace('_', "-");
            let dep_ver = parts.next().map(str::to_owned);
            Some((dep_name, dep_ver))
        })
        .collect()
}

fn load_workspace_member_non_dev_deps(
    ctx: &ManifestScanCtx<'_>,
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(dirs) = crate::config::discover_workspace_members(ctx.root) else {
        return map;
    };
    for dir in dirs {
        if let Some((norm_name, deps)) = load_single_member_non_dev_deps(ctx, &dir) {
            map.insert(norm_name, deps);
        }
    }
    map
}

fn load_single_member_non_dev_deps(
    ctx: &ManifestScanCtx<'_>,
    dir: &Path,
) -> Option<(String, Vec<String>)> {
    let text = fs::read_to_string(dir.join("Cargo.toml")).ok()?;
    let val = toml::from_str::<toml::Value>(&text).ok()?;
    let name = val
        .get("package")
        .and_then(|pkg| pkg.get("name"))
        .and_then(toml::Value::as_str)?;
    let mut deps = Vec::new();
    for (_, table) in collect_non_dev_dep_tables(&val) {
        deps.extend(
            table
                .iter()
                .map(|(dep_key, spec)| resolve_seed_pkg_name(ctx, dep_key, spec)),
        );
    }
    Some((name.replace('_', "-"), deps))
}

fn collect_member_non_dev_seed_names(ctx: &ManifestScanCtx<'_>) -> Vec<String> {
    let mut seeds = Vec::new();
    for (_, table) in collect_non_dev_dep_tables(&ctx.member.manifest) {
        for (dep_key, spec) in table {
            seeds.push(resolve_seed_pkg_name(ctx, dep_key, spec));
        }
    }
    seeds
}

fn resolve_seed_pkg_name(
    ctx: &ManifestScanCtx<'_>,
    dep_key: &str,
    spec: &toml::Value,
) -> String {
    let raw = match spec.as_table() {
        Some(table) => {
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true)
                && let Some(ws_spec) = ctx.ws_deps.get(dep_key)
            {
                ws_spec.package_name.as_str()
            } else {
                table
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(dep_key)
            }
        }
        None => dep_key,
    };
    raw.replace('_', "-")
}

fn check_transitive_node(
    ctx: &mut ManifestScanCtx<'_>,
    node: &LockPkgNode,
    norm_core: &BTreeSet<String>,
) {
    if FORBIDDEN_CRATES.contains(&node.name.as_str())
        || FORBIDDEN_CRATES.contains(&node.norm_name.as_str())
    {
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
    if node.is_workspace && !norm_core.contains(&node.norm_name) {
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
    ws_non_dev: &BTreeMap<String, Vec<String>>,
    queue: &mut VecDeque<(String, Option<String>)>,
) {
    let Some(allowed_deps) = node
        .is_workspace
        .then(|| ws_non_dev.get(&node.norm_name))
        .flatten()
    else {
        queue.extend(node.deps.iter().cloned());
        return;
    };
    let allowed_set: BTreeSet<&str> = allowed_deps.iter().map(String::as_str).collect();
    queue.extend(
        node.deps
            .iter()
            .filter(|(dep, _)| allowed_set.contains(dep.as_str()))
            .cloned(),
    );
}
