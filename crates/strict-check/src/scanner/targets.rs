use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::output::Finding;

pub(super) struct TargetCollectCtx<'a> {
    pub root: &'a Path,
    pub canonical_root: &'a Path,
    pub findings: &'a mut Vec<Finding>,
    pub out: &'a mut BTreeSet<(PathBuf, PathBuf)>,
}

struct MemberTargetCtx<'a> {
    member: &'a Path,
    canon_member: &'a Path,
    rel_manifest: &'a str,
}

pub(super) fn collect_manifest_target_paths(ctx: &mut TargetCollectCtx<'_>, member: &Path) {
    let manifest_path = member.join("Cargo.toml");
    let Ok(content) = fs::read_to_string(&manifest_path) else {
        return;
    };
    let Ok(value) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let canon_member = match fs::canonicalize(member) {
        Ok(path) => path,
        Err(_) => member.to_path_buf(),
    };

    let rel_manifest = super::display_rel_path(ctx.root, ctx.canonical_root, &manifest_path);
    let target_ctx = MemberTargetCtx {
        member,
        canon_member: &canon_member,
        rel_manifest: &rel_manifest,
    };
    for raw_path in extract_target_paths(&value) {
        validate_and_enqueue_target(ctx, &target_ctx, &raw_path);
    }
}

fn extract_target_paths(value: &toml::Value) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(build_val) = value
        .get("package")
        .and_then(|pkg| pkg.get("build"))
        .and_then(toml::Value::as_str)
    {
        paths.push(build_val.to_owned());
    }
    if let Some(lib_path) = value
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        paths.push(lib_path.to_owned());
    }
    for section in ["bin", "test", "bench", "example"] {
        let Some(entries) = value.get(section).and_then(toml::Value::as_array) else {
            continue;
        };
        paths.extend(
            entries
                .iter()
                .filter_map(|entry| entry.get("path").and_then(toml::Value::as_str))
                .map(str::to_owned),
        );
    }
    paths
}

fn validate_and_enqueue_target(
    ctx: &mut TargetCollectCtx<'_>,
    target_ctx: &MemberTargetCtx<'_>,
    raw_path: &str,
) {
    let candidate = target_ctx.member.join(raw_path);
    if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink()) {
        ctx.findings.push(
            Finding::error(
                "SR-S-PARSE",
                format!("Cargo.toml target path `{raw_path}` is a symlink, which is forbidden"),
                "replace symlinked target paths with regular files inside the member crate",
            )
            .with_file(target_ctx.rel_manifest),
        );
        return;
    }
    let Ok(canon) = fs::canonicalize(&candidate) else {
        ctx.findings.push(
            Finding::error(
                "SR-S-PARSE",
                format!("Cargo.toml target path `{raw_path}` could not be resolved"),
                "ensure configured target paths exist inside the workspace member",
            )
            .with_file(target_ctx.rel_manifest),
        );
        return;
    };
    if !super::path_inside_root(target_ctx.canon_member, &canon) {
        ctx.findings.push(
            Finding::error(
                "SR-S-PARSE",
                format!("Cargo.toml target path `{raw_path}` escapes workspace member directory"),
                "keep all crate target paths inside the owning member directory",
            )
            .with_file(target_ctx.rel_manifest),
        );
        return;
    }
    if canon.is_file() {
        ctx.out.insert((canon, target_ctx.member.to_path_buf()));
    }
}
