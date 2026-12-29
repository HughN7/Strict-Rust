use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::config::normalize_rel_path;

pub(crate) fn collect_custom_target_dirs(
    root: &Path,
    member: &Path,
    roots: &mut BTreeSet<String>,
) {
    let Ok(content) = fs::read_to_string(member.join("Cargo.toml")) else {
        return;
    };
    let Ok(manifest) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let mut target_paths = Vec::new();
    if let Some(lib_path) = manifest
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        target_paths.push(lib_path);
    }
    if let Some(bins) = manifest.get("bin").and_then(toml::Value::as_array) {
        target_paths.extend(
            bins.iter()
                .filter_map(|bin| bin.get("path").and_then(toml::Value::as_str)),
        );
    }
    for rel_entry in target_paths {
        let joined = member.join(rel_entry.trim_start_matches("./"));
        if let Some(parent) = joined.parent()
            && let Some(rel) = normalize_rel_path(root, parent)
            && !rel.is_empty()
        {
            roots.insert(rel);
        }
    }
}
