mod assurance;
mod external;
mod lints;

use std::fs;
use std::path::Path;

use walkdir::WalkDir;

use crate::config::{ToolchainFile, is_pruned_build_dir, normalize_rel_path};
use crate::output::Finding;

const ALLOWED_CLIPPY_KEYS: &[&str] = &[
    "future-size-threshold",
    "allow-unwrap-in-tests",
    "allow-expect-in-tests",
    "allow-panic-in-tests",
    "allow-indexing-slicing-in-tests",
    "disallowed-methods",
    "disallowed-types",
];

#[must_use]
pub fn check_policy(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    lints::check_workspace_lints(root, &mut findings);
    lints::check_member_lints(root, &mut findings);
    check_repo_cargo_configs(root, &mut findings);
    external::check_external_cargo_configs(root, &mut findings);
    check_nested_clippy_files(root, &mut findings);
    check_root_clippy_keys(root, &mut findings);
    check_toolchain_pin(root, &mut findings);
    external::check_nextest_config(root, &mut findings);
    assurance::check_assurance_config(root, &mut findings);
    findings
}

fn check_repo_cargo_configs(root: &Path, findings: &mut Vec<Finding>) {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_pruned_build_dir(root, entry.path()));

    for entry_result in walker {
        let entry = match entry_result {
            Ok(found) => found,
            Err(err) => {
                findings.push(Finding::error("SR-P-CARGO-CONFIG", format!("failed to traverse repository for cargo configs: {err}"), "fix directory permissions and broken symlinks").with_file("."));
                continue;
            }
        };
        let path = entry.path();
        let is_symlink_cargo = entry.file_type().is_symlink()
            && (path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| eq_fs_name(name, ".cargo"))
                || is_cargo_config_file(path));
        if is_symlink_cargo {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(Finding::error("SR-P-CARGO-CONFIG", "symlinked `.cargo` or cargo config file is forbidden inside the repository", "remove symlinked `.cargo` directories and config files").with_file(rel));
            continue;
        }
        if !entry.file_type().is_file() || !is_cargo_config_file(path) {
            continue;
        }
        let rel = normalize_rel_path(root, path)
            .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
        findings.push(Finding::error("SR-P-CARGO-CONFIG", "cargo config file is forbidden inside the repository", "remove `.cargo/config` and `.cargo/config.toml` from the repository").with_file(rel));
    }
}

fn is_cargo_config_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !eq_fs_name(file_name, "config") && !eq_fs_name(file_name, "config.toml") {
        return false;
    }
    path.parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .is_some_and(|parent| eq_fs_name(parent, ".cargo"))
}

fn check_nested_clippy_files(root: &Path, findings: &mut Vec<Finding>) {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_pruned_build_dir(root, entry.path()));

    for entry_result in walker {
        let entry = match entry_result {
            Ok(found) => found,
            Err(err) => {
                findings.push(Finding::error("SR-P-CLIPPY-KEYS", format!("failed to traverse repository for clippy configs: {err}"), "fix directory permissions and broken symlinks").with_file("."));
                continue;
            }
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|file_name| file_name.to_str()) else {
            continue;
        };
        let is_hidden_clippy = eq_fs_name(name, ".clippy.toml");
        let is_plain_clippy = eq_fs_name(name, "clippy.toml");
        let is_clippy_name = is_hidden_clippy || is_plain_clippy;
        let is_bad_location = is_hidden_clippy || (is_plain_clippy && path.parent() != Some(root));
        if entry.file_type().is_symlink() && is_clippy_name {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(Finding::error("SR-P-CLIPPY-KEYS", format!("symlinked clippy config file `{name}` is forbidden"), "replace symlink with a regular root `clippy.toml`").with_file(rel));
            continue;
        }
        if entry.file_type().is_file() && is_bad_location {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(Finding::error("SR-P-CLIPPY-KEYS", format!("unexpected clippy config file `{name}` outside workspace root"), "keep only the root `clippy.toml` and remove nested or hidden clippy configs").with_file(rel));
        }
    }
}

fn check_root_clippy_keys(root: &Path, findings: &mut Vec<Finding>) {
    let root_clippy = root.join("clippy.toml");
    let content = match fs::read_to_string(&root_clippy) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CLIPPY-KEYS",
                    format!("missing or unreadable root clippy.toml: {err}"),
                    "restore the template `clippy.toml` at the workspace root",
                )
                .with_file("clippy.toml"),
            );
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CLIPPY-KEYS",
                    format!("failed to parse clippy.toml: {err}"),
                    "fix TOML syntax in root `clippy.toml`",
                )
                .with_file("clippy.toml"),
            );
            return;
        }
    };
    let Some(table) = value.as_table() else {
        findings.push(
            Finding::error(
                "SR-P-CLIPPY-KEYS",
                "clippy.toml root must be a TOML table",
                "restore the template `clippy.toml` at the workspace root",
            )
            .with_file("clippy.toml"),
        );
        return;
    };

    for key in table.keys().filter(|key| !ALLOWED_CLIPPY_KEYS.contains(&key.as_str())) {
        findings.push(
            Finding::error(
                "SR-P-CLIPPY-KEYS",
                format!("disallowed key `{key}` in clippy.toml"),
                "remove unauthorized keys from `clippy.toml`; only SPEC section 5.2 keys are permitted",
            )
            .with_file("clippy.toml"),
        );
    }
}

fn check_toolchain_pin(root: &Path, findings: &mut Vec<Finding>) {
    check_rogue_toolchain_files(root, findings);
    let path = root.join("rust-toolchain.toml");
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        findings.push(
            Finding::error(
                "SR-P-TOOLCHAIN",
                "symlinked `rust-toolchain.toml` is forbidden",
                "replace `rust-toolchain.toml` with a regular file pinning an exact stable release",
            )
            .with_file("rust-toolchain.toml"),
        );
        return;
    }
    let content = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-TOOLCHAIN",
                    format!("missing or unreadable rust-toolchain.toml: {err}"),
                    "create `rust-toolchain.toml` pinning an exact stable version (e.g. \"1.99.1\")",
                )
                .with_file("rust-toolchain.toml"),
            );
            return;
        }
    };
    let parsed: ToolchainFile = match toml::from_str(&content) {
        Ok(toolchain) => toolchain,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-TOOLCHAIN",
                    format!("failed to parse rust-toolchain.toml: {err}"),
                    "set `[toolchain]\\nchannel = \"MAJOR.MINOR.PATCH\"`",
                )
                .with_file("rust-toolchain.toml"),
            );
            return;
        }
    };

    if !is_exact_stable_semver(&parsed.toolchain.channel) {
        findings.push(
            Finding::error(
                "SR-P-TOOLCHAIN",
                format!(
                    "rust-toolchain.toml channel `{}` is not an exact stable version",
                    parsed.toolchain.channel
                ),
                "pin an exact stable release such as `channel = \"1.99.1\"`",
            )
            .with_file("rust-toolchain.toml"),
        );
    }
}

fn check_rogue_toolchain_files(root: &Path, findings: &mut Vec<Finding>) {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_pruned_build_dir(root, entry.path()));
    for entry in walker.filter_map(Result::ok) {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|file_name| file_name.to_str()) else {
            continue;
        };
        let is_legacy = eq_fs_name(name, "rust-toolchain");
        let is_nested_toml = eq_fs_name(name, "rust-toolchain.toml") && path.parent() != Some(root);
        if is_legacy || is_nested_toml {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(
                Finding::error(
                    "SR-P-TOOLCHAIN",
                    format!("unexpected toolchain override file `{rel}` can bypass root `rust-toolchain.toml`"),
                    "remove legacy `rust-toolchain` and nested `rust-toolchain.toml` files",
                )
                .with_file(rel),
            );
        }
    }
}

fn eq_fs_name(left: &str, right: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

#[must_use]
pub fn is_exact_stable_semver(channel: &str) -> bool {
    let mut parts = channel.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && !patch.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
        && patch.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_stable_semver_validation() {
        assert!(is_exact_stable_semver("1.99.1"));
        assert!(is_exact_stable_semver("1.97.0"));
        assert!(!is_exact_stable_semver("stable"));
        assert!(!is_exact_stable_semver("nightly"));
        assert!(!is_exact_stable_semver("1.99"));
        assert!(!is_exact_stable_semver("nightly-2026-12-01"));
    }
}
