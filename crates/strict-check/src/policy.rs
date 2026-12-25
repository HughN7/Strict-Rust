use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::config::{
    LockFile, ToolchainFile, discover_workspace_members, normalize_rel_path,
    sha256_file_normalized,
};
use crate::output::{Finding, Severity};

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
pub fn check_policy(root: &Path, lock_mismatch_severity: Option<Severity>) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_member_lints(root, &mut findings);
    check_cargo_configs(root, &mut findings);
    check_clippy_config(root, &mut findings);
    check_toolchain_pin(root, &mut findings);
    if let Some(severity) = lock_mismatch_severity {
        check_lock_hashes(root, severity, &mut findings);
    }
    findings
}

fn check_member_lints(root: &Path, findings: &mut Vec<Finding>) {
    let members = match discover_workspace_members(root) {
        Ok(m) => m,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-LINTS-INHERIT",
                Some(String::from("Cargo.toml")),
                None,
                None,
                format!("could not enumerate workspace members: {err}"),
                "ensure root Cargo.toml is valid TOML with valid [workspace].members globs",
            ));
            return;
        }
    };

    for member in members {
        let manifest_path = member.join("Cargo.toml");
        let rel = normalize_rel_path(root, &manifest_path)
            .unwrap_or_else(|| String::from("Cargo.toml"));
        let content = match fs::read_to_string(&manifest_path) {
            Ok(c) => c,
            Err(err) => {
                findings.push(Finding::error(
                    "SR-P-LINTS-INHERIT",
                    Some(rel),
                    None,
                    None,
                    format!("could not read member manifest: {err}"),
                    "ensure the member Cargo.toml is readable",
                ));
                continue;
            }
        };
        let value: toml::Value = match toml::from_str(&content) {
            Ok(v) => v,
            Err(err) => {
                findings.push(Finding::error(
                    "SR-P-LINTS-INHERIT",
                    Some(rel),
                    None,
                    None,
                    format!("could not parse member Cargo.toml: {err}"),
                    "fix TOML syntax in the member manifest",
                ));
                continue;
            }
        };

        let Some(lints_table) = value.get("lints").and_then(toml::Value::as_table) else {
            findings.push(Finding::error(
                "SR-P-LINTS-INHERIT",
                Some(rel),
                None,
                None,
                "workspace member is missing `[lints] workspace = true`",
                "add `[lints]\\nworkspace = true` to the member Cargo.toml",
            ));
            continue;
        };

        let inherits_workspace = lints_table
            .get("workspace")
            .and_then(toml::Value::as_bool)
            == Some(true);
        if !inherits_workspace {
            findings.push(Finding::error(
                "SR-P-LINTS-INHERIT",
                Some(rel.clone()),
                None,
                None,
                "workspace member does not set `[lints] workspace = true`",
                "set `[lints]\\nworkspace = true` in the member Cargo.toml",
            ));
        }

        for key in lints_table.keys() {
            if key != "workspace" {
                findings.push(Finding::error(
                    "SR-P-LINTS-LOCAL",
                    Some(rel.clone()),
                    None,
                    None,
                    format!("workspace member defines local lint table key `[lints.{key}]`"),
                    "remove local lint overrides and inherit only `[lints] workspace = true`",
                ));
            }
        }
    }
}

fn check_cargo_configs(root: &Path, findings: &mut Vec<Finding>) {
    // 1. No .cargo/config or .cargo/config.toml anywhere inside the repo.
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if is_cargo_config_file(path) {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(Finding::error(
                "SR-P-CARGO-CONFIG",
                Some(rel),
                None,
                None,
                "cargo config file is forbidden inside the repository",
                "remove `.cargo/config` and `.cargo/config.toml` from the repository",
            ));
        }
    }

    // 2. Check strict ancestor directories and CARGO_HOME for forbidden keys.
    let mut external_configs = BTreeSet::new();
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for ancestor in canonical_root.ancestors().skip(1) {
        for candidate in [
            ancestor.join(".cargo").join("config"),
            ancestor.join(".cargo").join("config.toml"),
        ] {
            if candidate.is_file() {
                external_configs.insert(candidate);
            }
        }
    }

    if let Some(cargo_home) = cargo_home_dir() {
        for candidate in [cargo_home.join("config"), cargo_home.join("config.toml")] {
            if candidate.is_file() {
                external_configs.insert(candidate);
            }
        }
    }

    for config_path in external_configs {
        check_external_cargo_config(&config_path, findings);
    }
}

fn is_cargo_config_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name != "config" && file_name != "config.toml" {
        return false;
    }
    path.parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        == Some(".cargo")
}

fn cargo_home_dir() -> Option<PathBuf> {
    if let Some(val) = env::var_os("CARGO_HOME")
        && !val.is_empty()
    {
        return Some(PathBuf::from(val));
    }
    let home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".cargo"))
}

fn check_external_cargo_config(config_path: &Path, findings: &mut Vec<Finding>) {
    let display_path = config_path.to_string_lossy().replace('\\', "/");
    let content = match fs::read_to_string(config_path) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-CARGO-CONFIG",
                Some(display_path),
                None,
                None,
                format!("could not read ancestor or CARGO_HOME cargo config: {err}"),
                "remove or fix permissions on the offending cargo config file",
            ));
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(v) => v,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-CARGO-CONFIG",
                Some(display_path),
                None,
                None,
                format!("could not parse ancestor or CARGO_HOME cargo config: {err}"),
                "fix or remove the offending cargo config file",
            ));
            return;
        }
    };

    if let Some(build) = value.get("build").and_then(toml::Value::as_table) {
        for forbidden in [
            "rustflags",
            "rustc-wrapper",
            "rustc-workspace-wrapper",
            "rustc",
        ] {
            if build.contains_key(forbidden) {
                findings.push(Finding::error(
                    "SR-P-CARGO-CONFIG",
                    Some(display_path.clone()),
                    None,
                    None,
                    format!("external cargo config sets forbidden key `build.{forbidden}`"),
                    "remove rustflags/rustc overrides from ancestor and CARGO_HOME cargo configs",
                ));
            }
        }
    }

    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        for (triple, cfg) in targets {
            if let Some(table) = cfg.as_table() {
                for forbidden in ["rustflags", "linker"] {
                    if table.contains_key(forbidden) {
                        findings.push(Finding::error(
                            "SR-P-CARGO-CONFIG",
                            Some(display_path.clone()),
                            None,
                            None,
                            format!(
                                "external cargo config sets forbidden key `target.{triple}.{forbidden}`"
                            ),
                            "remove target rustflags/linker overrides from ancestor and CARGO_HOME cargo configs",
                        ));
                    }
                }
            }
        }
    }
}

fn check_clippy_config(root: &Path, findings: &mut Vec<Finding>) {
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == ".clippy.toml" || (name == "clippy.toml" && path.parent() != Some(root)) {
            let rel = normalize_rel_path(root, path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
            findings.push(Finding::error(
                "SR-P-CLIPPY-KEYS",
                Some(rel),
                None,
                None,
                format!("unexpected clippy config file `{name}` outside workspace root"),
                "keep only the root `clippy.toml` and remove nested or hidden clippy configs",
            ));
        }
    }

    let root_clippy = root.join("clippy.toml");
    let content = match fs::read_to_string(&root_clippy) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-CLIPPY-KEYS",
                Some(String::from("clippy.toml")),
                None,
                None,
                format!("missing or unreadable root clippy.toml: {err}"),
                "restore the template `clippy.toml` at the workspace root",
            ));
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(v) => v,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-CLIPPY-KEYS",
                Some(String::from("clippy.toml")),
                None,
                None,
                format!("failed to parse clippy.toml: {err}"),
                "fix TOML syntax in root `clippy.toml`",
            ));
            return;
        }
    };

    let Some(table) = value.as_table() else {
        findings.push(Finding::error(
            "SR-P-CLIPPY-KEYS",
            Some(String::from("clippy.toml")),
            None,
            None,
            "clippy.toml root must be a TOML table",
            "restore the template `clippy.toml` at the workspace root",
        ));
        return;
    };

    for key in table.keys() {
        if !ALLOWED_CLIPPY_KEYS.contains(&key.as_str()) {
            findings.push(Finding::error(
                "SR-P-CLIPPY-KEYS",
                Some(String::from("clippy.toml")),
                None,
                None,
                format!("disallowed key `{key}` in clippy.toml"),
                "remove unauthorized keys from `clippy.toml`; only SPEC section 5.2 keys are permitted",
            ));
        }
    }
}

fn check_toolchain_pin(root: &Path, findings: &mut Vec<Finding>) {
    let path = root.join("rust-toolchain.toml");
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-TOOLCHAIN",
                Some(String::from("rust-toolchain.toml")),
                None,
                None,
                format!("missing or unreadable rust-toolchain.toml: {err}"),
                "create `rust-toolchain.toml` pinning an exact stable version (e.g. \"1.99.1\")",
            ));
            return;
        }
    };
    let parsed: ToolchainFile = match toml::from_str(&content) {
        Ok(p) => p,
        Err(err) => {
            findings.push(Finding::error(
                "SR-P-TOOLCHAIN",
                Some(String::from("rust-toolchain.toml")),
                None,
                None,
                format!("failed to parse rust-toolchain.toml: {err}"),
                "set `[toolchain]\\nchannel = \"MAJOR.MINOR.PATCH\"`",
            ));
            return;
        }
    };

    if !is_exact_stable_semver(&parsed.toolchain.channel) {
        findings.push(Finding::error(
            "SR-P-TOOLCHAIN",
            Some(String::from("rust-toolchain.toml")),
            None,
            None,
            format!(
                "rust-toolchain.toml channel `{}` is not an exact stable version",
                parsed.toolchain.channel
            ),
            "pin an exact stable release such as `channel = \"1.99.1\"`",
        ));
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
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
        && patch.bytes().all(|b| b.is_ascii_digit())
}

fn check_lock_hashes(root: &Path, severity: Severity, findings: &mut Vec<Finding>) {
    let lock_path = root.join("strict-rust.lock");
    if !lock_path.exists() {
        return;
    }
    let content = match fs::read_to_string(&lock_path) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding {
                rule: String::from("SR-P-LOCK"),
                severity,
                file: Some(String::from("strict-rust.lock")),
                line: None,
                col: None,
                message: format!("could not read strict-rust.lock: {err}"),
                fix_hint: String::from("restore strict-rust.lock or have the human re-run `strict-check lock`"),
            });
            return;
        }
    };
    let lock: LockFile = match toml::from_str(&content) {
        Ok(l) => l,
        Err(err) => {
            findings.push(Finding {
                rule: String::from("SR-P-LOCK"),
                severity,
                file: Some(String::from("strict-rust.lock")),
                line: None,
                col: None,
                message: format!("could not parse strict-rust.lock: {err}"),
                fix_hint: String::from("restore strict-rust.lock or have the human re-run `strict-check lock`"),
            });
            return;
        }
    };

    for (rel_path, expected_hash) in &lock.files {
        let target = root.join(rel_path);
        match sha256_file_normalized(&target) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => {
                findings.push(Finding {
                    rule: String::from("SR-P-LOCK"),
                    severity,
                    file: Some(rel_path.clone()),
                    line: None,
                    col: None,
                    message: format!("protected file `{rel_path}` does not match strict-rust.lock hash"),
                    fix_hint: String::from("revert changes to locked files or ask the human to re-lock after review"),
                });
            }
            Err(_) => {
                findings.push(Finding {
                    rule: String::from("SR-P-LOCK"),
                    severity,
                    file: Some(rel_path.clone()),
                    line: None,
                    col: None,
                    message: format!("protected file listed in strict-rust.lock is missing: `{rel_path}`"),
                    fix_hint: String::from("restore the missing locked file"),
                });
            }
        }
    }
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
