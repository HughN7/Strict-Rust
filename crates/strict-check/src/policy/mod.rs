mod assurance;
mod lints;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::config::{ToolchainFile, normalize_rel_path};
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

const FORBIDDEN_BUILD_KEYS: &[&str] = &[
    "rustflags",
    "rustdocflags",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
    "rustc",
];

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "CLIPPY_CONF_DIR",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTC_BOOTSTRAP",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOCFLAGS",
    "RUSTUP_TOOLCHAIN",
];

#[must_use]
pub fn check_policy(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    lints::check_workspace_lints(root, &mut findings);
    lints::check_member_lints(root, &mut findings);
    check_repo_cargo_configs(root, &mut findings);
    check_external_cargo_configs(root, &mut findings);
    check_nested_clippy_files(root, &mut findings);
    check_root_clippy_keys(root, &mut findings);
    check_toolchain_pin(root, &mut findings);
    check_nextest_config(root, &mut findings);
    assurance::check_assurance_config(root, &mut findings);
    findings
}

fn check_nextest_config(root: &Path, findings: &mut Vec<Finding>) {
    let nextest_path = root.join(".config").join("nextest.toml");
    if !nextest_path.exists() {
        return;
    }
    let content = match fs::read_to_string(&nextest_path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("failed to read `.config/nextest.toml`: {err}"),
                    "fix permissions or remove `.config/nextest.toml`",
                )
                .with_file(".config/nextest.toml"),
            );
            return;
        }
    };
    let parsed: toml::Value = match toml::from_str(&content) {
        Ok(val) => val,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("failed to parse `.config/nextest.toml`: {err}"),
                    "fix TOML syntax or remove `.config/nextest.toml`",
                )
                .with_file(".config/nextest.toml"),
            );
            return;
        }
    };
    let Some(profiles) = parsed.get("profile").and_then(toml::Value::as_table) else {
        return;
    };
    for (name, profile) in profiles {
        if profile
            .as_table()
            .is_some_and(|tbl| tbl.contains_key("default-filter"))
        {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("`.config/nextest.toml` sets forbidden `profile.{name}.default-filter`"),
                    "remove `default-filter` from `.config/nextest.toml` so no tests are skipped",
                )
                .with_file(".config/nextest.toml"),
            );
        }
    }
}

fn check_repo_cargo_configs(root: &Path, findings: &mut Vec<Finding>) {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        });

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
            && (path.file_name().and_then(|name| name.to_str()) == Some(".cargo")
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
    if file_name != "config" && file_name != "config.toml" {
        return false;
    }
    path.parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        == Some(".cargo")
}

fn check_external_cargo_configs(root: &Path, findings: &mut Vec<Finding>) {
    let mut external_configs = BTreeSet::new();
    let canonical_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(_) => root.to_path_buf(),
    };
    for ancestor in canonical_root.ancestors().skip(1) {
        let candidates = [
            ancestor.join(".cargo").join("config"),
            ancestor.join(".cargo").join("config.toml"),
        ];
        external_configs.extend(candidates.into_iter().filter(|cand| cand.is_file()));
    }
    for cargo_home in cargo_home_dirs() {
        let candidates = [cargo_home.join("config"), cargo_home.join("config.toml")];
        external_configs.extend(candidates.into_iter().filter(|cand| cand.is_file()));
    }

    for config_path in external_configs {
        check_external_cargo_config(&config_path, findings);
    }
}

fn cargo_home_dirs() -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::new();
    if let Some(val) = env::var_os("CARGO_HOME")
        && !val.is_empty()
    {
        dirs.insert(PathBuf::from(val));
    }
    if let Some(userprofile) = env::var_os("USERPROFILE")
        && !userprofile.is_empty()
    {
        dirs.insert(PathBuf::from(userprofile).join(".cargo"));
    }
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        dirs.insert(PathBuf::from(home).join(".cargo"));
    }
    dirs
}

fn check_external_cargo_config(config_path: &Path, findings: &mut Vec<Finding>) {
    let display_path = config_path.to_string_lossy().replace('\\', "/");
    let content = match fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("could not read ancestor or CARGO_HOME cargo config: {err}"),
                    "remove or fix permissions on the offending cargo config file",
                )
                .with_file(display_path),
            );
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("could not parse ancestor or CARGO_HOME cargo config: {err}"),
                    "fix or remove the offending cargo config file",
                )
                .with_file(display_path),
            );
            return;
        }
    };
    if let Some(build) = value.get("build").and_then(toml::Value::as_table) {
        for forbidden in FORBIDDEN_BUILD_KEYS.iter().filter(|key| build.contains_key(**key)) {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("external cargo config sets forbidden key `build.{forbidden}`"),
                    "remove rustflags/rustc overrides from ancestor and CARGO_HOME cargo configs",
                )
                .with_file(display_path.clone()),
            );
        }
    }
    for table_key in ["source", "patch", "unstable", "alias", "profile"] {
        if value.get(table_key).is_some() {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("external cargo config sets forbidden table `[{table_key}]`"),
                    "remove [source]/[patch]/[unstable]/[alias]/[profile] overrides from ancestor and CARGO_HOME cargo configs",
                )
                .with_file(display_path.clone()),
            );
        }
    }
    check_external_env_table(&value, &display_path, findings);
    check_external_target_tables(&value, &display_path, findings);
}

fn check_external_env_table(value: &toml::Value, display_path: &str, findings: &mut Vec<Finding>) {
    let Some(env_table) = value.get("env").and_then(toml::Value::as_table) else {
        return;
    };
    for key in env_table.keys() {
        let upper = key.to_ascii_uppercase();
        if is_forbidden_external_env_key(&upper) {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("external cargo config sets forbidden `[env]` key `{key}`"),
                    "remove compiler, toolchain, and clippy overrides from `[env]` in ancestor and CARGO_HOME cargo configs",
                )
                .with_file(display_path.to_owned()),
            );
        }
    }
}

fn is_forbidden_external_env_key(upper: &str) -> bool {
    if FORBIDDEN_ENV_KEYS.contains(&upper)
        || upper.starts_with("CARGO_UNSTABLE_")
        || upper.starts_with("CARGO_PROFILE_")
        || matches!(upper, "LINK" | "_LINK_")
    {
        return true;
    }
    upper.starts_with("CARGO_TARGET_")
        && (upper.ends_with("_RUSTFLAGS")
            || upper.ends_with("_LINKER")
            || upper.ends_with("_RUNNER"))
}

fn check_external_target_tables(
    value: &toml::Value,
    display_path: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(targets) = value.get("target").and_then(toml::Value::as_table) else {
        return;
    };
    for (triple, cfg) in targets {
        let Some(table) = cfg.as_table() else {
            continue;
        };
        for forbidden in ["rustflags", "linker", "runner"]
            .into_iter()
            .filter(|key| table.contains_key(*key))
        {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("external cargo config sets forbidden key `target.{triple}.{forbidden}`"),
                    "remove target rustflags/linker/runner overrides from ancestor and CARGO_HOME cargo configs",
                )
                .with_file(display_path.to_owned()),
            );
        }
    }
}

fn check_nested_clippy_files(root: &Path, findings: &mut Vec<Finding>) {
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        });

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
        let is_clippy_name = name == ".clippy.toml" || name == "clippy.toml";
        let is_bad_location = name == ".clippy.toml" || (name == "clippy.toml" && path.parent() != Some(root));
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
    let path = root.join("rust-toolchain.toml");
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

    #[test]
    fn external_cargo_config_env_table_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = tmp.path().join("config.toml");
        fs::write(
            &cfg,
            "[env]\nclippy_conf_dir = \"/tmp/evil\"\nRUSTDOCFLAGS = \"--cap-lints=allow\"\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = \"evil\"\n",
        )
        .expect("write config");
        let mut findings = Vec::new();
        check_external_cargo_config(&cfg, &mut findings);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule == "SR-P-CARGO-CONFIG"));
    }
}
